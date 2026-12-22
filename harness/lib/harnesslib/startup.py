"""PR-10 (pull requests) and EST-10 (nightly, default branch): the app starts (plan 5.2).

    python -m harnesslib startup-smoke --check PR-10|EST-10 [--select] [--run] [--event FILE] [--light]

Settings: app.yml `startup_smoke` (app.StartupSmoke), read from the base commit on a pull request.

Who gets PR-10 (selected()). The decision uses the event payload only, never labels, branch names or
titles: `run_on: all` runs every ready pull request; `dependency-and-agent` (the default) runs when the
pull request's author (pull_request.user) is a bot account (user.type "Bot": Dependabot, Copilot, the
Claude app, the harness App) or a login in the repo variable HARNESS_AGENT_LOGINS, and, with
`also_when_changed`, a person's pull request that changes a startup file (startup_files, default
Program.cs, Startup*.cs, *Module.cs, appsettings*.json). A draft is not run. A run that is not selected
writes NOT_RUN not_selected with the reason (result.not_selected): never PASS. EST-10 runs every night on
the default branch whatever run_on says (so a person's pull request that broke startup in a way PR-10 did
not select is found the next night). No hosts: both are NOT_CONFIGURED. run_on off: PR-10 NOT_CONFIGURED.

How a host is started (--run):
- test-project: the `*.StartupSmokeTests` project that references the host (from the harness template
  harness/templates/tests/StartupSmokeTests). Its HarnessStartupSmoke.cs must equal the harness copy.
  `dotnet build`, then `dotnet test --no-build` with a TRX logger. PASS only when the TRX shows the
  template's test ran and passed.
- process: `dotnet build`, then `dotnet run --no-build` on a free local port; the harness polls the health
  path itself. PASS only when the harness's own request gets a 2xx before the timeout.

The app's code runs in a child process with a scrubbed environment (no tokens, no harness paths). The
harness writes ERROR first and the result last, after every child has stopped, so nothing the app writes
into the results folder survives. Text the app prints ("HARNESS-SMOKE reason=...") can only choose
between FAIL reasons; it never makes a pass.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from . import result
from .selfimprove import names

CHECK_IDS = ("PR-10", "EST-10")

# The template (harness/templates/tests/StartupSmokeTests) and what its test is called.
TEMPLATE_DIR = ("templates", "tests", "StartupSmokeTests")
CORE_FILE = "HarnessStartupSmoke.cs"
SMOKE_PROJECT_SUFFIX = ".StartupSmokeTests.csproj"
SMOKE_TEST = "HarnessSmoke.HarnessStartupSmokeTests.the_app_starts"

# FAIL reasons (fix-hints.yml PR-10:<reason>, EST-10:<reason>).
REASONS = ("startup_exception", "missing_config_key", "unresolved_service", "health_not_success", "startup_timeout",
           "build_failed", "smoke_project_missing", "smoke_template_changed", "smoke_tests_not_run")
# The reasons the app's own output may pick (the template's marker). Anything else falls back to startup_exception.
APP_REASONS = ("startup_exception", "missing_config_key", "unresolved_service", "health_not_success", "startup_timeout")
ERROR_REASON = "smoke_could_not_run"   # dotnet missing, or the harness could not read what it needs

SKIP_HUMAN = "not run: human pull request, no startup files changed"
SKIP_DRAFT = "not run: a person's draft (it runs once the pull request is ready for review)"
SKIP_LIGHT = "not run: light run (a draft, or a base branch outside the gate branches)"
EST_ALWAYS = "nightly on the default branch (EST-10 runs whatever startup_smoke.run_on says)"

BUILD_TIMEOUT = 900          # seconds for `dotnet build` (restore included)
TEST_OVERHEAD = 120          # seconds the test host needs on top of the app's own startup timeout
LOG_TAIL = 300               # characters of the app's log kept in the detail (redacted)

_MARKER = re.compile(r"HARNESS-SMOKE reason=([a-z_]+)")
_UNRESOLVED = re.compile(r"Unable to resolve service for type|Some services are not able to be constructed|"
                         r"No service for type|Castle\.MicroKernel\.")
_MISSING_KEY = re.compile(r"(?i)OptionsValidationException|(configuration|config key|setting|connection ?string)\b.{0,80}\b"
                          r"(missing|not found|not set|not configured|is null|is empty|required)|(missing|required) (configuration|setting|config)")
# The child's environment: only what dotnet needs, then the host's plain values from app.yml.
_ENV_KEEP = ("PATH", "HOME", "USER", "LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP", "CI", "DOTNET_ROOT", "DOTNET_NOLOGO",
             "DOTNET_CLI_TELEMETRY_OPTOUT", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE", "DOTNET_CLI_HOME", "NUGET_PACKAGES",
             "NUGET_HTTP_CACHE_PATH", "SYSTEMROOT", "ProgramData", "ProgramFiles", "APPDATA", "LOCALAPPDATA", "USERPROFILE")
# Only the build (restore) may see private feed credentials; the app's own code (test, run) never does.
_BUILD_ONLY_ENV = re.compile(r"^(NuGetPackageSourceCredentials_.+|VSS_NUGET_EXTERNAL_FEED_ENDPOINTS)$")


# ---------------------------------------------------------------------------------------------- selection

def _pr(event: dict) -> dict | None:
    pr = event.get("pull_request") if isinstance(event, dict) else None
    return pr if isinstance(pr, dict) else None


def _norm_logins(agent_logins) -> set[str]:
    if isinstance(agent_logins, str):
        agent_logins = re.split(r"[\s,]+", agent_logins)
    return {str(x).strip().lower() for x in (agent_logins or []) if str(x).strip()}


def glob_match(path: str, pattern: str) -> bool:
    """`**/` any depth (also none), `*` within one path segment, case-insensitive (Windows authors)."""
    rx, i = "", 0
    pattern = pattern.replace("\\", "/")
    while i < len(pattern):
        if pattern.startswith("**/", i):
            rx += "(?:.*/)?"
            i += 3
        elif pattern.startswith("**", i):
            rx += ".*"
            i += 2
        elif pattern[i] == "*":
            rx += "[^/]*"
            i += 1
        elif pattern[i] == "?":
            rx += "[^/]"
            i += 1
        else:
            rx += re.escape(pattern[i])
            i += 1
    return re.fullmatch(rx, path.replace("\\", "/"), flags=re.IGNORECASE) is not None


def startup_files_changed(smoke, changed_files, root: str = ".") -> list[str]:
    """The changed files (repo-relative) that match smoke.startup_files, as repo paths and relative to the app root."""
    hits = []
    for f in changed_files or []:
        f = str(f).replace("\\", "/").lstrip("/")
        cands = [f]
        if root not in ("", ".") and f.startswith(root.rstrip("/") + "/"):
            cands.append(f[len(root.rstrip("/")) + 1:])
        if any(glob_match(c, g) for c in cands for g in smoke.startup_files):
            hits.append(f)
    return hits


def selected(event: dict, smoke, changed_files: list, agent_logins: list, root: str = ".") -> tuple:
    """(run: bool, why: str) for PR-10 under app.yml startup_smoke (app.StartupSmoke).

    changed_files: repo-relative paths the pull request changes, or None when unknown (then a person's
    pull request runs: when in doubt, run). Only event["pull_request"]["user"] decides who the author is."""
    if smoke.run_on == "off":
        return False, "not run: startup_smoke.run_on is off in app.yml (EST-10 still runs every night)"
    pr = _pr(event)
    if pr is None:
        return True, "not a pull request event: run"
    # The author first (4.0.0 FXR2, GATE-6): an agent's whole fix loop runs on a draft, so a bot or a
    # listed agent runs PR-10 on a draft too and sees a failure before the pull request is marked ready.
    user = pr.get("user") if isinstance(pr.get("user"), dict) else {}
    login = str(user.get("login") or "")
    kind = str(user.get("type") or "")
    if login and kind == "Bot":
        return True, f"author {login} is a bot account"
    if login and kind and login.lower() in _norm_logins(agent_logins):
        return True, f"author {login} is listed in {names.VAR_AGENT_LOGINS}"
    # A person's draft waits until it is ready for review.
    if pr.get("draft") is True:
        return False, SKIP_DRAFT
    if smoke.run_on == "all":
        return True, "startup_smoke.run_on: all"
    if not login or not kind:
        return True, "the pull request's author is not in the event: run"
    if smoke.also_when_changed:
        if changed_files is None:
            return True, "the changed files could not be listed: run"
        hits = startup_files_changed(smoke, changed_files, root)
        if hits:
            shown = ", ".join(hits[:5]) + (f" and {len(hits) - 5} more" if len(hits) > 5 else "")
            return True, f"changes startup files: {shown}"
    return False, SKIP_HUMAN


# ---------------------------------------------------------------------------------------------- running

@dataclass
class HostOutcome:
    project: str
    status: str           # PASS, FAIL, ERROR
    reason: str = "ok"
    detail: str = ""


@dataclass
class Runner:
    """What the run needs from the outside (tests and plants pass their own)."""
    repo: Path
    harness_home: Path
    dotnet: str = ""                       # path to dotnet; "" = PATH lookup
    environ: dict = field(default_factory=lambda: dict(os.environ))
    poll_seconds: float = 1.0

    def which_dotnet(self) -> str:
        return self.dotnet or shutil.which("dotnet", path=self.environ.get("PATH")) or ""


def child_env(environ: dict, host, build: bool = False) -> dict:
    env = {k: v for k, v in environ.items() if k in _ENV_KEEP}
    if build:
        env.update({k: v for k, v in environ.items() if _BUILD_ONLY_ENV.match(k)})
    env.update({"DOTNET_NOLOGO": "true", "DOTNET_CLI_TELEMETRY_OPTOUT": "true"})
    env.update({k: str(v) for k, v in host.env})
    env.setdefault("ASPNETCORE_ENVIRONMENT", "HarnessSmoke")
    env["HARNESS_SMOKE_HEALTH_PATH"] = host.health_path
    env["HARNESS_SMOKE_TIMEOUT_SECONDS"] = str(host.timeout_seconds)
    env["HARNESS_SMOKE_DATABASE"] = host.database
    return env


def _tail(text: str) -> str:
    text = " ".join(str(text or "").split())
    return result.redact(text[-LOG_TAIL:])


def classify(text: str, allow_marker: bool = True) -> str:
    """A FAIL reason from the app's output. The marker only picks a reason; it never makes a pass."""
    if allow_marker:
        m = _MARKER.search(text or "")
        if m and m.group(1) in APP_REASONS:
            return m.group(1)
    if _UNRESOLVED.search(text or ""):
        return "unresolved_service"
    if _MISSING_KEY.search(text or ""):
        return "missing_config_key"
    return "startup_exception"


def _norm_source(text: str) -> str:
    return "\n".join(line.rstrip() for line in text.replace("\r\n", "\n").replace("\r", "\n").strip().split("\n"))


def core_digest(text: str) -> str:
    return hashlib.sha256(_norm_source(text).encode("utf-8")).hexdigest()


def find_smoke_project(repo: Path, app_root: str, host_project: str) -> Path | None:
    """The *.StartupSmokeTests project under the app root that references the host project."""
    base = (repo / app_root).resolve()
    host = (repo / host_project).resolve()
    for p in sorted(base.rglob("*" + SMOKE_PROJECT_SUFFIX)):
        if any(part in ("bin", "obj", "node_modules", ".git") for part in p.relative_to(base).parts):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for ref in re.findall(r'<ProjectReference\s+Include\s*=\s*"([^"]+)"', text):
            if (p.parent / ref.replace("\\", "/")).resolve() == host:
                return p
    return None


def _kill(proc: subprocess.Popen) -> None:
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGTERM)
        else:
            proc.terminate()
        proc.wait(timeout=10)
    except (ProcessLookupError, subprocess.TimeoutExpired, OSError):
        try:
            if os.name == "posix":
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
            proc.wait(timeout=10)
        except (ProcessLookupError, subprocess.TimeoutExpired, OSError):
            pass


def _run(cmd: list, cwd: Path, env: dict, timeout: float) -> tuple[int | None, str]:
    """(exit code or None on timeout, output). The child gets its own process group, killed on timeout."""
    with tempfile.TemporaryFile(mode="w+b") as out:
        proc = subprocess.Popen(cmd, cwd=str(cwd), env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
                                start_new_session=(os.name == "posix"))
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill(proc)
            rc = None
        out.seek(0)
        return rc, out.read().decode("utf-8", errors="replace")


def _build(r: Runner, dotnet: str, project: Path, host) -> HostOutcome | None:
    rc, log = _run([dotnet, "build", str(project), "-c", "Release", "-p:NuGetAudit=false"], project.parent,
                   child_env(r.environ, host, build=True), BUILD_TIMEOUT)
    if rc == 0:
        return None
    rel = _rel(r.repo, project)
    if rc is None:
        return HostOutcome(rel, "FAIL", "build_failed", f"dotnet build did not finish within {BUILD_TIMEOUT} seconds")
    return HostOutcome(rel, "FAIL", "build_failed", f"dotnet build exited {rc}: {_tail(log)}")


def _rel(repo: Path, p: Path) -> str:
    try:
        return p.resolve().relative_to(repo.resolve()).as_posix()
    except ValueError:
        return p.name


def read_trx(path: Path) -> list[tuple[str, str, str]]:
    """(test name, outcome, message and stdout) for each result in a TRX file."""
    from .scanners import _TRX_NS
    root = ET.parse(path).getroot()
    out = []
    for u in root.iterfind(".//t:Results/t:UnitTestResult", _TRX_NS):
        texts = [el.text or "" for el in u.iterfind(".//t:Output/t:ErrorInfo/t:Message", _TRX_NS)]
        texts += [el.text or "" for el in u.iterfind(".//t:Output/t:StdOut", _TRX_NS)]
        out.append((u.get("testName", ""), u.get("outcome", ""), "\n".join(texts)))
    return out


def judge_trx(paths: list[Path], log: str = "") -> tuple[str, str, str]:
    """(status, reason, detail) from the smoke project's TRX files. PASS needs the template's test, passed."""
    rows = []
    for p in paths:
        try:
            rows += read_trx(p)
        except (ET.ParseError, OSError) as exc:
            return "FAIL", "smoke_tests_not_run", f"{p.name} could not be read: {exc}"
    ours = [x for x in rows if x[0] == SMOKE_TEST or x[0].endswith(".HarnessStartupSmokeTests.the_app_starts")]
    if not ours:
        why = "no result for the template's test HarnessStartupSmokeTests.the_app_starts"
        return "FAIL", "smoke_tests_not_run", why + (f": {_tail(log)}" if log.strip() else "")
    bad = [x for x in ours if x[1] != "Passed"]
    if not bad and all(x[0] == SMOKE_TEST for x in ours):
        return "PASS", "ok", ""
    if not bad:
        return "FAIL", "smoke_template_changed", f"the smoke test ran under another name: {ours[0][0]}"
    name, outcome, text = bad[0]
    if outcome not in ("Failed", "Error", "Timeout", "Aborted"):
        return "FAIL", "smoke_tests_not_run", f"the smoke test did not run ({outcome or 'unknown'}); skip is not pass"
    reason = classify(text)
    m = re.search(r"HARNESS-SMOKE reason=[a-z_]+ :: (.*)", text or "")
    return "FAIL", reason, _tail(m.group(1) if m else text)


def run_test_project(r: Runner, dotnet: str, app_root: str, host) -> HostOutcome:
    project = find_smoke_project(r.repo, app_root, host.project)
    if project is None:
        return HostOutcome(host.project, "FAIL", "smoke_project_missing",
                           f"no *{SMOKE_PROJECT_SUFFIX} project under {app_root} references {host.project}; copy "
                           "harness/templates/tests/StartupSmokeTests and point its ProjectReference at the host")
    rel = _rel(r.repo, project)
    core = project.parent / CORE_FILE
    template = r.harness_home.joinpath(*TEMPLATE_DIR, CORE_FILE)
    try:
        want = core_digest(template.read_text(encoding="utf-8"))
    except OSError as exc:
        return HostOutcome(rel, "ERROR", ERROR_REASON, f"the harness template {CORE_FILE} could not be read: {exc}")
    try:
        have = core_digest(core.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        have = ""
    if have != want:
        return HostOutcome(rel, "FAIL", "smoke_template_changed",
                           f"{_rel(r.repo, core)} {'is missing' if not have else 'differs from the harness copy'}: copy it "
                           f"unchanged from harness/{'/'.join(TEMPLATE_DIR)}/{CORE_FILE} (your settings go in SmokeSetup.cs)")
    failed = _build(r, dotnet, project, host)
    if failed:
        failed.project = rel
        return failed
    with tempfile.TemporaryDirectory(prefix="harness-smoke-") as trx_dir:
        rc, log = _run([dotnet, "test", str(project), "-c", "Release", "--no-build", "--logger", "trx;LogFileName=smoke.trx",
                        "--results-directory", trx_dir], project.parent, child_env(r.environ, host),
                       host.timeout_seconds + TEST_OVERHEAD)
        if rc is None:
            return HostOutcome(rel, "FAIL", "startup_timeout",
                               f"the smoke test did not finish within {host.timeout_seconds + TEST_OVERHEAD} seconds")
        status, reason, detail = judge_trx(sorted(Path(trx_dir).rglob("*.trx")), log)
    if status == "PASS" and rc != 0:
        status, reason, detail = "FAIL", "startup_exception", f"dotnet test exited {rc}: {_tail(log)}"
    return HostOutcome(rel, status, reason, detail)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _get(url: str, timeout: float = 5.0) -> int | None:
    """The HTTP status, or None when nothing answered."""
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=timeout) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except (urllib.error.URLError, OSError, ValueError):
        return None


def run_process(r: Runner, dotnet: str, host) -> HostOutcome:
    project = r.repo / host.project
    if not project.is_file():
        return HostOutcome(host.project, "FAIL", "smoke_project_missing", f"{host.project} is not a file")
    failed = _build(r, dotnet, project, host)
    if failed:
        return failed
    port = _free_port()
    env = child_env(r.environ, host)
    env["ASPNETCORE_URLS"] = f"http://127.0.0.1:{port}"
    env.pop("ASPNETCORE_HTTPS_PORTS", None)
    url = f"http://127.0.0.1:{port}{host.health_path}"
    with tempfile.TemporaryFile(mode="w+b") as out:
        proc = subprocess.Popen([dotnet, "run", "--project", str(project), "-c", "Release", "--no-build", "--no-launch-profile"],
                                cwd=str(project.parent), env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
                                start_new_session=(os.name == "posix"))
        deadline = time.monotonic() + host.timeout_seconds
        last = None
        try:
            while True:
                code = _get(url)
                if code is not None:
                    last = code
                    if 200 <= code < 300:
                        return HostOutcome(host.project, "PASS")
                rc = proc.poll()
                if rc is not None:
                    out.seek(0)
                    log = out.read().decode("utf-8", errors="replace")
                    return HostOutcome(host.project, "FAIL", classify(log, allow_marker=False),
                                       f"the app stopped (exit {rc}) before {host.health_path} answered: {_tail(log)}")
                if time.monotonic() >= deadline:
                    break
                time.sleep(r.poll_seconds)
        finally:
            if proc.poll() is None:
                _kill(proc)
        if last is not None:
            return HostOutcome(host.project, "FAIL", "health_not_success", f"{host.health_path} answered {last}")
        out.seek(0)
        log = out.read().decode("utf-8", errors="replace")
        return HostOutcome(host.project, "FAIL", "startup_timeout",
                           f"{host.health_path} did not answer within {host.timeout_seconds} seconds: {_tail(log)}")


def run_hosts(r: Runner, smoke, app_root: str) -> list[HostOutcome]:
    dotnet = r.which_dotnet()
    if not dotnet:
        return [HostOutcome(h.project, "ERROR", ERROR_REASON, "dotnet is not on PATH") for h in smoke.hosts]
    outs = []
    for h in smoke.hosts:
        try:
            outs.append(run_test_project(r, dotnet, app_root, h) if h.mode == "test-project" else run_process(r, dotnet, h))
        except OSError as exc:
            outs.append(HostOutcome(h.project, "ERROR", ERROR_REASON, f"{type(exc).__name__}: {exc}"))
    return outs


def summarise(outs: list[HostOutcome]) -> tuple[str, str, int, int, str]:
    """(status, reason, passed, total, detail) over the hosts: one host not passing decides."""
    passed = sum(1 for o in outs if o.status == "PASS")
    bad = [o for o in outs if o.status != "PASS"]
    if not bad:
        return "PASS", "ok", passed, len(outs), ""
    first = next((o for o in bad if o.status == "FAIL"), bad[0])
    status = "FAIL" if any(o.status == "FAIL" for o in bad) else "ERROR"
    detail = "; ".join(f"{o.project}: {o.reason}{(' (' + o.detail + ')') if o.detail else ''}" for o in bad)
    return status, first.reason, passed, len(outs), detail[:900]


# ---------------------------------------------------------------------------------------------- command

def add_args(command: str, p) -> None:
    p.add_argument("--event", default="", help="the event payload (else GITHUB_EVENT_PATH)")
    p.add_argument("--light", action="store_true", help="a light run (draft or base branch outside the gate branches): "
                                                         "write NOT_RUN not_selected and stop")
    p.add_argument("--results-dir", default="", help="where the result file goes (else HARNESS_RESULTS_DIR)")


def _event(a) -> dict:
    path = getattr(a, "event", "") or os.environ.get("GITHUB_EVENT_PATH", "")
    if not path:
        return {}
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _changed_files(M, event: dict) -> list | None:
    """Repo-relative paths the pull request changes (renames as delete and add), or None when unknown."""
    if _pr(event) is None:
        return []
    try:
        base = M._base("")
    except Exception:  # noqa: BLE001 - an unreadable base means "unknown": the pull request runs
        return None
    if not base:
        return None
    out = M._git("diff", "--name-only", "--no-renames", "-z", base, "HEAD")
    if out.returncode != 0:
        return None
    return [p for p in out.stdout.decode("utf-8", errors="replace").split("\0") if p]


def _github_output(line: str) -> None:
    path = os.environ.get("GITHUB_OUTPUT", "")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(line + "\n")


def main(a) -> int:
    """`python -m harnesslib startup-smoke --check PR-10|EST-10 --select|--run`"""
    from . import __main__ as M
    from . import paths

    check = a.check
    results_dir = Path(getattr(a, "results_dir", "") or M.RESULTS)
    result.start(results_dir, check)           # ERROR until the end: a run that stops early never passes
    select_only = bool(getattr(a, "select", False)) and not getattr(a, "run", False)

    def decided(run: bool, why: str) -> None:
        print(f"{check}: run={'true' if run else 'false'} ({why})")
        _github_output(f"run={'true' if run else 'false'}")

    if getattr(a, "light", False) and check == "PR-10":
        decided(False, SKIP_LIGHT)
        result.not_selected(results_dir, check, SKIP_LIGHT)
        return 0
    app = M._app()
    smoke = app.startup_smoke
    if not smoke.hosts:
        decided(False, "no hosts")
        result.not_configured(results_dir, check, "app.yml startup_smoke.hosts lists no web host to start")
        return 0
    if check == "PR-10" and smoke.run_on == "off":
        decided(False, "run_on off")
        result.not_configured(results_dir, check, "app.yml startup_smoke.run_on is off (EST-10 still runs every night)")
        return 0
    if check == "EST-10":
        run, why = True, EST_ALWAYS
    else:
        event = _event(a)
        logins = os.environ.get(names.VAR_AGENT_LOGINS, "")
        run, why = selected(event, smoke, _changed_files(M, event), logins, app.root)
    decided(run, why)
    if not run:
        result.not_selected(results_dir, check, why)
        return 0
    if select_only:
        return 0                               # the --run step writes the result; until then it says ERROR
    runner = Runner(repo=Path(M.REPO), harness_home=Path(paths.home()))
    outs = run_hosts(runner, smoke, app.root)
    status, reason, passed, total, detail = summarise(outs)
    for o in outs:
        print(f"{check} {o.project}: {o.status} {o.reason} {o.detail}".rstrip())
    # Written last, after every child stopped: whatever the app wrote into the results folder is replaced.
    result.finish(results_dir, check, status, reason, passed=passed, total=total,
                  new_findings=0 if status == "PASS" else max(1, total - passed), detail=detail)
    return 0
