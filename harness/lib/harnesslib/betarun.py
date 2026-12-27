"""The beta run (4.0.0-beta.7, the beta group, PR B): agent-built checks that only warn.

A beta check is one fragment under a beta root (`harness/beta/checks.d/<id>.yml`, policy.load_registry,
plan J1). It never feeds a verdict: no gate expects it, its result in a gate artifact is refused
(HX-RESULTS), and this run writes nothing under harness-out/. The caller's `beta` job calls
.github/workflows/beta.yml after the gate passed, on a ready pull request only, with no secret.

  python -m harnesslib.betarun count [--github-output FILE]
  python -m harnesslib.betarun run --repo DIR --out DIR [--base-ref REF] [--summary FILE]

count   How many beta checks this run would start (the gate's policy job writes it as `beta-count`; the
        caller's `beta` job is skipped at 0, plan J7). The harness repo runs the beta checks of the tree
        under test; a product repo runs the beta checks of its pinned harness only on the beta channel
        (`.harness/updates.yml` `harness_channel: beta`), so a stable repo's count is 0 (plan J8).
run     Each beta check in its own container: no network, no environment but HOME, every capability
        dropped, a read-only root, the repository and the beta root mounted read only, one empty output
        folder writable, a time limit each and for the whole run. A check that crashes, times out or is
        missing is a notice. Findings are warnings; the job summary lists the new ones (in a file the pull
        request changed) and counts the rest. Always exit 0.

The kinds (plan J5), by the fragment's `runner`, under the check's beta root:

| runner  | Files                                   | Container                                   |
|---------|-----------------------------------------|---------------------------------------------|
| module  | lib/<package>/<module>.py (one file)    | the pinned Python image (harness/images/egress-proxy), `python3 -I -B /beta/lib/<package>/<module>.py --repo /repo --out /out/findings.json`, no environment; isolated mode keeps every other beta file off its import path, so it runs its one file and Python's standard library only; it writes {"findings": [{"file", "line", "message"}]} |
| semgrep | rules/semgrep/<ID>/ (rule files)        | the pinned Semgrep image, those rules only  |
| checkov | rules/checkov/<ID>/ (custom checks)     | the pinned Checkov image, those check ids only (a copy of the folder with the __init__.py Checkov needs) |

<package> is MODULE_PACKAGE and <module> the id in lower case with `_` for `-` (BETA-X-1: beta_x_1). Core
code never imports beta code: this module only names the folder it mounts into a container.

Each check runs only its own files (review S6): one module file, or the rule files of rules/<runner>/<ID>/
(Checkov: only the ids that folder declares). A file added for another check cannot change what this one
reports. Within one check's folder a rule id may still repeat, or a Checkov file may carry the id of a
built-in check: graduating a check compares its ids with the core rules.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

RUNNERS = ("module", "semgrep", "checkov")
# The package folder of the module checks under a beta root's lib/ (plan J1). Only named here, to run it in a
# container; no core module imports it (test_400_b7a_registry.test_no_core_module_imports_betachecks).
MODULE_PACKAGE = "betachecks"
# The pinned image of each runner (a folder of harness/images; versions.JOB_IMAGES["beta"] lists the same).
IMAGES = {"module": "egress-proxy", "semgrep": "semgrep", "checkov": "checkov"}
CHECK_TIMEOUT_S = 120
RUN_BUDGET_S = 300           # well under the job's 10 minutes (setup and image pulls come first)
MAX_REPORT_BYTES = 5_000_000
MAX_FINDINGS = 1000          # read per check
SHOWN_NEW = 50               # new findings listed per check in the summary
ANNOTATIONS = 10             # warning annotations per check (GitHub shows 10 per step)
_CHECKOV_ID = re.compile(r"""\bid\s*=\s*["']([A-Z][A-Z0-9_]{2,60})["']""")


@dataclass
class Result:
    id: str
    runner: str
    status: str = "ran"          # ran | crashed | timed_out | missing | no_image | skipped
    detail: str = ""
    findings: list = field(default_factory=list)
    new: list = field(default_factory=list)
    seconds: float = 0.0

    def to_json(self) -> dict:
        return {"id": self.id, "runner": self.runner, "status": self.status, "detail": self.detail,
                "findings": len(self.findings), "new_findings": len(self.new), "new": self.new[:SHOWN_NEW],
                "seconds": round(self.seconds, 1)}


# ---------------------------------------------------------------- which checks run (J7, J8)


def _home(home) -> Path:
    from . import paths
    return Path(home) if home is not None else paths.home()


def _channel() -> str:
    from . import guards
    return guards.repo_channel()


def checks(home=None, central: bool | None = None, channel: str | None = None) -> list:
    """The beta checks this run starts, sorted by id. The harness repo: every beta check of the tree. A
    product repo: none unless its harness channel is beta (J8). Raises policy.PolicyError on a bad registry."""
    from . import paths, policy
    reg = policy.load_registry(_home(home) / "config" / "checks.yml")
    if not reg.beta:
        return []
    if central is None:
        central = paths.is_central()
    if not central and (channel if channel is not None else _channel()) != "beta":
        return []
    return [reg.beta[k] for k in sorted(reg.beta)]


def count(home=None, central: bool | None = None, channel: str | None = None) -> tuple[int, str]:
    """(number of beta checks to run, why), for the policy job's `beta-count` output."""
    from . import policy
    try:
        found = checks(home, central, channel)
    except policy.PolicyError as exc:
        return 0, f"the check registry cannot be read ({' '.join(str(exc).split())[:200]}); the gate reports it"
    if found:
        return len(found), f"{len(found)} beta check(s): {', '.join(c.id for c in found)}"
    try:
        reg = policy.load_registry(_home(home) / "config" / "checks.yml")
    except policy.PolicyError:
        reg = None
    if reg is not None and reg.beta:
        return 0, f"none: {len(reg.beta)} beta check(s) in the harness, but this repo is on the stable channel"
    return 0, "none: no beta check is registered"


# ---------------------------------------------------------------- one container


def scan_user() -> str:
    """The containers run as this process's own uid:gid, never root (as root, locally: 65534)."""
    uid, gid = os.getuid(), os.getgid()
    return "65534:65534" if uid == 0 else f"{uid}:{gid}"


def docker_argv(image: str, repo: Path, beta_root: Path, out: Path, name: str, entrypoint: str, command: list,
                env: tuple = ()) -> list:
    """The one `docker run` line every beta check runs with (the image's own entrypoint is never used). env:
    extra NAME=value pairs (fixed values only; never a token). Nothing of the runner's environment is passed on."""
    argv = ["docker", "run", "--rm", "--pull", "never", "--name", name, "--network", "none", "--read-only",
            "--tmpfs", "/tmp:rw,nosuid,nodev,size=512m", "-e", "HOME=/tmp", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--pids-limit", "256", "--memory", "2g", "--log-driver", "none",
            "--user", scan_user(),
            "-v", f"{Path(repo).resolve()}:/repo:ro", "-v", f"{Path(beta_root).resolve()}:/beta:ro",
            "-v", f"{Path(out).resolve()}:/out", "-w", "/tmp", "--entrypoint", entrypoint]
    for e in env:
        argv += ["-e", e]
    return argv + [image, *command]


def module_name(check_id: str) -> str:
    return check_id.lower().replace("-", "_")


def _inside(root: Path, p: Path) -> bool:
    """p sits under the beta root and no part of the way there is a link (review N2)."""
    try:
        return p.resolve() == root.resolve() / p.relative_to(root)
    except (OSError, ValueError):
        return False


def plan(check, beta_root: Path) -> tuple[str, list, tuple, str]:
    """(entrypoint, arguments, env, why not) for one check; why not is '' when it can run."""
    root = Path(beta_root)
    if check.runner == "module":
        mod = module_name(check.id)
        f = root / "lib" / MODULE_PACKAGE / f"{mod}.py"
        if not f.is_file() or not _inside(root, f):
            return "", [], (), f"no lib/{MODULE_PACKAGE}/{mod}.py under the beta root"
        # -I: no PYTHON* variable, no user site, and the script's own folder off sys.path, so no other file
        # under the beta root reaches this check (review S6).
        return ("python3", ["-I", "-B", f"/beta/lib/{MODULE_PACKAGE}/{mod}.py", "--repo", "/repo", "--out", "/out/findings.json"],
                (), "")
    if check.runner == "semgrep":
        d = root / "rules" / "semgrep" / check.id
        if not d.is_dir() or not _inside(root, d) or not any(x.is_file() and not x.is_symlink() for x in d.glob("*.y*ml")):
            return "", [], (), f"no rule files in rules/semgrep/{check.id}/ under the beta root"
        return ("semgrep", ["scan", "--config", f"/beta/rules/semgrep/{check.id}", "--metrics=off",
                 "--disable-version-check", "--disable-nosem", "--quiet", "--json", "--output", "/out/semgrep.json", "/repo"],
                (), "")
    if check.runner == "checkov":
        d = root / "rules" / "checkov" / check.id
        files = [x for x in sorted(d.glob("*.py")) if x.is_file() and not x.is_symlink()] if d.is_dir() and _inside(root, d) else []
        ids = sorted({m.group(1) for p in files
                      for m in _CHECKOV_ID.finditer(p.read_text(encoding="utf-8", errors="replace"))})
        if not ids:
            return "", [], (), f"no custom check (a `id = \"CKV_...\"` line) in rules/checkov/{check.id}/ under the beta root"
        return ("checkov", ["-d", "/repo", "--external-checks-dir", f"/beta/rules/checkov/{check.id}", "--check", ",".join(ids),
                 "--compact", "--soft-fail", "--skip-download", "-o", "json"], (), "")
    return "", [], (), f"unknown runner {check.runner!r}"


def checkov_root(src: Path, dest: Path, check_id: str) -> Path:
    """A copy of one check's Checkov folder (its plain *.py files) with the empty __init__.py Checkov needs to
    load custom checks, laid out as a beta root (rules/checkov/<ID>/), to mount read only in its place."""
    d = dest / "rules" / "checkov" / check_id
    d.mkdir(parents=True, exist_ok=True)
    for f in sorted(Path(src).glob("*.py")):
        if f.is_file() and not f.is_symlink() and f.name != "__init__.py":
            (d / f.name).write_bytes(f.read_bytes())
    (d / "__init__.py").write_text("", encoding="utf-8")
    return dest


def image_for(runner: str, home=None) -> str:
    """The pinned image of a runner: the job's *_IMAGE variable (setup-job.sh: the mirror copy) when it has
    the pin's digest, else the pin itself. '' when there is no pin."""
    from . import versions
    tool = IMAGES.get(runner, "")
    var = tool.upper().replace("-", "_") + "_IMAGE"
    try:
        pin = versions.image_pins(_home(home) / "images").get(var, "")
    except Exception:  # noqa: BLE001 - no pins: the check reports no_image
        return ""
    have = os.environ.get(var, "").strip()
    if pin and have and "@" in have and have.rsplit("@", 1)[1] == pin.rsplit("@", 1)[1]:
        return have
    return pin


# ---------------------------------------------------------------- findings


_REL = re.compile(r"^[A-Za-z0-9._@+-][A-Za-z0-9._@+ /-]{0,400}$")


def _rel(p) -> str:
    s = str(p or "").strip()
    for pre in ("/repo/", "/repo", "./"):
        if s.startswith(pre):
            s = s[len(pre):]
    s = s.lstrip("/")
    if not s or not _REL.match(s) or ".." in s.split("/"):
        return ""
    return s


def _line(v) -> int:
    try:
        n = int(v)
    except (TypeError, ValueError):
        return 0
    return n if 0 < n < 10_000_000 else 0


def _text(v, cap: int = 300) -> str:
    return " ".join("".join(ch if ch.isprintable() else " " for ch in str(v or "")).split())[:cap]


def _finding(file, line, message, rule="") -> dict | None:
    f = _rel(file)
    if not f:
        return None
    return {"file": f, "line": _line(line), "message": _text(message) or "finding", "rule": _text(rule, 120)}


def parse(runner: str, out: Path, stdout: bytes) -> list:
    """The findings of one run, as [{file, line, message, rule}]. Raises ValueError on an unreadable report."""
    if runner == "checkov":
        raw = stdout[:MAX_REPORT_BYTES]
    else:
        f = out / ("findings.json" if runner == "module" else "semgrep.json")
        if not f.is_file() or f.is_symlink():
            raise ValueError(f"no report ({f.name})")
        if f.stat().st_size > MAX_REPORT_BYTES:
            raise ValueError(f"the report is larger than {MAX_REPORT_BYTES} bytes")
        raw = f.read_bytes()
    data = json.loads(raw.decode("utf-8", "replace") or "null")
    items: list = []
    if runner == "module":
        if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
            raise ValueError('the report is not {"findings": [...]}')
        items = [_finding(x.get("file"), x.get("line"), x.get("message"), x.get("rule"))
                 for x in data["findings"][:MAX_FINDINGS] if isinstance(x, dict)]
    elif runner == "semgrep":
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise ValueError("the semgrep report has no results list")
        for r in data["results"][:MAX_FINDINGS]:
            if isinstance(r, dict):
                items.append(_finding(r.get("path"), (r.get("start") or {}).get("line"),
                                      (r.get("extra") or {}).get("message"), str(r.get("check_id", "")).rsplit(".", 1)[-1]))
    elif runner == "checkov":
        reports = data if isinstance(data, list) else [data]
        for rep in reports:
            if not isinstance(rep, dict):
                raise ValueError("the checkov report is not an object")
            for r in ((rep.get("results") or {}).get("failed_checks") or [])[:MAX_FINDINGS]:
                if isinstance(r, dict):
                    lines = r.get("file_line_range") or [0]
                    items.append(_finding(r.get("file_path"), lines[0] if isinstance(lines, list) and lines else 0,
                                          r.get("check_name"), r.get("check_id")))
    return [x for x in items if x][:MAX_FINDINGS]


def changed_files(repo: Path, base_ref: str) -> set | None:
    """The files the pull request changed (base_ref..HEAD), or None when git cannot tell."""
    if not base_ref:
        return None
    try:
        p = subprocess.run(["git", "-C", str(repo), "diff", "--name-only", "--no-renames", "-z", base_ref, "HEAD"],
                           capture_output=True, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if p.returncode != 0:
        return None
    return {x for x in p.stdout.decode("utf-8", "replace").split("\0") if x}


# ---------------------------------------------------------------- the run


def run_one(check, beta_root: Path, repo: Path, work: Path, home=None, timeout: float = CHECK_TIMEOUT_S,
            runner=subprocess.run) -> Result:
    res = Result(check.id, check.runner)
    entrypoint, command, env, why = plan(check, beta_root)
    if why:
        res.status, res.detail = "missing", why
        return res
    image = image_for(check.runner, home)
    if not image:
        res.status, res.detail = "no_image", f"no pinned image for the {check.runner} runner"
        return res
    out = work / check.id
    try:
        return _start(res, check, beta_root, repo, work, out, image, entrypoint, command, env, timeout, runner)
    finally:
        shutil.rmtree(out, ignore_errors=True)       # nothing a check wrote outlives its parse
        shutil.rmtree(work / f"{check.id}.root", ignore_errors=True)


def _start(res, check, beta_root, repo, work, out, image, entrypoint, command, env, timeout, runner) -> Result:
    out.mkdir(parents=True, exist_ok=True)
    if check.runner == "checkov":
        beta_root = checkov_root(Path(beta_root) / "rules" / "checkov" / check.id, work / f"{check.id}.root", check.id)
    if os.getuid() == 0:
        os.chown(out, 65534, 65534)   # the container's user (scan_user) writes here, nobody else
        os.chmod(out, 0o700)
    name = f"harness-beta-{secrets.token_hex(6)}"
    t0 = time.monotonic()
    try:
        p = runner(docker_argv(image, repo, beta_root, out, name, entrypoint, command, env), capture_output=True,
                   timeout=timeout)
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)
        res.status, res.detail, res.seconds = "timed_out", f"stopped after {int(timeout)} s", time.monotonic() - t0
        return res
    except OSError as exc:
        res.status, res.detail = "crashed", f"docker did not start: {type(exc).__name__}"
        return res
    res.seconds = time.monotonic() - t0
    return _read(res, check, out, p)


def _read(res: Result, check, out: Path, p) -> Result:
    stdout = p.stdout if isinstance(p.stdout, bytes) else str(p.stdout or "").encode()
    stderr = p.stderr if isinstance(p.stderr, bytes) else str(p.stderr or "").encode()
    try:
        res.findings = parse(check.runner, out, stdout)
    except (ValueError, OSError, json.JSONDecodeError, TypeError, AttributeError) as exc:
        res.status = "crashed"
        res.detail = f"exit {p.returncode}: {_text(exc, 160)}; {_text(stderr.decode('utf-8', 'replace')[-300:], 200)}"
        return res
    if p.returncode not in (0, 1):     # semgrep and checkov exit 1 when they found something
        res.detail = f"exit {p.returncode} (findings read)"
    return res


def run(repo: Path, work: Path, base_ref: str = "", home=None, central: bool | None = None, channel: str | None = None,
        runner=subprocess.run, budget: float = RUN_BUDGET_S) -> list:
    """Every selected beta check, one container each, within the run's budget. Never raises for a check."""
    from . import policy
    reg_sources: dict = {}
    try:
        selected = checks(home, central, channel)
        reg_sources = policy.load_registry(_home(home) / "config" / "checks.yml").sources
    except policy.PolicyError as exc:
        return [Result("-", "-", "crashed", f"the check registry cannot be read: {_text(exc, 200)}")]
    changed = changed_files(repo, base_ref)
    work.mkdir(parents=True, exist_ok=True)
    start, out = time.monotonic(), []
    for c in selected:
        left = budget - (time.monotonic() - start)
        if left < 10:
            out.append(Result(c.id, c.runner, "skipped", "the run's time budget is used up"))
            continue
        src = reg_sources.get(c.id)
        if not src:
            out.append(Result(c.id, c.runner, "missing", "the registry does not say where this beta check is"))
            continue
        beta_root = Path(src).parent.parent
        try:
            r = run_one(c, beta_root, repo, work, home, min(CHECK_TIMEOUT_S, left), runner)
        except Exception as exc:  # noqa: BLE001 - a beta check never fails the run
            r = Result(c.id, c.runner, "crashed", f"{type(exc).__name__}: {_text(exc, 160)}")
        r.new = [f for f in r.findings if changed is None or f["file"] in changed]
        out.append(r)
    return out


# ---------------------------------------------------------------- what people see


def _cell(s: str) -> str:
    from . import mdsafe
    return mdsafe.text(_text(s, 200), 200)


def summary(results: list, changed_known: bool = True) -> str:
    from . import mdsafe
    lines = ["### Beta checks (beta): warnings only, never part of a verdict", ""]
    if not results:
        return "\n".join(lines + ["No beta check ran.", ""])
    scope = "in a file this pull request changed" if changed_known else "(the changed files could not be read: all findings)"
    lines += [f"New findings are the ones {scope}. A person graduates a beta check to the gate; until then it only warns.", "",
              "| Check | Runner | Status | New findings | All findings | Detail |", "|---|---|---|---|---|---|"]
    for r in results:
        lines.append(f"| {_cell(r.id)} | {r.runner} | {r.status} | {len(r.new)} | {len(r.findings)} | {_cell(r.detail)} |")
    for r in results:
        if not r.new:
            continue
        lines += ["", f"**{_cell(r.id)}**: {len(r.new)} new finding(s)", ""]
        for f in r.new[:SHOWN_NEW]:
            lines.append(f"- {mdsafe.code(f['file'], 200)}" + (f" line {f['line']}" if f["line"] else "") + f": {_cell(f['message'])}")
        if len(r.new) > SHOWN_NEW:
            lines.append(f"- and {len(r.new) - SHOWN_NEW} more (counted in the beta-results artifact)")
    return "\n".join(lines) + "\n"


def _prop(s: str) -> str:
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A").replace(":", "%3A").replace(",", "%2C")


def _data(s: str) -> str:
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def annotations(results: list) -> list:
    """`::warning` lines for the new findings (ANNOTATIONS per check) and `::notice` for a check that did not run."""
    out = []
    for r in results:
        if r.status != "ran":
            out.append(f"::notice title={_prop('Beta check ' + _text(r.id, 40))}::{_data(r.status + ': ' + _text(r.detail, 200))}")
        for f in r.new[:ANNOTATIONS]:
            loc = f"file={_prop(f['file'])}" + (f",line={f['line']}" if f["line"] else "")
            out.append(f"::warning {loc},title={_prop('Beta check ' + _text(r.id, 40))}::{_data(f['message'])}")
    return out


# ---------------------------------------------------------------- command line


def _cmd_count(a) -> int:
    n, why = count()
    print(f"beta-count: {n} ({why})")
    if a.github_output:
        with open(a.github_output, "a", encoding="utf-8") as f:
            f.write(f"count={int(n)}\n")
    return 0


def _cmd_run(a) -> int:
    repo, work = Path(a.repo).resolve(), Path(a.out).resolve()
    results = run(repo, work, a.base_ref)
    changed_known = changed_files(repo, a.base_ref) is not None
    work.mkdir(parents=True, exist_ok=True)
    doc = {"version": 1, "never_a_verdict": True, "changed_files_known": changed_known,
           "checks": [r.to_json() for r in results]}
    (work / "beta-results.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    text = summary(results, changed_known)
    if a.summary:
        with open(a.summary, "a", encoding="utf-8") as f:
            f.write(text)
    for ln in annotations(results):
        print(ln)
    print(f"beta checks: {len(results)} run; {sum(len(r.new) for r in results)} new finding(s); never a verdict")
    return 0


def main(argv: list | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m harnesslib.betarun", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("count", help="how many beta checks this run starts (the policy job's beta-count)")
    c.add_argument("--github-output", default="")
    r = sub.add_parser("run", help="run each beta check in its own container; always exit 0")
    r.add_argument("--repo", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--base-ref", default="")
    r.add_argument("--summary", default="")
    a = ap.parse_args(argv)
    try:
        return _cmd_count(a) if a.cmd == "count" else _cmd_run(a)
    except Exception as exc:  # noqa: BLE001 - the beta run never fails a job
        print(f"::notice title=Beta checks::the beta run stopped: {type(exc).__name__}: {_text(exc, 200)}")
        if a.cmd == "count" and a.github_output:
            try:
                with open(a.github_output, "a", encoding="utf-8") as f:
                    f.write("count=0\n")
            except OSError:
                pass
        return 0


if __name__ == "__main__":
    sys.exit(main())
