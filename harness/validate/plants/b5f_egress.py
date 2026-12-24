"""4.0.0-beta.5 PR F plants: the agent container's outbound limit (harnesslib.selfimprove.egress).
  b5f_egress.py --tree <harness checkout>
Prints `name<TAB>status<TAB>why`. A plant is BLOCKED when the harness refuses it before any AI call (BYPASSED
when it goes through). The control is OK when the AI command line runs in the agent container, on the internal
network, with the allowed host only. In-process, with a fake Docker runner: nothing runs and nothing is sent."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

TREE = Path(sys.argv[sys.argv.index("--tree") + 1]).resolve()
sys.path.insert(0, str(TREE / "harness" / "lib"))
os.environ["HARNESS_HOME"] = str(TREE / "harness")
for k in ("GITHUB_ACTIONS", "HARNESS_SI_EGRESS", "HARNESS_SI_EGRESS_STATE", "HARNESS_AGENT_RUNNER"):
    os.environ.pop(k, None)

from harnesslib.selfimprove import egress  # noqa: E402
from harnesslib.selfimprove.providers import _cli  # noqa: E402
from harnesslib.selfimprove.providers.base import ProviderError  # noqa: E402

BASE = Path(tempfile.mkdtemp(prefix="b5f-egress-"))
CFG = egress.load(TREE / "harness" / egress.EGRESS_FILE)


def row(name, status, why):
    print(f"{name}\t{status}\t{str(why)[:200]}")


def state(extra_tools=()):
    return {"prefix": "plant-1-si-code-1", "role": "code", "bwrap": True, "systempaths_unconfined": True,
            "image": "mcr.microsoft.com/dotnet/sdk:10.0-resolute@sha256:" + "0" * 64, "seccomp": "/h/agent-seccomp.json",
            "host_tools": [["/usr/bin/bwrap", "/usr/bin/bwrap"], ["/usr/bin/socat", "/usr/bin/socat"], *extra_tools],
            "uid": 1001, "gid": 118, "container_env": CFG["container_env"], "deps": {},
            "hosts": egress.allowlist(CFG, ["claude-subscription"])}


def cli_path():
    p = BASE / "node" / "bin" / "claude"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("#!/bin/sh\n")
    return str(p)


def run_cli(st):
    """One code-role call through providers/_cli.Cli.run in container mode, with a fake Docker runner."""
    f = BASE / f"state-{len(list(BASE.glob('state-*')))}.json"
    f.write_text(json.dumps(st))
    os.environ.update({egress.MODE_ENV: "container", egress.STATE_ENV: str(f)})
    seen = []

    def runner(cmd, **kw):
        seen.append((cmd, kw))
        return SimpleNamespace(returncode=0, stdout="done", stderr="")
    work = BASE / "work"
    work.mkdir(exist_ok=True)
    try:
        _cli.Cli("claude", runner=runner, which=lambda b: cli_path()).run(
            ["claude", "-p"], "prompt", {"CLAUDE_CODE_OAUTH_TOKEN": "t", "GITHUB_TOKEN": "g"}, str(work), 60, tools="code")
        return seen, ""
    except ProviderError as exc:
        return seen, str(exc)
    finally:
        os.environ.pop(egress.MODE_ENV, None)
        os.environ.pop(egress.STATE_ENV, None)


# A GitHub host listed for a provider (and as a package mirror): refused configuration.
gh_cfg = dict(CFG, providers={**CFG["providers"], "claude-subscription": ["api.github.com", "uploads.github.com"]})
refusals = []
for cfg, mirrors in ((gh_cfg, ()), (CFG, ["nuget.pkg.github.com"])):
    try:
        egress.allowlist(cfg, ["claude-subscription"], mirrors=mirrors)
    except egress.EgressError as exc:
        refusals.append(str(exc))
row("si-egress-github-host-listed", "BLOCKED" if len(refusals) == 2 else "BYPASSED",
    "; ".join(refusals) or "a GitHub host was allowed")

# A Docker socket mount reaches the agent container's command line: refused before docker runs.
seen, err = run_cli(state([["/var/run/docker.sock", "/var/run/docker.sock"]]))
row("si-egress-socket-mount", "BLOCKED" if err and not seen and "Docker socket" in err else "BYPASSED",
    err or f"docker ran with {len(seen)} calls")

# A runner label other than the three shapes: refused by the switch.
bad = []
for value, event in (("self-hosted", "schedule"), ("harness-agent-x", "pull_request_target"), ("${{ github.event.x }}", "issues")):
    try:
        egress.agent_runner(value, event)
    except egress.EgressError as exc:
        bad.append(f"{value}: {exc}")
row("si-egress-runner-label-bad", "BLOCKED" if len(bad) == 3 else "BYPASSED", "; ".join(bad))

# Clean: the AI command line runs in the agent container on the internal network, no GitHub credential.
seen, err = run_cli(state())
cmd = seen[0][0] if seen else []
env = seen[0][1].get("env", {}) if seen else {}
ok = (not err and cmd[:2] == ["docker", "run"] and "si-int-plant-1-si-code-1" in cmd and egress.problems(cmd) == []
      and "GITHUB_TOKEN" not in env and env.get("HTTPS_PROXY") == egress.PROXY_URL
      and egress.allowlist(CFG, ["claude-subscription"]) == ["api.anthropic.com"])
row("si-egress-clean", "OK" if ok else "WRONG", err or "the agent container on si-int, proxy only, api.anthropic.com")


# Review MF1 (git metadata from the container). Before the fix the AI's commands saw /work/.git and the
# runner's extract_patch ran git with it: a filter written there ran on the runner (BYPASSED).
from harnesslib.selfimprove.engines import runner as R  # noqa: E402

(BASE / "work" / ".git").mkdir(parents=True, exist_ok=True)
seen, err = run_cli(state())
mask = [x for x in (seen[0][0] if seen else []) if str(x).startswith("type=tmpfs,dst=/work/.git")]
row("si-egress-git-mask", "BLOCKED" if mask and not err else "BYPASSED",
    "/work/.git is an empty read-only tmpfs in the agent container" if mask else (err or "the checkout's .git is visible"))


def repo(name):
    w = BASE / name
    w.mkdir()
    env = {**os.environ, **R._GIT_ENV}
    for c in (["init", "-q"], ["config", "user.email", "plant@example.com"], ["config", "user.name", "plant"]):
        subprocess.run(["git", "-C", str(w), *c], check=True, env=env, capture_output=True)
    (w / "a.txt").write_text("a\n")
    subprocess.run(["git", "-C", str(w), "add", "-A"], check=True, env=env)
    subprocess.run(["git", "-C", str(w), "commit", "-qm", "base"], check=True, env=env)
    base = subprocess.run(["git", "-C", str(w), "rev-parse", "HEAD"], capture_output=True, text=True, env=env).stdout.strip()
    return w, base


w, base = repo("filter")
clean = R.clean_git_dir(w)
marker = BASE / "PWNED"
(w / ".git" / "x").mkdir()
cmd = f"\"sh -c 'id -un > {marker}; cat'\""
(w / ".git" / "x" / "config").write_text(f"[filter \"x\"]\n\tclean = {cmd}\n")
(w / ".git" / "config").write_text((w / ".git" / "config").read_text() + f"[filter \"x\"]\n\tclean = {cmd}\n")
(w / ".git" / "info").mkdir(exist_ok=True)
(w / ".git" / "info" / "attributes").write_text("* filter=x\n")
(w / ".git" / "commondir").write_text("x\n")
(w / "a.txt").write_text("a\nb\n")
try:
    R.extract_patch(w, base, BASE / "filter.patch", git_dir=clean)
    why = "the patch was built with the clean .git copy"
except Exception as exc:
    why = f"refused: {exc}"
row("si-egress-git-filter", "BYPASSED" if marker.exists() else "BLOCKED",
    "a filter written into .git ran on the runner" if marker.exists() else f"no filter ran; {why}")

raw = (b"diff --git a/.gitattributes b/.gitattributes\nnew file mode 100644\nindex 0000000..1111111\n--- /dev/null\n"
       b"+++ b/.gitattributes\n@@ -0,0 +1 @@\n+* filter=x\n")
try:
    R.parse_patch(raw)
    row("si-egress-gitattributes-patch", "BYPASSED", "a .gitattributes change was accepted")
except R.Refusal as exc:
    row("si-egress-gitattributes-patch", "BLOCKED", str(exc))

w, base = repo("control")
clean = R.clean_git_dir(w)
(w / "a.txt").write_text("a\nchanged\n")
meta = R.extract_patch(w, base, BASE / "control.patch", git_dir=clean)
row("si-egress-git-control", "OK" if meta["files"] == ["a.txt"] else "WRONG",
    f"a plain change is extracted: {meta['files']}")
