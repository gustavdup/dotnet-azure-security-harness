"""4.0.0-beta.5 PR F plants: the agent container's outbound limit (harnesslib.selfimprove.egress).
  b5f_egress.py --tree <harness checkout>
Prints `name<TAB>status<TAB>why`. A plant is BLOCKED when the harness refuses it before any AI call (BYPASSED
when it goes through). The control is OK when the AI command line runs in the agent container, on the internal
network, with the allowed host only. In-process, with a fake Docker runner: nothing runs and nothing is sent."""
import json
import os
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
