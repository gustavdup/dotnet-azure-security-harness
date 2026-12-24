"""4.0.0-beta.5 PR F, live: the egress proxy and an agent container on the real Docker daemon. No secret and no
AI provider call: the "AI command line" is a probe script, and the only allowed host gets a bare CONNECT.

The probe stands in for the AI command line in the agent container. The checks:
- an outside name does not resolve on the internal network (no DNS exit);
- a direct connection does not leave it;
- CONNECT to api.github.com through the proxy gets 403;
- an https request to a host not on the list fails at the proxy, and plain HTTP gets 405.
Teardown then removes everything by name, prints the outbound table, and exits 2 for the refused hosts.

The agent here is the egress-proxy image (Python), not agent-base (the .NET SDK, about 1 GB): the network
does not depend on the image. Needs Docker (the selftest jobs have it; on a machine without Docker it is skipped)."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from harnesslib import versions as V
from harnesslib.selfimprove import egress

HARNESS = Path(__file__).resolve().parents[1]

pytestmark = pytest.mark.skipif(shutil.which("docker") is None or subprocess.run(
    ["docker", "info"], capture_output=True).returncode != 0, reason="needs a Docker daemon (the selftest jobs have one)")

PROBE = r"""#!/usr/bin/env python3
import json, os, socket, subprocess, sys, urllib.request
out = {}
try:
    socket.getaddrinfo("example.com", 443)
    out["dns"] = "resolved"
except OSError:
    out["dns"] = "failed"
try:
    socket.create_connection(("1.1.1.1", 443), timeout=5).close()
    out["direct"] = "connected"
except OSError:
    out["direct"] = "failed"
def connect(host):
    s = socket.create_connection(("egress-proxy", 3128), timeout=10)
    s.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
    line = s.recv(200).split(b"\r\n")[0].decode()
    s.close()
    return line.split()[1]
out["github"] = connect("api.github.com")
try:
    urllib.request.urlopen("https://example.com/", timeout=10)
    out["https_other"] = "reached"
except Exception as exc:
    out["https_other"] = type(exc).__name__
try:
    urllib.request.urlopen("http://example.com/", timeout=10)
    out["plain_http"] = "reached"
except urllib.error.HTTPError as exc:
    out["plain_http"] = exc.code
except Exception as exc:
    out["plain_http"] = type(exc).__name__
out["proxy_env"] = os.environ.get("HTTPS_PROXY", "")
out["github_token"] = os.environ.get("GITHUB_TOKEN", "absent")
out["token"] = "present" if os.environ.get("CLAUDE_CODE_OAUTH_TOKEN") else "absent"
out["stdin"] = sys.stdin.read()
try:
    open("/work/x", "w").write("x")
    out["work"] = "writable"
except OSError:
    out["work"] = "read-only"
print(json.dumps(out))
"""


@pytest.fixture
def images(monkeypatch):
    proxy = V.image_pins(HARNESS / "images")["EGRESS_PROXY_IMAGE"]
    if subprocess.run(["docker", "image", "inspect", proxy], capture_output=True).returncode != 0:
        subprocess.run(["docker", "pull", "-q", proxy], check=True, capture_output=True, timeout=600)
    monkeypatch.setenv("AGENT_BASE_IMAGE", proxy)
    monkeypatch.setenv("EGRESS_PROXY_IMAGE", proxy)
    return proxy


def test_live_agent_container_reaches_only_the_allowed_host(tmp_path, monkeypatch, images, capsys):
    monkeypatch.setenv("GITHUB_RUN_ID", f"pytest{os.getpid()}")
    monkeypatch.setenv("GITHUB_JOB", "si-roles")
    monkeypatch.setenv("HARNESS_HOME", str(HARNESS))
    monkeypatch.delenv("GITHUB_ENV", raising=False)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    rel = tmp_path / "os-release"
    rel.write_text(f'ID=ubuntu\nVERSION_ID="{egress.agent_ubuntu()}"\n')
    state_dir = tmp_path / "egress"
    cli = tmp_path / "cli" / "bin" / "probe"
    cli.parent.mkdir(parents=True)
    cli.write_text(PROBE)
    cli.chmod(0o755)
    for d in (tmp_path, tmp_path / "cli", cli.parent):
        d.chmod(0o755)
    work = tmp_path / "work"
    work.mkdir(mode=0o755)
    try:
        assert egress.main(["up", "--state", str(state_dir), "--role", "text", "--providers", "claude-subscription",
                            "--os-release", str(rel), "--no-pull"]) == 0, capsys.readouterr()
        assert "egress startup checks passed" in capsys.readouterr().out
        state = egress.load_state(str(state_dir / "state.json"))
        argv, denv = egress.container_argv(state, str(cli), [], str(work), writable=False,
                                           env={"CLAUDE_CODE_OAUTH_TOKEN": "not-a-token", "GITHUB_TOKEN": "ghs_not"})
        p = subprocess.run(argv, input="the prompt", env=denv, capture_output=True, text=True, timeout=180)
        assert p.returncode == 0, p.stderr[-800:]
        got = json.loads(p.stdout.strip().splitlines()[-1])
        assert got["dns"] == "failed" and got["direct"] == "failed" and got["github"] == "403"
        assert got["https_other"] != "reached" and got["plain_http"] == 405
        assert got["proxy_env"] == "http://egress-proxy:3128" and got["github_token"] == "absent" and got["token"] == "present"
        assert got["stdin"] == "the prompt" and got["work"] == "read-only"
    finally:
        rc = egress.main(["down", "--state", str(state_dir)])
    out = capsys.readouterr().out
    assert rc == 2 and "tried to reach example.com; nothing left the runner" in out
    assert "| `api.github.com` | 1 |" in out and "| `example.com` | 2 |" in out
    names = egress.Names(state["prefix"])
    left = subprocess.run(["docker", "ps", "-a", "--format", "{{.Names}}"], capture_output=True, text=True).stdout
    nets = subprocess.run(["docker", "network", "ls", "--format", "{{.Name}}"], capture_output=True, text=True).stdout
    assert names.proxy not in left and names.agent_prefix not in left
    assert names.internal not in nets and names.outside not in nets
