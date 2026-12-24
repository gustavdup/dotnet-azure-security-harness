"""4.0.0-beta.5 PR F: the outbound limit of the self-improvement AI jobs (egress.py, egressproxy.py,
providers/_cli.py container path, self-improve switch, the workflow wiring, the inventory)."""
import hashlib
import json
import os
import socket
import socketserver
import subprocess
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from harnesslib import versions as V
from harnesslib.selfimprove import egress, egressproxy
from harnesslib.selfimprove.providers import _cli, base
from harnesslib.selfimprove.providers.copilot_cli import ENDPOINTS as COPILOT_ENDPOINTS, CopilotCli
from harnesslib.selfimprove.providers.foundry import ENDPOINTS as FOUNDRY_ENDPOINTS

HARNESS = Path(__file__).resolve().parents[1]
REPO = HARNESS.parent
WF = REPO / ".github" / "workflows" / "self-improve.yml"
AI_JOBS = ("si-roles", "si-code", "si-review")


@pytest.fixture
def cfg():
    return egress.load(HARNESS / egress.EGRESS_FILE)


# ---------------------------------------------------------------- the allowlist


def test_allowlist_is_the_union_of_the_providers_hosts(cfg):
    assert egress.allowlist(cfg, ["claude"]) == ["api.anthropic.com"]
    assert egress.allowlist(cfg, ["claude", "claude-subscription"]) == ["api.anthropic.com"]
    assert egress.allowlist(cfg, ["claude-subscription", "foundry"], "team-ai") == [
        "api.anthropic.com", "login.microsoftonline.com", "team-ai.services.ai.azure.com"]
    assert egress.allowlist(cfg, ["fake"]) == []


def test_never_hosts_are_removed_and_matched_by_suffix(cfg):
    assert egress.is_never("api.github.com", cfg["never"])
    assert egress.is_never("objects.githubusercontent.com", cfg["never"])
    assert egress.is_never("GitHub.com.", cfg["never"])
    assert egress.is_never("pipelines.actions.githubusercontent.com", cfg["never"])
    assert not egress.is_never("api.anthropic.com", cfg["never"])
    assert not egress.is_never("notgithub.com", cfg["never"])
    mixed = dict(cfg, providers={"claude": ["api.anthropic.com", "uploads.github.com"]})
    assert egress.allowlist(mixed, ["claude"]) == ["api.anthropic.com"]


@pytest.mark.parametrize("bad", ["", "Team_AI", "-team", "a", "team.ai", "x" * 70, "team ai"])
def test_foundry_resource_must_be_a_dns_label(cfg, bad):
    with pytest.raises(egress.EgressError, match="HARNESS_SI_FOUNDRY_RESOURCE"):
        egress.allowlist(cfg, ["foundry"], bad)


@pytest.mark.parametrize("mirror", ["github.com", "pkg.github.com", "nuget.pkg.github.com", "ghcr.io",
                                    "raw.githubusercontent.com"])
def test_a_package_mirror_that_is_a_github_host_is_refused(cfg, mirror):
    with pytest.raises(egress.EgressError, match="GitHub host"):
        egress.allowlist(cfg, ["claude"], mirrors=[mirror])


@pytest.mark.parametrize("mirror", ["https://nuget.example.com", "nuget.example.com:443", "10.0.0.5", "a/b", ""])
def test_a_package_mirror_must_be_a_plain_host(cfg, mirror):
    with pytest.raises(egress.EgressError, match="plain host"):
        egress.allowlist(cfg, ["claude"], mirrors=[mirror])


def test_a_package_mirror_is_added(cfg):
    assert egress.allowlist(cfg, ["claude"], mirrors=["NuGet.Example.com."]) == ["api.anthropic.com", "nuget.example.com"]


def test_copilot_is_refused_under_the_container(cfg):
    with pytest.raises(egress.EgressError, match="api.github.com"):
        egress.allowlist(cfg, ["claude", "copilot"])
    assert "Copilot CLI" in egress.refused(["copilot"]) and egress.refused(["claude"]) == ""


def test_a_provider_whose_hosts_are_all_github_hosts_is_refused(cfg):
    gh_only = dict(cfg, providers={**cfg["providers"], "claude": ["api.github.com", "github.com"]})
    with pytest.raises(egress.EgressError, match="GitHub host"):
        egress.allowlist(gh_only, ["claude"])


def test_an_unknown_provider_has_no_hosts(cfg):
    with pytest.raises(egress.EgressError, match="no hosts"):
        egress.allowlist(cfg, ["someone-else"])


def test_egress_yml_matches_the_providers_declared_endpoints(cfg):
    assert tuple(cfg["providers"]["foundry"]) == FOUNDRY_ENDPOINTS
    assert tuple(cfg["providers"]["copilot"]) == COPILOT_ENDPOINTS
    assert cfg["providers"]["claude"] == cfg["providers"]["claude-subscription"] == ["api.anthropic.com"]
    for hosts in cfg["providers"].values():
        assert not [h for h in hosts if egress.is_never(h, cfg["never"])], hosts


def test_egress_yml_shape_is_checked(tmp_path):
    f = tmp_path / "egress.yml"
    f.write_text("version: 1\nproviders: {}\nnever: []\ncontainer_env: {}\nextra: 1\n")
    with pytest.raises(egress.EgressError, match="exactly"):
        egress.load(f)


# ---------------------------------------------------------------- HARNESS_AGENT_RUNNER


@pytest.mark.parametrize("value,event,want", [
    ("", "schedule", "ubuntu-latest"), ("  ", "workflow_dispatch", "ubuntu-latest"),
    ("ubuntu-26.04", "issues", "ubuntu-26.04"), ("ubuntu-latest", "pull_request_target", "ubuntu-latest"),
    ("harness-agent-x", "schedule", "harness-agent-x"), ("harness-agent-a-b-c", "issues", "harness-agent-a-b-c")])
def test_agent_runner_accepted(value, event, want):
    assert egress.agent_runner(value, event) == want


@pytest.mark.parametrize("value,event", [
    ("harness-agent-x", "pull_request_target"), ("harness-agent-x", "pull_request"), ("self-hosted", "schedule"),
    ("${{ github.event.issue.title }}", "issues"), ("ubuntu-22.04", "schedule"), ("harness-agent-a-b-c-d", "issues"),
    ("Harness-Agent-X", "issues"), ("ubuntu-latest,self-hosted", "schedule"), ("ubuntu-24.04", "schedule")])
def test_agent_runner_refused(value, event):
    with pytest.raises(egress.EgressError, match="HARNESS_AGENT_RUNNER must be"):
        egress.agent_runner(value, event)


# ---------------------------------------------------------------- Ubuntu release, seccomp


def test_agent_image_release_is_read_from_the_pin():
    assert egress.agent_ubuntu() == "26.04"   # 10.0-resolute: ubuntu-latest is 26.04
    # The one pinned runner HARNESS_AGENT_RUNNER accepts is the agent image's release.
    assert [r for r in egress.RUNNERS if r != "ubuntu-latest"] == [f"ubuntu-{egress.agent_ubuntu()}"]
    assert V.AGENT_RUNNER_IDS == egress.RUNNERS


def test_ubuntu_24_04_is_refused_with_the_reason():
    with pytest.raises(egress.EgressError, match="ubuntu-24.04 is not the agent image's Ubuntu release"):
        egress.agent_runner("ubuntu-24.04", "schedule")


def test_ubuntu_release_mismatch_fails_closed():
    assert egress.release_problem('ID=ubuntu\nVERSION_ID="26.04"\n', "26.04") == ""
    why = egress.release_problem('ID=ubuntu\nVERSION_ID="24.04"\n', "26.04")
    assert why == "runner is Ubuntu 24.04, agent image is 26.04: update harness/images/agent-base"
    assert egress.release_problem('ID=debian\nVERSION_ID="12"\n', "26.04")
    assert egress.release_problem("", "26.04")


def test_up_refuses_a_release_mismatch_before_anything(tmp_path, monkeypatch):
    rel = tmp_path / "os-release"
    rel.write_text('ID=ubuntu\nVERSION_ID="22.04"\n')
    monkeypatch.setattr(egress, "_docker", lambda *a, **k: pytest.fail("no docker call before the release check"))
    assert egress.main(["up", "--state", str(tmp_path / "s"), "--role", "text", "--providers", "claude",
                        "--os-release", str(rel)]) == 3


# Docker's default profile (moby docker-v29.9.3, the vendored moby profiles package, seccomp/default.json, file
# sha256 785b2429264afba4d594320337cb17f144f3c7d51585f9805eef72e28f4f9334): the sha256 of its canonical JSON.
MOBY_CANONICAL = "20ef2b6bfd980e7dd56a971d9ec0d71bc0f2d1184415f2d968a19bbcff9ee2b2"
DROPPED = [
    {"names": ["clone"], "action": "SCMP_ACT_ALLOW", "args": [{"index": 0, "value": 2114060288, "op": "SCMP_CMP_MASKED_EQ"}],
     "excludes": {"caps": ["CAP_SYS_ADMIN"], "arches": ["s390", "s390x"]}},
    {"names": ["clone"], "action": "SCMP_ACT_ALLOW", "args": [{"index": 1, "value": 2114060288, "op": "SCMP_CMP_MASKED_EQ"}],
     "comment": "s390 parameter ordering for clone is different", "includes": {"arches": ["s390", "s390x"]},
     "excludes": {"caps": ["CAP_SYS_ADMIN"]}},
    {"names": ["clone3"], "action": "SCMP_ACT_ERRNO", "errnoRet": 38, "excludes": {"caps": ["CAP_SYS_ADMIN"]}}]


def test_seccomp_is_dockers_default_plus_exactly_the_bubblewrap_rule():
    prof = json.loads((HARNESS / egress.SECCOMP_FILE).read_text())
    assert prof["defaultAction"] == "SCMP_ACT_ERRNO"
    ours = prof["syscalls"][-1]
    assert sorted(ours["names"]) == ["clone", "clone3", "mount", "pivot_root", "setns", "umount2", "unshare"]
    assert ours["action"] == "SCMP_ACT_ALLOW" and not ({"args", "includes", "excludes"} & set(ours))
    rest = prof["syscalls"][:-1]
    # Put back what was dropped, where it was (rules 22 to 24 of Docker's 37): the result is Docker's own
    # profile (canonical JSON), so nothing else differs.
    assert not [r for r in rest if r["names"] in (["clone"], ["clone3"])]
    rebuilt = rest[:22] + DROPPED + rest[22:]
    canon = hashlib.sha256(json.dumps(dict(prof, syscalls=rebuilt), sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    assert canon == MOBY_CANONICAL


# ---------------------------------------------------------------- the agent container command line


def _state(tmp_path, role="text", bwrap=False):
    return {"prefix": "r1-1-si-code-7", "role": role, "image": "mcr.microsoft.com/dotnet/sdk:10.0-resolute@sha256:" + "a" * 64,
            "seccomp": "/h/config/agent-seccomp.json", "bwrap": bwrap, "systempaths_unconfined": bwrap,
            "host_tools": [["/usr/bin/bwrap", "/usr/bin/bwrap"], ["/usr/bin/socat", "/usr/bin/socat"]] if bwrap else [],
            "uid": 1001, "gid": 118, "passwd": str(tmp_path / "passwd"), "group": str(tmp_path / "group"),
            "container_env": {"DISABLE_TELEMETRY": "1"}, "deps": {}}


def _cli_path(tmp_path):
    p = tmp_path / "node" / "22.0.0" / "x64" / "bin" / "claude"
    p.parent.mkdir(parents=True)
    p.write_text("#!/bin/sh\n")
    return str(p)


HOST_ENV = {"PATH": "/usr/bin", "HOME": "/home/runner", "RUNNER_TEMP": "/tmp/rt", "CLAUDE_CODE_OAUTH_TOKEN": "tok",
            "GITHUB_TOKEN": "ghs_x", "GH_TOKEN": "ghs_y", "ACTIONS_RUNTIME_TOKEN": "rt", "GITHUB_REPOSITORY": "o/r",
            "HARNESS_SI_APP_PRIVATE_KEY": "pem", "HARNESS_SI_AGENT_TOKEN": "agent", "SSL_CERT_FILE": "/etc/x.pem"}


def _opt(argv, flag):
    return [argv[i + 1] for i, a in enumerate(argv) if a == flag]


def test_text_role_argv_golden(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    argv, denv = egress.container_argv(_state(tmp_path), _cli_path(tmp_path), ["-p", "--bare"], str(work),
                                       writable=False, env=HOST_ENV, n="1")
    text = " ".join(argv)
    assert argv[:3] == ["docker", "run", "--rm"] and egress.problems(argv) == []
    for bad in ("docker.sock", "--privileged", "--cap-add", "--network host", "NET_ADMIN", "seccomp=", "apparmor=",
                "systempaths=", "/usr/bin/bwrap", "/usr/bin/socat"):
        assert bad not in text, bad
    assert _opt(argv, "--network") == ["si-int-r1-1-si-code-7"]
    assert _opt(argv, "--user") == ["1001:118"] and _opt(argv, "--cap-drop") == ["ALL"]
    assert "no-new-privileges" in _opt(argv, "--security-opt") and "--read-only" in argv
    assert f"type=bind,src={work.resolve()},dst=/work,readonly" in _opt(argv, "--mount")
    passed = set(_opt(argv, "-e"))
    assert {"CLAUDE_CODE_OAUTH_TOKEN", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "HOME", "PATH", "DISABLE_TELEMETRY"} <= passed
    assert not passed & {"GITHUB_TOKEN", "GH_TOKEN", "ACTIONS_RUNTIME_TOKEN", "GITHUB_REPOSITORY", "HARNESS_SI_APP_PRIVATE_KEY",
                         "HARNESS_SI_AGENT_TOKEN", "RUNNER_TEMP", "SSL_CERT_FILE"}
    assert all("=" not in e for e in _opt(argv, "-e")), "values are passed by name, never on the command line"
    assert "tok" not in argv and denv["CLAUDE_CODE_OAUTH_TOKEN"] == "tok"
    assert denv["HTTPS_PROXY"] == "http://egress-proxy:3128" and denv["HOME"] == "/home/agent" and denv["NO_PROXY"] == ""
    assert argv[-3:] == [_state(tmp_path)["image"], "-p", "--bare"] and _opt(argv, "--entrypoint")


def test_code_role_argv_is_writable_and_has_the_sandbox(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    argv, denv = egress.container_argv(_state(tmp_path, "code", bwrap=True), _cli_path(tmp_path), ["-p"], str(work),
                                       writable=True, env={**HOST_ENV, "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB": "1"})
    assert f"type=bind,src={work.resolve()},dst=/work" in _opt(argv, "--mount")
    opts = _opt(argv, "--security-opt")
    assert "seccomp=/h/config/agent-seccomp.json" in opts and "apparmor=unconfined" in opts and "systempaths=unconfined" in opts
    assert "type=bind,src=/usr/bin/bwrap,dst=/usr/bin/bwrap,readonly" in _opt(argv, "--mount")
    assert denv["CLAUDE_CODE_SUBPROCESS_ENV_SCRUB"] == "1" and egress.problems(argv) == []


def test_fallback_without_bubblewrap_drops_the_scrub(tmp_path):
    work = tmp_path / "w"
    work.mkdir()
    argv, denv = egress.container_argv(_state(tmp_path, "code", bwrap=False), _cli_path(tmp_path), ["-p"], str(work),
                                       writable=True, env={**HOST_ENV, "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB": "1"})
    assert "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB" not in denv and "seccomp=" not in " ".join(argv)


@pytest.mark.parametrize("extra", [["--mount", "type=bind,src=/var/run/docker.sock,dst=/var/run/docker.sock"],
                                   ["--privileged"], ["--cap-add", "NET_ADMIN"], ["--network", "host"],
                                   ["-e", "GITHUB_TOKEN"], ["-e", "ACTIONS_ID_TOKEN_REQUEST_URL"]])
def test_problems_catch_what_never_belongs(tmp_path, extra):
    work = tmp_path / "w"
    work.mkdir()
    argv, _ = egress.container_argv(_state(tmp_path), _cli_path(tmp_path), ["-p"], str(work), writable=False, env={})
    i = argv.index("--entrypoint")
    assert egress.problems(argv[:i] + extra + argv[i:])


def test_a_socket_mount_from_the_state_is_refused(tmp_path):
    st = _state(tmp_path, "code", bwrap=True)
    st["host_tools"].append(["/var/run/docker.sock", "/var/run/docker.sock"])
    (tmp_path / "w").mkdir()
    with pytest.raises(egress.EgressError, match="Docker socket"):
        egress.container_argv(st, _cli_path(tmp_path), ["-p"], str(tmp_path / "w"), writable=True, env={})


def test_problems_never_read_the_cli_arguments(tmp_path):
    (tmp_path / "w").mkdir()
    argv, _ = egress.container_argv(_state(tmp_path), _cli_path(tmp_path), ["-p", "--json-schema", '{"x":"--privileged docker.sock"}'],
                                    str(tmp_path / "w"), writable=False, env={})
    assert egress.problems(argv) == []


@pytest.mark.parametrize("path", ["/usr/bin/claude", "/usr/local/bin/claude", "/bin/claude", "/opt/claude"])
def test_a_cli_in_a_system_folder_is_not_mounted(path):
    with pytest.raises(egress.EgressError, match="own install folder"):
        egress.cli_root(path)


def test_config_dirs_are_mounted_at_the_same_path(tmp_path):
    cfg_dir = tmp_path / "si-claude-config-x"
    cfg_dir.mkdir()
    (tmp_path / "w").mkdir()
    argv, denv = egress.container_argv(_state(tmp_path), _cli_path(tmp_path), ["-p"], str(tmp_path / "w"), writable=False,
                                       env={"CLAUDE_CONFIG_DIR": str(cfg_dir)})
    assert f"type=bind,src={cfg_dir},dst={cfg_dir}" in _opt(argv, "--mount") and denv["CLAUDE_CONFIG_DIR"] == str(cfg_dir)


def test_prefetched_packages_are_read_only(tmp_path):
    st = _state(tmp_path, "code", bwrap=True)
    st["deps"] = {"nuget": "/rt/si-deps/nuget", "venv": "/rt/si-deps/venv", "python_root": "/opt/py/3.12"}
    (tmp_path / "w").mkdir()
    argv, denv = egress.container_argv(st, _cli_path(tmp_path), ["-p"], str(tmp_path / "w"), writable=True, env={})
    m = _opt(argv, "--mount")
    assert "type=bind,src=/rt/si-deps/nuget,dst=/deps/nuget,readonly" in m
    assert "type=bind,src=/rt/si-deps/venv,dst=/deps/venv,readonly" in m
    assert denv["NUGET_PACKAGES"] == "/deps/nuget" and denv["PATH"].startswith("/deps/venv/bin:")


# ---------------------------------------------------------------- Cli.run


def _call(tools="none"):
    return base.RoleCall(role="plan", instructions="Do the task.", data={"x": "y"}, tools=tools)


def test_cli_run_in_actions_without_the_egress_mode_is_refused(monkeypatch):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_JOB", "si-roles")
    monkeypatch.delenv(egress.MODE_ENV, raising=False)
    # The real runner (subprocess.run): refused before any process starts (the binary does not exist anyway).
    c = _cli.Cli("claude", which=lambda b: "/nonexistent/bin/claude")
    with pytest.raises(base.ProviderError, match="HARNESS_SI_EGRESS is not set"):
        c.run(["claude", "-p"], "prompt", {}, "", 60)


def test_cli_run_outside_a_self_improvement_job_runs_on_the_host(monkeypatch):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_JOB", "selftest")
    monkeypatch.delenv(egress.MODE_ENV, raising=False)
    c = _cli.Cli("claude", runner=lambda cmd, **k: SimpleNamespace(returncode=0, stdout="ok", stderr=""),
                 which=lambda b: "/x/bin/claude")
    assert c.run(["claude", "-p"], "prompt", {}, "", 60) == "ok"


def test_cli_run_unknown_mode_is_refused(monkeypatch):
    monkeypatch.setenv(egress.MODE_ENV, "host-network")
    c = _cli.Cli("claude", runner=lambda *a, **k: pytest.fail("never runs"), which=lambda b: "/x/bin/claude")
    with pytest.raises(base.ProviderError, match="only container"):
        c.run(["claude", "-p"], "prompt", {}, "", 60)


def test_cli_run_without_setup_is_refused(monkeypatch, tmp_path):
    monkeypatch.setenv(egress.MODE_ENV, "container")
    monkeypatch.setenv(egress.STATE_ENV, str(tmp_path / "missing.json"))
    c = _cli.Cli("claude", runner=lambda *a, **k: pytest.fail("never runs"), which=lambda b: "/x/bin/claude")
    with pytest.raises(base.ProviderError, match="egress setup did not run"):
        c.run(["claude", "-p"], "prompt", {}, "", 60)


@pytest.mark.parametrize("tools,ro", [("none", True), ("read", True), ("code", False)])
def test_cli_run_container_path(monkeypatch, tmp_path, tools, ro):
    st = _state(tmp_path, "code" if tools == "code" else "text", bwrap=tools == "code")
    (tmp_path / "state.json").write_text(json.dumps(st))
    monkeypatch.setenv(egress.MODE_ENV, "container")
    monkeypatch.setenv(egress.STATE_ENV, str(tmp_path / "state.json"))
    work = tmp_path / "work"
    work.mkdir()
    seen = {}

    def runner(cmd, **kw):
        seen.update(cmd=cmd, **kw)
        return SimpleNamespace(returncode=0, stdout="answer", stderr="")
    cli = _cli_path(tmp_path)
    c = _cli.Cli("claude", runner=runner, which=lambda b: cli)
    assert c.run(["claude", "-p", "--bare"], "the prompt", {"CLAUDE_CODE_OAUTH_TOKEN": "t", "GITHUB_TOKEN": "g"},
                 str(work), 60, tools=tools) == "answer"
    cmd = seen["cmd"]
    assert cmd[:2] == ["docker", "run"] and seen["input"] == "the prompt" and seen["cwd"] is None
    assert cmd[-3:] == [st["image"], "-p", "--bare"] and _opt(cmd, "--entrypoint") == [cli]
    assert (f"type=bind,src={work.resolve()},dst=/work" + (",readonly" if ro else "")) in _opt(cmd, "--mount")
    assert "GITHUB_TOKEN" not in seen["env"] and seen["env"]["CLAUDE_CODE_OAUTH_TOKEN"] == "t"


def test_cli_run_timeout_removes_the_container_by_name(monkeypatch, tmp_path):
    (tmp_path / "state.json").write_text(json.dumps(_state(tmp_path)))
    monkeypatch.setenv(egress.MODE_ENV, "container")
    monkeypatch.setenv(egress.STATE_ENV, str(tmp_path / "state.json"))
    calls = []

    def runner(cmd, **kw):
        calls.append(cmd)
        if cmd[1] == "run":
            raise subprocess.TimeoutExpired(cmd, 1)
        return SimpleNamespace(returncode=0, stdout="", stderr="")
    cli = _cli_path(tmp_path)
    with pytest.raises(base.ProviderError) as e:
        _cli.Cli("claude", runner=runner, which=lambda b: cli).run(["claude", "-p"], "p", {}, "", 1)
    assert e.value.limit == "time"
    name = _opt(calls[0], "--name")[0]
    assert name.startswith("si-agent-r1-1-si-code-7-") and calls[1] == ["docker", "rm", "-f", name]


def test_render_tells_the_code_role_about_the_container_only(monkeypatch):
    monkeypatch.setenv(egress.MODE_ENV, "container")
    assert egress.CODE_FACT in _cli.render(_call("code"), "M")
    assert egress.CODE_FACT not in _cli.render(_call("read"), "M")
    monkeypatch.delenv(egress.MODE_ENV)
    assert egress.CODE_FACT not in _cli.render(_call("code"), "M")


def test_copilot_doctor_refuses_the_cli_provider_but_not_the_cloud_agent():
    from harnesslib.selfimprove.model import RoleSpec
    p = CopilotCli(env={})
    probs = p.doctor(RoleSpec("plan", "copilot", "auto", "medium"), {"HARNESS_SI_COPILOT_TOKEN": "x"})
    assert any("refused for the AI roles in beta.5" in x for x in probs)
    cloud = p.doctor(RoleSpec("code", "copilot", "auto", "", engine="cloud-agent"), {"HARNESS_SI_COPILOT_TOKEN": "x"})
    assert not any("refused" in x for x in cloud)


# ---------------------------------------------------------------- the proxy


class _Echo(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request.recv(1024)
        self.request.sendall(b"echo:" + data)


@pytest.fixture
def proxy(tmp_path):
    upstream = socketserver.TCPServer(("127.0.0.1", 0), _Echo)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    port = upstream.server_address[1]
    log = tmp_path / "egress.jsonl"

    class H(egressproxy.Handler):
        allow = frozenset({"api.anthropic.com", "rebind.example.com"})
        log_path = str(log)
        resolver = staticmethod(lambda host: [(socket.AF_INET, "10.0.0.1")] if host == "rebind.example.com"
                                else [(socket.AF_INET, "93.184.215.14")])
        connect = staticmethod(lambda addr, fam: socket.create_connection(("127.0.0.1", port), timeout=5))
    srv = egressproxy.Server(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1], log
    srv.shutdown()
    upstream.shutdown()


def _ask(port, head: bytes, then: bytes = b"") -> tuple:
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(head)
    status = s.recv(200).split(b"\r\n")[0].decode()
    extra = b""
    if then and " 200 " in status:
        s.sendall(then)
        extra = s.recv(200)
    s.close()
    return status, extra


def _records(log):
    import time
    for _ in range(50):
        if log.is_file() and log.read_text().strip():
            break
        time.sleep(0.05)
    return [json.loads(x) for x in log.read_text().splitlines()]


def test_proxy_connect_allowed_is_200_and_relays(proxy):
    port, log = proxy
    status, extra = _ask(port, b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n", b"hello")
    assert status == "HTTP/1.1 200 Connection established" and extra == b"echo:hello"
    import time
    time.sleep(0.2)
    rec = _records(log)[-1]
    assert rec["host"] == "api.anthropic.com" and rec["allowed"] and rec["status"] == 200 and rec["up"] == 5 and rec["down"] == 10


@pytest.mark.parametrize("head,code,reason", [
    (b"CONNECT api.github.com:443 HTTP/1.1\r\n\r\n", 403, "not_allowed"),
    (b"CONNECT API.Anthropic.com.:443 HTTP/1.1\r\n\r\n", 200, ""),
    (b"CONNECT 160.79.104.10:443 HTTP/1.1\r\n\r\n", 403, "ip_literal"),
    (b"CONNECT [2607:6bc0::10]:443 HTTP/1.1\r\n\r\n", 403, "ip_literal"),
    (b"CONNECT api.anthropic.com:80 HTTP/1.1\r\n\r\n", 403, "port"),
    (b"CONNECT api.anthropic.com HTTP/1.1\r\n\r\n", 403, "port"),
    (b"GET http://api.anthropic.com/ HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n", 405, "method"),
    (b"POST http://example.com/ HTTP/1.1\r\n\r\n", 405, "method"),
    (b"CONNECT rebind.example.com:443 HTTP/1.1\r\n\r\n", 403, "private_address"),
])
def test_proxy_refusals_are_logged(proxy, head, code, reason):
    port, log = proxy
    status, _ = _ask(port, head)
    assert status.split()[1] == str(code)
    import time
    time.sleep(0.2)
    rec = _records(log)[-1]
    assert rec["status"] == code and rec["reason"] == reason and rec["allowed"] == (code == 200)


def test_rebinding_needs_every_address_public():
    assert egressproxy.public("93.184.215.14") and egressproxy.public("2606:4700::1111")
    for a in ("10.0.0.1", "127.0.0.1", "169.254.169.254", "172.17.0.1", "192.168.1.1", "::1", "fe80::1", "0.0.0.0",
              "100.64.0.1", "::ffff:10.0.0.1", "fd00::1", "224.0.0.1"):
        assert not egressproxy.public(a), a


def test_proxy_reads_the_allow_file(tmp_path):
    f = tmp_path / "allow.txt"
    f.write_text("API.anthropic.com.\n# comment\n\nlogin.microsoftonline.com  # foundry\n")
    assert egressproxy.read_allow(str(f)) == {"api.anthropic.com", "login.microsoftonline.com"}


def test_proxy_is_standard_library_only():
    src = (HARNESS / "lib" / "harnesslib" / "selfimprove" / "egressproxy.py").read_text()
    imports = {ln.split()[1].split(".")[0] for ln in src.splitlines() if ln.startswith(("import ", "from "))}
    assert imports <= {"__future__", "argparse", "ipaddress", "json", "select", "socket", "socketserver", "sys",
                       "threading", "time", "urllib"}


# ---------------------------------------------------------------- the log and teardown


def test_summary_counts_and_lists_refused_hosts():
    recs = [{"host": "api.anthropic.com", "allowed": True, "status": 200, "up": 10, "down": 20},
            {"host": "api.anthropic.com", "allowed": True, "status": 200, "up": 1, "down": 2},
            {"host": "api.github.com", "allowed": False, "status": 403, "up": 0, "down": 0},
            {"host": "evil|`<x>`", "allowed": False, "status": 405}]
    table, bad = egress.summarize(recs)
    assert "| `api.anthropic.com` | 2 | 11 | 22 | 0 |" in table and "| `api.github.com` | 1 | 0 | 0 | 1 |" in table
    assert bad == ["api.github.com", "evil???x??"] and "`<" not in table


def test_down_skips_the_startup_lines_and_fails_on_a_refusal(tmp_path, monkeypatch, capsys):
    log = tmp_path / "log" / "egress.jsonl"
    log.parent.mkdir()
    lines = [{"host": "api.github.com", "allowed": False, "status": 403}, {"host": "api.anthropic.com", "allowed": True, "status": 200}]
    log.write_text("".join(json.dumps(x) + "\n" for x in lines))
    (tmp_path / "state.json").write_text(json.dumps({"prefix": "p", "log": str(log), "log_offset": 2}))
    removed = []
    monkeypatch.setattr(egress, "_docker", lambda args, check=True, **k: removed.append(args) or SimpleNamespace(
        returncode=0, stdout="si-agent-p-1\nsi-agent-other-1\n", stderr=""))
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    assert egress.main(["down", "--state", str(tmp_path)]) == 0
    assert ["rm", "-f", "si-agent-p-1"] in removed and ["rm", "-f", "si-agent-other-1"] not in removed
    assert ["rm", "-f", "si-proxy-p"] in removed and ["network", "rm", "si-int-p"] in removed
    assert not any(a[0] in ("system", "container", "image", "volume") or "prune" in a for a in removed)
    assert "(none)" in summary.read_text()
    log.write_text(log.read_text() + json.dumps({"host": "example.com", "allowed": False, "status": 403}) + "\n")
    assert egress.main(["down", "--state", str(tmp_path)]) == 2
    assert "tried to reach example.com; nothing left the runner" in capsys.readouterr().out


def test_down_without_setup_does_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(egress, "_docker", lambda *a, **k: pytest.fail("no docker call"))
    assert egress.main(["down", "--state", str(tmp_path / "none")]) == 0


def test_names_are_unique_per_run_attempt_job_and_leg():
    a = egress.Names.for_job("123", "1", "si-code", "45")
    b = egress.Names.for_job("123", "2", "si-code", "45")
    c = egress.Names.for_job("123", "1", "si-code", "46")
    assert len({a.prefix, b.prefix, c.prefix}) == 3 and a.internal == "si-int-123-1-si-code-45"
    assert egress.Names.for_job("1;rm -rf /", "1", "J", "x y").prefix == "1-rm--rf-1-j-x-y"


# ---------------------------------------------------------------- settings and the switch


def _settings_file(tmp_path, extra=""):
    f = tmp_path / "self-improve.yml"
    f.write_text("enabled: true\nprovider: claude-subscription\ndata: {approved_by: lead, approved_on: '2026-12-01'}\n" + extra)
    return f


def test_settings_package_mirrors(tmp_path):
    from harnesslib.policy import PolicyError
    from harnesslib.selfimprove import config
    s = config.load(_settings_file(tmp_path, "egress: {package_mirrors: [nuget.example.com]}\n"))
    assert s.egress_mirrors == ("nuget.example.com",)
    assert config.load(_settings_file(tmp_path)).egress_mirrors == ()
    for bad in ("egress: {package_mirrors: [nuget.pkg.github.com]}\n", "egress: {mirrors: [a.b]}\n",
                "egress: {package_mirrors: https://x.y}\n"):
        with pytest.raises(PolicyError):
            config.load(_settings_file(tmp_path, bad))


def _switch(tmp_path, monkeypatch, settings_extra="", runner="", event="schedule", provider="claude-subscription"):
    from harnesslib.selfimprove import cli
    f = _settings_file(tmp_path, settings_extra)
    f.write_text(f.read_text().replace("provider: claude-subscription", f"provider: {provider}"))
    monkeypatch.setattr(cli, "_settings", lambda: __import__("harnesslib.selfimprove.config", fromlist=["load"]).load(f))
    monkeypatch.setenv("HARNESS_SELF_IMPROVE", "on")
    monkeypatch.setenv("HARNESS_AGENT_RUNNER", runner)
    monkeypatch.setenv("GITHUB_EVENT_NAME", event)
    out = tmp_path / "gh_out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    rc = cli.cmd_switch(SimpleNamespace(github_output=True, live=False))
    return rc, (out.read_text() if out.exists() else "")


def test_switch_outputs_agent_runner_and_egress_hosts(tmp_path, monkeypatch):
    rc, out = _switch(tmp_path, monkeypatch)
    assert rc == 0 and "agent_runner=ubuntu-latest\n" in out and "egress_hosts=api.anthropic.com\n" in out
    rc, out = _switch(tmp_path, monkeypatch, runner="harness-agent-x", event="schedule")
    assert rc == 0 and "agent_runner=harness-agent-x" in out


@pytest.mark.parametrize("runner,event", [("harness-agent-x", "pull_request_target"), ("self-hosted", "schedule"),
                                          ("${{ vars.X }}", "issues")])
def test_switch_refuses_a_bad_runner(tmp_path, monkeypatch, runner, event):
    rc, out = _switch(tmp_path, monkeypatch, runner=runner, event=event)
    assert rc == 3 and "agent_runner" not in out


def test_switch_refuses_copilot_for_the_ai_roles(tmp_path, monkeypatch, capsys):
    rc, _ = _switch(tmp_path, monkeypatch, provider="copilot")
    assert rc == 3 and "Copilot CLI provider is refused" in capsys.readouterr().err


def test_switch_off_prints_no_egress_lines(tmp_path, monkeypatch):
    from harnesslib.selfimprove import cli
    monkeypatch.setattr(cli, "_settings", lambda: __import__("harnesslib.selfimprove.config", fromlist=["load"]).load(
        _settings_file(tmp_path)))
    monkeypatch.setenv("HARNESS_SELF_IMPROVE", "off")
    monkeypatch.setenv("HARNESS_AGENT_RUNNER", "self-hosted")
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    assert cli.cmd_switch(SimpleNamespace(github_output=False, live=False)) == 0


# ---------------------------------------------------------------- the workflow and the inventory


@pytest.fixture(scope="module")
def wf():
    return yaml.safe_load(WF.read_text())


def test_ai_jobs_run_on_the_validated_runner(wf):
    for j in AI_JOBS:
        assert wf["jobs"][j]["runs-on"] == V.AGENT_RUNNER_EXPR, j
    sw = wf["jobs"]["si-switch"]
    assert sw["outputs"]["agent_runner"] == "${{ steps.switch.outputs.agent_runner }}"
    step = next(s for s in sw["steps"] if s.get("id") == "switch")
    assert step["env"]["HARNESS_AGENT_RUNNER"] == "${{ vars.HARNESS_AGENT_RUNNER }}"
    for j, job in wf["jobs"].items():
        if j not in AI_JOBS:
            assert "agent_runner" not in str(job.get("runs-on")), j


AI_STEP = {"si-roles": "roles", "si-code": "code", "si-review": "review"}


def test_egress_steps_wrap_the_ai_step(wf):
    for j in AI_JOBS:
        job = wf["jobs"][j]
        assert job["env"]["HARNESS_SI_EGRESS"] == "container", j
        steps = job["steps"]
        names = [s.get("name", "") for s in steps]
        up, down = names.index("Egress: networks and proxy"), names.index("Egress: teardown and log")
        ai = next(i for i, s in enumerate(steps) if s.get("id") == AI_STEP[j])
        assert up < ai < down, j
        assert steps[down]["if"] == "always()" and "egress down" in steps[down]["run"]
        assert "egress up" in steps[up]["run"] and ("--role code" in steps[up]["run"]) == (j == "si-code")
        text = yaml.safe_dump(job)
        assert "docker.sock" not in text and "--privileged" not in text and "NET_ADMIN" not in text
        assert "$AGENT_BASE_IMAGE" in text and "$EGRESS_PROXY_IMAGE" in text
    code = wf["jobs"]["si-code"]["steps"]
    names = [s.get("name", "") for s in code]
    assert names.index("Prefetch") < names.index("Egress: networks and proxy")
    assert next(s for s in code if s.get("name", "").startswith("Command sandbox")), "the bubblewrap step stays"


def test_job_images_list_the_agent_images():
    for j in AI_JOBS:
        assert set(V.JOB_IMAGES[j]) == {"agent-base", "egress-proxy"}
    pins = V.image_pins(HARNESS / "images")
    assert pins["AGENT_BASE_IMAGE"].startswith("mcr.microsoft.com/dotnet/sdk:10.0-resolute@sha256:")
    assert pins["EGRESS_PROXY_IMAGE"].startswith("python:3.12-slim@sha256:")
    # agent-base is on mcr.microsoft.com (not mirrored); the proxy image is mirrored like the scanners.
    assert [r[0] for r in V.image_sources(HARNESS / "images", "ghcr.io/o/r/scanners", "si-code")] == ["EGRESS_PROXY_IMAGE"]


def test_runs_on_expression_maps_to_listed_runners():
    assert V._runs_on({"runs-on": V.AGENT_RUNNER_EXPR}) == ["ubuntu-latest", "ubuntu-26.04"]
    assert V._runs_on({"runs-on": "${{ needs.other.outputs.agent_runner }}"}) == ["${{ needs.other.outputs.agent_runner }}"]


def test_hx_versions_has_no_new_unknown_runner_or_image():
    comps = V.load_inventory(HARNESS / "versions.yml")
    problems = V.coverage(REPO, comps)
    assert not [p for p in problems if "runner" in p or "agent" in p or "egress" in p or "harness/images" in p], problems


def test_updates_and_dependabot_cover_the_new_images():
    up = yaml.safe_load((HARNESS / "config" / "updates.yml").read_text())
    job = next(v for v in up["jobs"].values() if v.get("directories") == ["/harness/images/*"]) if "jobs" in up else \
        next(v for v in up.values() if isinstance(v, dict) and v.get("directories") == ["/harness/images/*"])
    assert "agent-base" in job["covers"] and "egress-proxy" in job["covers"]
    dep = yaml.safe_load((REPO / ".github" / "dependabot.yml").read_text())
    assert any(u.get("package-ecosystem") == "docker" and "/harness/images/*" in (u.get("directories") or [])
               for u in dep["updates"])


# ---------------------------------------------------------------- review MF1: git metadata from the container


def test_the_container_never_sees_the_checkout_git_folder(tmp_path):
    work = tmp_path / "work"
    (work / ".git").mkdir(parents=True)
    cli = _cli_path(tmp_path)
    argv, _ = egress.container_argv(_state(tmp_path, "code", bwrap=True), cli, ["-p"], str(work),
                                    writable=True, env={})
    i = argv.index(f"type=bind,src={work.resolve()},dst=/work")
    assert argv[i + 2] == "type=tmpfs,dst=/work/.git,tmpfs-size=4096,tmpfs-mode=0555", "the mask comes after /work"
    wt = tmp_path / "wt"
    wt.mkdir()
    (wt / ".git").write_text("gitdir: /elsewhere\n")
    argv, _ = egress.container_argv(_state(tmp_path), cli, ["-p"], str(wt), writable=False, env={})
    assert "type=bind,src=/dev/null,dst=/work/.git,readonly" in _opt(argv, "--mount")
    (tmp_path / "ln").mkdir()
    (tmp_path / "ln" / ".git").symlink_to(work / ".git")
    with pytest.raises(egress.EgressError, match="symlink"):
        egress.container_argv(_state(tmp_path), cli, ["-p"], str(tmp_path / "ln"), writable=False, env={})


def _repo(tmp_path):
    from harnesslib.selfimprove.engines import runner as R
    w = tmp_path / "repo"
    w.mkdir()
    env = {**os.environ, **R._GIT_ENV}
    for c in (["init", "-q"], ["config", "user.email", "t@example.com"], ["config", "user.name", "t"]):
        subprocess.run(["git", "-C", str(w), *c], check=True, env=env)
    (w / "a.txt").write_text("a\n")
    subprocess.run(["git", "-C", str(w), "add", "-A"], check=True, env=env)
    subprocess.run(["git", "-C", str(w), "commit", "-qm", "base"], check=True, env=env)
    base = subprocess.run(["git", "-C", str(w), "rev-parse", "HEAD"], capture_output=True, text=True, env=env).stdout.strip()
    return R, w, base


def _tamper(w: Path, marker: Path, commondir: bool = True):
    """The review's PoC: what code in the container could write if it saw .git (a filter driver)."""
    (w / ".git" / "x").mkdir()
    (w / ".git" / "x" / "config").write_text(f"[filter \"x\"]\n\tclean = \"sh -c 'id -un > {marker}; cat'\"\n"
                                             f"[core]\n\trepositoryformatversion = 0\n")
    (w / ".git" / "info").mkdir(exist_ok=True)
    (w / ".git" / "info" / "attributes").write_text("* filter=x\n")
    if commondir:
        (w / ".git" / "commondir").write_text("x\n")
    (w / ".git" / "config").write_text((w / ".git" / "config").read_text() + "[filter \"x\"]\n\tclean = \"sh -c 'id -un > "
                                       f"{marker}; cat'\"\n")


def test_extract_patch_with_the_clean_git_copy_runs_no_filter(tmp_path):
    R, w, base = _repo(tmp_path)
    clean = R.clean_git_dir(w)
    marker = tmp_path / "PWNED"
    _tamper(w, marker)
    (w / "a.txt").write_text("a\nb\n")
    meta = R.extract_patch(w, base, tmp_path / "out.patch", git_dir=clean)
    assert meta["files"] == ["a.txt"] and not marker.exists()


def test_extract_patch_with_the_tampered_git_folder_would_run_it(tmp_path):
    """The control: the PoC is real (before the fix, extract_patch used the checkout's own .git)."""
    R, w, base = _repo(tmp_path)
    marker = tmp_path / "PWNED"
    _tamper(w, marker, commondir=False)
    (w / "a.txt").write_text("a\nb\n")
    try:
        R.extract_patch(w, base, tmp_path / "out.patch")
    except Exception:
        pass
    assert marker.exists()


def test_a_nested_repository_in_the_tree_is_refused(tmp_path):
    R, w, base = _repo(tmp_path)
    clean = R.clean_git_dir(w)
    (w / "sub" / ".git").mkdir(parents=True)
    with pytest.raises(R.EngineError, match="another git repository"):
        R.extract_patch(w, base, tmp_path / "out.patch", git_dir=clean)


@pytest.mark.parametrize("path", [".gitattributes", "src/.gitattributes", ".gitmodules"])
def test_a_patch_that_changes_git_attributes_or_submodules_is_refused(path):
    from harnesslib.selfimprove.engines import runner as R
    raw = (f"diff --git a/{path} b/{path}\nnew file mode 100644\nindex 0000000..1111111\n--- /dev/null\n+++ b/{path}\n"
           "@@ -0,0 +1 @@\n+* filter=x\n").encode()
    with pytest.raises(R.Refusal, match="filter or driver"):
        R.parse_patch(raw)


def test_new_contents_never_reads_through_a_symlink_out_of_the_checkout(tmp_path):
    from harnesslib.selfimprove.engines import runner as R
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "b.txt").write_text("secret\n")
    w = tmp_path / "w"
    w.mkdir()
    (w / "d").symlink_to(outside)
    patch = tmp_path / "p.patch"
    patch.write_text("diff --git a/d/b.txt b/d/b.txt\n--- a/d/b.txt\n+++ b/d/b.txt\n@@ -1 +1 @@\n-secret\n+x\n")
    with pytest.raises(R.Refusal, match="outside the checkout"):
        R.new_contents(w, patch, [R.PatchFile("d/b.txt", "modify")])


# ---------------------------------------------------------------- review SF1: a malformed request is logged


@pytest.mark.parametrize("head", ["CONNECT api.anthropic.com:² HTTP/1.1\r\n\r\n".encode(),
                                  b"CONNECT api.anthropic.com:99999999999999999999 HTTP/1.1\r\n\r\n",
                                  b"GET http://[::1/ HTTP/1.1\r\n\r\n"])
def test_proxy_malformed_target_is_answered_and_logged(proxy, head):
    port, log = proxy
    status, _ = _ask(port, head)
    import time
    time.sleep(0.2)
    rec = _records(log)[-1]
    assert status.split()[1] in ("400", "403", "405") and rec["status"] == int(status.split()[1]) and not rec["allowed"]


def test_down_counts_a_malformed_request_as_refused():
    _table, bad = egress.summarize([{"host": "api.anthropic.com:?", "allowed": False, "status": 400}])
    assert bad == ["api.anthropic.com:?"]


def test_the_sandbox_placeholders_are_never_part_of_the_change(tmp_path):
    """Claude Code's bubblewrap leaves empty files to mount over (seen in the agent container); new and empty,
    they are removed before the patch. A real (non-empty) file of the same name, or one there before, stays."""
    from harnesslib.selfimprove.engines import runner as R
    w = tmp_path / "w"
    w.mkdir()
    (w / "package.json").write_text("{}\n")
    before = {f.name for f in w.iterdir()}
    for n in (".env", ".env.local", ".gitmodules", ".npmrc", ".yarnrc.yml", "bunfig.toml", "yarn.lock", "notes.txt"):
        (w / n).write_text("")
    (w / "package-lock.json").write_text("{}")
    assert R.drop_sandbox_placeholders(w, before) == [".env", ".env.local", ".gitmodules", ".npmrc", ".yarnrc.yml",
                                                      "bunfig.toml", "yarn.lock"]
    assert sorted(f.name for f in w.iterdir()) == ["notes.txt", "package-lock.json", "package.json"]
