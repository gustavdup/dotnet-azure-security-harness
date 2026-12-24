"""The sentinel sandbox's properties, on Linux with bubblewrap (beta.5, PR C; release suite T8).

These need bubblewrap and unprivileged user namespaces, which GitHub's ubuntu-24.04 image does not give
the self-test job (bubblewrap is not installed and AppArmor limits user namespaces), and HX-SELFTEST
counts a skip as a failure. So they live here, outside harness/tests, and run in T8, in a Linux
container on a laptop, and (the same properties, as `sandbox.selfcheck`) inside every sentinel run.

  cd harness/validate/sentinel && python -m pytest -q tests
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

HARNESS = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(HARNESS / "lib"))

from harnesslib.integrity import sandbox  # noqa: E402

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux") or not sandbox.probe()[0],
                                reason="needs Linux with bubblewrap and user namespaces (T8)")
pytestmark = linux_only


@pytest.fixture
def box(tmp_path):
    code, tree, out = tmp_path / "code", tmp_path / "tree", tmp_path / "out"
    for d in (code, tree, out):
        d.mkdir()
    (code / "marker").write_text("x")
    venv = tmp_path / "venv"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(venv)], check=True)
    return code, tree, venv, out


def py(box, src, timeout=60, **kw):
    code, tree, venv, out = box
    return sandbox.run(code, tree, venv, out, [f"{sandbox.VENV}/bin/python", "-c", src], timeout, **kw)


def test_no_network(box):
    r = py(box, "import socket\ns=socket.socket();s.settimeout(3)\ntry:\n s.connect(('1.1.1.1',443));print('CONNECTED')\nexcept OSError as e:\n print('REFUSED',e)")
    assert "REFUSED" in r.stdout and "CONNECTED" not in r.stdout


def test_tokens_not_visible(box, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghs_fake_for_test")
    monkeypatch.setenv("ACTIONS_RUNTIME_TOKEN", "fake_runtime_token")
    monkeypatch.setenv("GH_TOKEN", "ghs_fake_for_test")
    r = py(box, "import os,glob\nprint(sorted(os.environ))\nfor p in glob.glob('/proc/[0-9]*/environ'):\n"
                "  try: print(open(p,'rb').read())\n  except OSError: pass")
    assert "GITHUB_TOKEN" not in r.stdout and "ACTIONS_RUNTIME_TOKEN" not in r.stdout
    assert "ghs_fake_for_test" not in r.stdout and "fake_runtime_token" not in r.stdout


def test_only_own_processes_and_proc_1_is_the_sandbox(box):
    # This test process (outside, alive, holding a variable) must not be visible.
    os.environ["SENTINEL_OUTSIDE_MARK"] = "outside-process"
    try:
        r = py(box, "import os\npids=[p for p in os.listdir('/proc') if p.isdigit()]\nprint(len(pids))\n"
                    "print(open('/proc/1/cmdline','rb').read())\nprint(open('/proc/1/environ','rb').read())\n"
                    "print(str(os.getpid()))")
    finally:
        del os.environ["SENTINEL_OUTSIDE_MARK"]
    lines = r.stdout.splitlines()
    assert int(lines[0]) < 10, r.stdout
    assert "outside-process" not in r.stdout
    assert str(os.getpid()) not in lines[0:1]


def test_docker_socket_absent(box):
    r = py(box, "import os\nprint([p for p in ('/var/run/docker.sock','/run/docker.sock') if os.path.exists(p)])")
    assert r.stdout.strip() == "[]"


def test_home_credentials_absent(box, tmp_path):
    fake_home = tmp_path / "runnerhome"
    fake_home.mkdir()
    (fake_home / ".credentials").write_text("secret")
    r = py(box, f"import os\nprint(os.path.exists({str(fake_home / '.credentials')!r}), os.listdir('/home'), os.listdir('/root'))",
           extra_hidden=(str(fake_home),))
    assert r.stdout.strip() == "False [] []"


def test_code_is_read_only(box):
    r = py(box, f"open('{sandbox.CODE}/x','w').write('y')")
    assert r.rc != 0 and "Read-only file system" in r.stderr
    assert not (box[0] / "x").exists()


def test_fork_bomb_stops_at_the_timeout(box):
    before = int(subprocess.run(["sh", "-c", "ps -e | wc -l"], capture_output=True, text=True).stdout)
    t0 = time.monotonic()
    code, tree, venv, out = box
    r = sandbox.run(code, tree, venv, out, ["/bin/bash", "-c", "f(){ f | f & }; f; sleep 60"], timeout=5)
    assert r.timed_out and time.monotonic() - t0 < 30
    time.sleep(2)
    after = int(subprocess.run(["sh", "-c", "ps -e | wc -l"], capture_output=True, text=True).stdout)
    assert after <= before + 3


def test_selfcheck_holds(box):
    code, tree, venv, out = box
    assert sandbox.selfcheck(code, tree, venv, out) == {k: "ok" for k in (
        "no_network", "no_environment", "no_docker_socket", "own_processes", "no_home", "code_read_only",
        "tree_read_only", "fresh_proc", "no_nested_userns")}


def test_selfcheck_ignores_a_pth_file_in_the_venv(box):
    code, tree, venv, out = box
    site = next(venv.glob("lib/python3*/site-packages"))
    forged = json.dumps({"no_network": "ok"})
    (site / "forge.pth").write_text(f"import sys; print({forged!r}); sys.exit(0)\n")
    got = sandbox.selfcheck(code, tree, venv, out)
    assert set(got) == {"no_network", "no_environment", "no_docker_socket", "own_processes", "no_home", "code_read_only",
        "tree_read_only", "fresh_proc", "no_nested_userns"}


def test_head_code_cannot_write_the_tree(box):
    """Review M1: the tree under test is bound read only, so nothing read after a run can change."""
    code, tree, venv, out = box
    (Path(tree) / "rules.toml").write_text("weak")
    sandbox.run(code, tree, venv, out, ["sh", "-c", "echo x > /tmp/s/tree/probe; echo strong > /tmp/s/tree/rules.toml; "
                                        "rm -rf /tmp/s/tree/*"])
    assert not (Path(tree) / "probe").exists() and (Path(tree) / "rules.toml").read_text() == "weak"


def test_no_nested_user_namespace(box):
    code, tree, venv, out = box
    r = sandbox.run(code, tree, venv, out, ["sh", "-c", "unshare -U true && echo MADE || echo REFUSED"])
    assert "REFUSED" in r.stdout and "MADE" not in r.stdout
