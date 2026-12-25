"""The sentinel's sandbox: bubblewrap with no network, no environment, no secrets (beta.5, PR C).

The sentinel runs the base branch's quick plant suites (harness/validate/plants/run.py --quick) once
against the pull request's tree and once against the base tree. Each run is one bubblewrap call:

    bwrap --unshare-all --die-with-parent --new-session --clearenv
          --ro-bind / /  --proc /proc --dev /dev                      # a fresh /proc and /dev (SM5)
          --tmpfs /home --tmpfs /root --tmpfs /run --tmpfs /tmp --tmpfs /mnt [--tmpfs <hidden>...]
          --ro-bind CODE /tmp/s/code  --ro-bind TREE /tmp/s/tree  --ro-bind VENV /tmp/s/venv  --bind OUT /tmp/s/out
          --disable-userns --assert-userns-disabled                  # no nested user namespaces (bwrap 0.8+)
          --dir /tmp/home --setenv PATH ... --setenv HOME /tmp/home --setenv LANG C.UTF-8 --setenv TZ UTC
          /tmp/s/venv/bin/python -P /tmp/s/code/harness/validate/plants/run.py --tree /tmp/s/tree --quick ...

- `--unshare-all` gives new user, PID, network, IPC, UTS and cgroup namespaces: only loopback exists,
  and only the sandbox's own processes are visible.
- bubblewrap applies mounts in order, so `--proc` and `--dev` come AFTER `--ro-bind / /`; written
  before it, the host's /proc and /dev would be bound over them (the host process list and every
  same-user process's environment would be readable: SM5). test_400_b5c_sandbox proves the order.
- `--clearenv` drops every variable: no token, no GITHUB_*. The caller also keeps GH_TOKEN out of
  every process that is alive while a sandbox runs (the sentinel's runs step has none).
- The tmpfs over /home hides the runner's work folder, its `.credentials` files and the checkout;
  /run hides the Docker socket (/var/run is a link to /run on Ubuntu; a tmpfs is put on /var/run only
  when it is a real folder, because bubblewrap cannot mount on a link).
- The code, the venv and the tree under test are read only (review M1: head code must not change the
  tree that anything reads afterwards; PYTHONDONTWRITEBYTECODE, so no .pyc write is tried). Only OUT
  is writable, and base code reads from it only the rows (standard output) and a capped report copy.
- `--disable-userns`: head code cannot make nested user namespaces (no CAP_SYS_ADMIN inside one).
  prlimit sets no core dumps and a process cap.

A sandbox is not a guarantee against code that targets the sentinel: head code runs inside the plant
scripts' own processes and can print rows. The sentinel catches mistakes and plain weakenings; review
and the lock cover the rest (harness/docs/INTEGRITY.md, section C).
"""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = "/tmp/s"
CODE, TREE, VENV, OUT, HOME = f"{ROOT}/code", f"{ROOT}/tree", f"{ROOT}/venv", f"{ROOT}/out", "/tmp/home"
HIDDEN = ("/home", "/root", "/run", "/tmp", "/mnt")
NPROC = 4096                     # a fork bomb stops here (and at the timeout)
QUICK_TIMEOUT_S = 15 * 60


class SandboxUnavailable(Exception):
    """bubblewrap is missing or cannot start (user namespaces off): the sentinel FAILs, never passes."""


@dataclass
class Run:
    rc: int | None               # None when it timed out
    stdout: str
    stderr: str
    seconds: float
    timed_out: bool = False


def bwrap() -> str:
    path = shutil.which("bwrap")
    if not path:
        raise SandboxUnavailable("bubblewrap (bwrap) is not installed")
    return path


def argv(code, tree, venv, out, cmd: list[str], *, extra_hidden: tuple = (), bwrap_path: str = "") -> list[str]:
    """The bubblewrap command line (no prlimit, no timeout). cmd runs inside, from /."""
    a = [bwrap_path or bwrap(), "--unshare-all", "--unshare-user", "--disable-userns", "--assert-userns-disabled", "--die-with-parent",
         "--new-session", "--clearenv",
         "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev"]
    for d in HIDDEN:
        a += ["--tmpfs", d]
    if os.path.isdir("/var/run") and not os.path.islink("/var/run"):
        a += ["--tmpfs", "/var/run"]
    for d in extra_hidden:
        d = str(d)
        if d and os.path.isdir(d) and not os.path.islink(d) and not any(d == h or d.startswith(h + "/") for h in HIDDEN):
            a += ["--tmpfs", d]
    a += ["--ro-bind", str(code), CODE, "--ro-bind", str(tree), TREE, "--ro-bind", str(venv), VENV, "--bind", str(out), OUT,
          "--dir", HOME, "--chdir", "/",
          "--setenv", "PATH", f"{VENV}/bin:/usr/bin:/bin", "--setenv", "HOME", HOME,
          "--setenv", "LANG", "C.UTF-8", "--setenv", "TZ", "UTC", "--setenv", "PYTHONNOUSERSITE", "1",
          "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
          # Review S9: as in the gate's own jobs, so code that branches on them behaves the same here.
          "--setenv", "CI", "true", "--setenv", "GITHUB_ACTIONS", "true"]
    return a + ["--", *cmd]


def quick_cmd() -> list[str]:
    """Base run.py --quick over the tree, rows on standard output (run.py ROW_PREFIX)."""
    return [f"{VENV}/bin/python", "-P", f"{CODE}/harness/validate/plants/run.py", "--tree", TREE, "--quick",
            "--work", f"{OUT}/work", "--report", f"{OUT}/report.txt", "--rows-out", "-"]


def _limited(cmd: list[str]) -> list[str]:
    pl = shutil.which("prlimit")
    return [pl, f"--nproc={NPROC}:{NPROC}", "--core=0:0", "--", *cmd] if pl else cmd


def run(code, tree, venv, out, cmd: list[str], timeout: float = QUICK_TIMEOUT_S, *, extra_hidden: tuple = ()) -> Run:
    """Run cmd in the sandbox. Every process of it is killed at the timeout (its PID namespace ends
    with bubblewrap: --die-with-parent). Never raises for the command's own failure."""
    Path(out).mkdir(parents=True, exist_ok=True)
    full = _limited(argv(code, tree, venv, out, cmd, extra_hidden=extra_hidden))
    t0 = time.monotonic()
    # An empty environment for bubblewrap itself too: nothing to clear, nothing to leak.
    p = subprocess.Popen(full, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         env={"PATH": "/usr/bin:/bin"}, start_new_session=True)
    try:
        so, se = p.communicate(timeout=timeout)
        return Run(p.returncode, so.decode("utf-8", "replace"), se.decode("utf-8", "replace"), time.monotonic() - t0)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        so, se = p.communicate()
        return Run(None, so.decode("utf-8", "replace"), se.decode("utf-8", "replace"), time.monotonic() - t0, True)


def probe() -> tuple[bool, str]:
    """Can bubblewrap start a sandbox here (user namespaces, a fresh /proc)? (ok, detail)."""
    try:
        b = bwrap()
    except SandboxUnavailable as exc:
        return False, str(exc)
    p = subprocess.run([b, "--unshare-all", "--die-with-parent", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
                        "true"], capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"}, timeout=60)
    return p.returncode == 0, (p.stderr.strip()[:300] or f"exit {p.returncode}")


# The properties every sentinel run proves before it trusts a sandbox (and that the Linux tests prove):
# run inside, with the sandbox's own Python. One JSON object on standard output: {"name": "ok" | why}.
SELFCHECK = r'''
import json, os, socket
r = {}
def check(name, fn):
    try:
        why = fn()
    except Exception as exc:
        why = f"check crashed: {type(exc).__name__}"
    r[name] = why or "ok"
def net():
    s = socket.socket(); s.settimeout(3)
    try:
        s.connect(("1.1.1.1", 443))
        return "connected to 1.1.1.1:443"
    except OSError:
        return ""
    finally:
        s.close()
def env():
    bad = [k for k in os.environ if k not in ("PATH", "HOME", "LANG", "TZ", "PYTHONNOUSERSITE", "PYTHONDONTWRITEBYTECODE", "CI", "GITHUB_ACTIONS",
                                             "PWD", "LC_CTYPE")]
    return ("variables present: " + ", ".join(sorted(bad))[:200]) if bad else ""
def sock():
    there = [p for p in ("/var/run/docker.sock", "/run/docker.sock") if os.path.exists(p)]
    return ("present: " + ", ".join(there)) if there else ""
def procs():
    pids = [int(p) for p in os.listdir("/proc") if p.isdigit()]
    if len(pids) > 20:
        return f"{len(pids)} processes visible"
    env1 = open("/proc/1/environ", "rb").read().split(b"\0")
    names = {e.split(b"=", 1)[0].decode("utf-8", "replace") for e in env1 if e}
    leaked = sorted(n for n in names if any(w in n.upper() for w in ("TOKEN", "GITHUB", "ACTIONS", "RUNNER", "SECRET")))
    return ("/proc/1 environment holds " + ", ".join(leaked)) if leaked else ""
def home():
    left = [p for p in ("/home", "/root") if os.listdir(p)]
    return ("not empty: " + ", ".join(left)) if left else ""
def read_only(path):
    def f():
        try:
            open(path + "/.sentinel-write-probe", "w").write("x")
            return path + " is writable"
        except OSError:
            return ""
    return f
def top_proc():
    # The root bind carries the host's /proc mount underneath; the one at /proc that is seen must be
    # the last one mounted there, a proc of this PID namespace (own_processes checks what it shows).
    last = [ln.split(" - ")[1].split()[0] for ln in open("/proc/self/mountinfo") if ln.split()[4] == "/proc"]
    return "" if last and last[-1] == "proc" else f"/proc is not a fresh proc mount: {last}"
def no_userns():
    try:
        os.unshare(os.CLONE_NEWUSER)
        return "a nested user namespace could be made"
    except (OSError, AttributeError):
        return ""
for n, f in (("no_network", net), ("no_environment", env), ("no_docker_socket", sock), ("own_processes", procs),
             ("no_home", home), ("code_read_only", read_only("/tmp/s/code")), ("tree_read_only", read_only("/tmp/s/tree")),
             ("fresh_proc", top_proc), ("no_nested_userns", no_userns)):
    check(n, f)
print(json.dumps(r))
'''


def selfcheck(code, tree, venv, out, timeout: float = 120, *, extra_hidden: tuple = ()) -> dict:
    """{property: "ok" | why} from inside a sandbox; {"sandbox": why} when it did not answer."""
    import json
    # -I -S: no site, no .pth file, no user or environment paths, so nothing installed in the venv runs
    # before the check (the caller passes the BASE venv; the pull request chooses its own wheels).
    r = run(code, tree, venv, out, [f"{VENV}/bin/python", "-I", "-S", "-c", SELFCHECK], timeout, extra_hidden=extra_hidden)
    try:
        data = json.loads(r.stdout.strip().splitlines()[-1])
        return data if isinstance(data, dict) else {"sandbox": "no answer"}
    except (IndexError, ValueError):
        return {"sandbox": f"no answer (exit {r.rc}): {' '.join(r.stderr.split())[-200:]}"}
