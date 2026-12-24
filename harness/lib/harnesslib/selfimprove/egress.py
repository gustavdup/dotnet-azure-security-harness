"""The outbound limit of the self-improvement AI jobs (4.0.0-beta.5 PR F).

si-roles, si-code and si-review run the AI command line, and every command it runs, in an agent
container on a Docker network made with --internal (no gateway, no route out). Its only exit is the
egress proxy container (egressproxy.py), attached to that network and to a normal bridge, which allows
`CONNECT host:443` to the run's allowlist and nothing else. The allowlist never holds a GitHub host:
checkout, artifacts, issues, the push and comments stay in harness steps outside the container, with
the job token.

    outside the container (harness steps, job token)      the agent container (no route out)
    checkout, artifacts, issue reads, push, comments       AI command line + the commands it runs
               |                                                     | HTTPS_PROXY
               v                                                     v
           GitHub                         egress proxy: CONNECT :443 to the AI provider's hosts only

What this module does (the workflow calls `python -m harnesslib.selfimprove.egress <command>`):
- allowlist(): the hosts of the providers a job uses (harness/config/egress.yml), plus a repo's package
  mirrors for the code role, minus the `never` list. A GitHub host is refused, never dropped quietly.
- agent_runner(): HARNESS_AGENT_RUNNER, validated (si-switch's output agent_runner).
- `up`: checks the runner's Ubuntu release against agent-base, makes the two networks, starts the
  proxy, and proves inside a throwaway agent container that DNS and direct connections fail, that
  CONNECT to api.github.com gets 403 and CONNECT to the first allowed host gets 200 (exit 3 otherwise).
- container_argv(): the `docker run` of one AI call (providers/_cli.Cli.run, HARNESS_SI_EGRESS=container).
- `prefetch` (si-code): the packages, fetched before any AI call, mounted read-only.
- `down` (if: always()): removes the containers and networks by their names only (never a prune: the
  Docker daemon is shared), writes the "Outbound connections" table to the job summary, and exits 2
  when the log shows a refused host.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import yaml

MODE_ENV = "HARNESS_SI_EGRESS"          # "container" in the AI jobs; unset outside Actions (local runs, tests)
STATE_ENV = "HARNESS_SI_EGRESS_STATE"   # the state file `up` writes (GITHUB_ENV)
RUNNER_ENV = "HARNESS_AGENT_RUNNER"
FOUNDRY_ENV = "HARNESS_SI_FOUNDRY_RESOURCE"
EGRESS_FILE = "config/egress.yml"
SECCOMP_FILE = "config/agent-seccomp.json"
AGENT_DOCKERFILE = "images/agent-base/Dockerfile"
PROXY_ALIAS = "egress-proxy"
PROXY_PORT = 3128
PROXY_URL = f"http://{PROXY_ALIAS}:{PROXY_PORT}"
WORK = "/work"
HOME = "/home/agent"
DEPS = "/deps"

# The runner ids HARNESS_AGENT_RUNNER may hold, and the 4.1 self-hosted label shape.
RUNNERS = ("ubuntu-latest", "ubuntu-26.04")   # 26.04: the agent image's release (agent_ubuntu, a test pins it)
DEFAULT_RUNNER = "ubuntu-latest"
_AGENT_LABEL = re.compile(r"^harness-agent(-[a-z0-9]+){0,3}$")
PR_EVENTS = ("pull_request", "pull_request_target")
RUNNER_MESSAGE = "HARNESS_AGENT_RUNNER must be ubuntu-latest, ubuntu-26.04 or a harness-agent-* label"

# Providers the switch refuses for the AI roles under the container in beta.5 (Fable choice 5).
REFUSED = {"copilot": ("the Copilot CLI provider is refused for the AI roles in beta.5: the Copilot CLI needs "
                       "api.github.com, which the agent container never reaches; use claude, claude-subscription "
                       "or foundry")}
NO_HOSTS = ("fake",)   # the test provider makes no network call

# The text roles (si-roles, si-review) and the code role (si-code, engine runner).
TEXT_ROLES = ("create_issue", "review_issue", "plan", "review")

_HOST = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
_RESOURCE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
_IPV4ISH = re.compile(r"^[0-9.]+$")
UBUNTU = {"resolute": "26.04", "noble": "24.04", "jammy": "22.04"}

# The one line the code role is told when the container holds its commands (_cli.render).
CODE_FACT = ("Network: your commands run in a container whose only way out is the AI provider. Packages the "
             "repository already uses were fetched before you started (offline restore works for them); a "
             "change that adds a package or a new version cannot restore it unless a person lists a package "
             "mirror in .harness/self-improve.yml (egress.package_mirrors). Do not try to reach GitHub or the "
             "internet: it is refused and reported.")

# Variables that hold a host folder the child needs (mounted read-write at the same path).
PATH_ENV = ("CLAUDE_CONFIG_DIR", "COPILOT_HOME", "AZURE_CONFIG_DIR")
# Never passed into the container, whatever the scrubbed environment holds.
DROP_ENV = ("PATH", "HOME", "TMPDIR", "RUNNER_TEMP", "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "HTTPS_PROXY", "HTTP_PROXY",
            "NO_PROXY", "https_proxy", "http_proxy", "no_proxy", "GITHUB_TOKEN", "GH_TOKEN", "GH_API_TOKEN")
DROP_PREFIX = ("GITHUB_", "ACTIONS_", "RUNNER_", "HARNESS_SI_APP", "HARNESS_SI_AGENT_TOKEN", "HARNESS_SI_VARS_TOKEN")
# Host folders a CLI install may never be mounted from (it would cover the image's own).
SYSTEM_DIRS = ("/", "/usr", "/usr/local", "/bin", "/sbin", "/lib", "/opt", "/etc", "/home", "/tmp", "/var")
SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


class EgressError(Exception):
    """A refused configuration or a failed setup: the job stops (exit 3), before any AI call."""


# ---------------------------------------------------------------- configuration


def home() -> Path:
    h = os.environ.get("HARNESS_HOME", "")
    return Path(h) if h else Path(__file__).resolve().parents[3]


def load(path: Path | None = None) -> dict:
    """harness/config/egress.yml, shape-checked."""
    f = Path(path) if path else home() / EGRESS_FILE
    try:
        doc = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise EgressError(f"{EGRESS_FILE}: cannot be read ({type(exc).__name__})") from None
    if not isinstance(doc, dict) or set(doc) != {"version", "providers", "never", "container_env"} or doc["version"] != 1:
        raise EgressError(f"{EGRESS_FILE}: exactly version: 1, providers, never and container_env")
    prov, never, cenv = doc["providers"], doc["never"], doc["container_env"]
    if not isinstance(prov, dict) or not all(isinstance(v, list) and all(isinstance(h, str) for h in v) for v in prov.values()):
        raise EgressError(f"{EGRESS_FILE}: providers is a mapping of provider: [host, ...]")
    if not isinstance(never, list) or not all(isinstance(h, str) and h.strip() for h in never):
        raise EgressError(f"{EGRESS_FILE}: never is a list of hosts and .suffixes")
    if not isinstance(cenv, dict) or not all(re.match(r"^[A-Z][A-Z0-9_]*$", str(k)) for k in cenv):
        raise EgressError(f"{EGRESS_FILE}: container_env is a mapping of NAME: value")
    return {"providers": {str(k): [str(h).strip().lower() for h in v] for k, v in prov.items()},
            "never": [str(h).strip().lower() for h in never],
            "container_env": {str(k): str(v) for k, v in cenv.items()}}


def norm(host: str) -> str:
    return str(host or "").strip().lower().rstrip(".")


def is_never(host: str, never) -> bool:
    """host is a never entry, or ends with a never entry that starts with a dot (or equals it without the dot)."""
    h = norm(host)
    for n in never:
        n = norm(n)
        if n.startswith("."):
            if h.endswith(n) or h == n[1:]:
                return True
        elif h == n:
            return True
    return False


def valid_host(host: str) -> bool:
    h = norm(host)
    return bool(_HOST.match(h)) and not _IPV4ISH.match(h)


def provider_hosts(cfg: dict, provider: str, foundry_resource: str = "") -> list:
    """The hosts of one provider, with {resource} filled in. A provider every host of which is a never host
    (or one with no entry) is refused."""
    if provider in REFUSED:
        raise EgressError(REFUSED[provider])
    if provider in NO_HOSTS:
        return []
    if provider not in cfg["providers"]:
        raise EgressError(f"provider {provider!r} has no hosts in {EGRESS_FILE}")
    out = []
    for h in cfg["providers"][provider]:
        if "{resource}" in h:
            res = str(foundry_resource or "").strip().lower()
            if not _RESOURCE.match(res):
                raise EgressError(f"{FOUNDRY_ENV} must be the Foundry resource name (a DNS label: lowercase letters, "
                                  "digits and dashes)")
            h = h.replace("{resource}", res)
        if not valid_host(h):
            raise EgressError(f"{EGRESS_FILE}: {provider}: {h!r} is not a host name")
        out.append(norm(h))
    if out and all(is_never(h, cfg["never"]) for h in out):
        raise EgressError(f"provider {provider}: every host it needs is a GitHub host, which the agent container never reaches")
    return out


def check_mirrors(mirrors, never) -> list:
    """The package mirror hosts of a repo's settings (egress.package_mirrors): plain hosts, never a GitHub host."""
    out = []
    for m in mirrors or ():
        h = norm(m) if isinstance(m, str) else ""
        if not valid_host(h):
            raise EgressError(f"egress.package_mirrors: {str(m)[:80]!r} is not a plain host name (no scheme, port or path)")
        if is_never(h, never):
            raise EgressError(f"egress.package_mirrors: {h} is a GitHub host, which the agent container never reaches")
        out.append(h)
    return out


def allowlist(cfg: dict, providers, foundry_resource: str = "", mirrors=()) -> list:
    """The union of the providers' hosts plus the package mirrors, minus the never list (sorted)."""
    hosts = set()
    for p in sorted({str(p) for p in providers if p}):
        hosts.update(provider_hosts(cfg, p, foundry_resource))
    hosts.update(check_mirrors(mirrors, cfg["never"]))
    return sorted(h for h in hosts if not is_never(h, cfg["never"]))


def ai_providers(settings) -> dict:
    """{"text": [providers of the text roles], "code": [provider of the code role, engine runner only]}."""
    text = sorted({settings.role(r).provider for r in TEXT_ROLES})
    code = settings.role("code")
    return {"text": text, "code": [code.provider] if code.engine == "runner" else []}


def refused(providers) -> str:
    for p in sorted(set(providers)):
        if p in REFUSED:
            return REFUSED[p]
    return ""


def agent_runner(value: str, event: str) -> str:
    """The validated HARNESS_AGENT_RUNNER (empty: ubuntu-latest)."""
    v = str(value or "").strip()
    if not v:
        return DEFAULT_RUNNER
    if v in RUNNERS:
        return v
    if re.fullmatch(r"ubuntu-\d\d\.\d\d", v):
        raise EgressError(f"{RUNNER_MESSAGE}: {v} is not the agent image's Ubuntu release (harness/images/agent-base "
                          "is 26.04, and the runner's release must match it)")
    if _AGENT_LABEL.match(v):
        if event in PR_EVENTS:
            raise EgressError(f"{RUNNER_MESSAGE}; a harness-agent-* runner never runs a {event} event")
        return v
    raise EgressError(RUNNER_MESSAGE)


def agent_ubuntu(dockerfile: Path | None = None) -> str:
    """The Ubuntu release the agent-base image pins (its tag ends with the codename, -resolute: 26.04)."""
    f = Path(dockerfile) if dockerfile else home() / AGENT_DOCKERFILE
    text = f.read_text(encoding="utf-8")
    m = re.search(r"^FROM\s+\S+:(?P<tag>[A-Za-z0-9._-]+)@sha256:[0-9a-f]{64}\s*$", text, re.M)
    codename = (m.group("tag").rsplit("-", 1)[-1] if m else "")
    if codename not in UBUNTU:
        raise EgressError(f"{AGENT_DOCKERFILE}: the tag must end with an Ubuntu codename ({', '.join(UBUNTU)})")
    return UBUNTU[codename]


def release_problem(os_release: str, want: str) -> str:
    """"" when the runner's /etc/os-release is Ubuntu `want`; else why not (the agent image mounts two host
    binaries, bwrap and the CLI, so the releases must match)."""
    vals = dict(re.findall(r'^([A-Z_]+)="?([^"\n]*)"?$', os_release or "", re.M))
    got = vals.get("VERSION_ID", "")
    if vals.get("ID") != "ubuntu" or got != want:
        name = "Ubuntu" if vals.get("ID") == "ubuntu" else (vals.get("ID") or "unknown")
        return f"runner is {name} {got or '?'}, agent image is {want}: update harness/images/agent-base"
    return ""


# ---------------------------------------------------------------- names, state


def safe_name(s: str) -> str:
    return re.sub(r"[^a-z0-9-]+", "-", str(s).lower()).strip("-")[:40] or "x"


@dataclass
class Names:
    prefix: str

    @classmethod
    def for_job(cls, run_id: str, attempt: str, job: str, leg: str) -> "Names":
        return cls("-".join(safe_name(x) for x in (run_id or "local", attempt or "1", job or "job", leg or "0")))

    @property
    def internal(self) -> str:
        return f"si-int-{self.prefix}"

    @property
    def outside(self) -> str:
        return f"si-out-{self.prefix}"

    @property
    def proxy(self) -> str:
        return f"si-proxy-{self.prefix}"

    def agent(self, n: str) -> str:
        return f"si-agent-{self.prefix}-{safe_name(n)}"

    @property
    def agent_prefix(self) -> str:
        return f"si-agent-{self.prefix}-"


def load_state(path: str | None = None) -> dict:
    p = path or os.environ.get(STATE_ENV, "")
    if not p or not Path(p).is_file():
        raise EgressError(f"{MODE_ENV}=container but the egress setup did not run in this job (no {STATE_ENV})")
    return json.loads(Path(p).read_text(encoding="utf-8"))


# ---------------------------------------------------------------- the docker command lines


def security_opts(state: dict) -> list:
    """Every agent container: non-root, no capability, no new privileges. The code role's container also
    gets the harness seccomp profile and AppArmor unconfined, so Claude Code's bubblewrap can start
    (CLAUDE_CODE_SUBPROCESS_ENV_SCRUB); the text roles keep Docker's defaults."""
    out = ["--cap-drop", "ALL", "--security-opt", "no-new-privileges"]
    if state.get("role") == "code" and state.get("bwrap"):
        out += ["--security-opt", f"seccomp={state['seccomp']}", "--security-opt", "apparmor=unconfined"]
        if state.get("systempaths_unconfined"):
            out += ["--security-opt", "systempaths=unconfined"]
    return out


def _bind(src: str, dst: str, ro: bool) -> list:
    if "," in src or "," in dst:
        raise EgressError("a mount path holds a comma")
    return ["--mount", f"type=bind,src={src},dst={dst}" + (",readonly" if ro else "")]


def _host_tools(state: dict) -> list:
    """The code role's sandbox tools from the runner (bubblewrap and socat: Claude Code's command sandbox,
    which CLAUDE_CODE_SUBPROCESS_ENV_SCRUB requires) and any library of theirs the image lacks, read-only at
    the same path. The runner and the image are the same Ubuntu release (release_problem)."""
    if state.get("role") != "code" or not state.get("bwrap"):
        return []
    out = []
    for src, dst in state.get("host_tools") or ():
        out += _bind(src, dst, ro=True)
    return out


def tool_libs(tools: list) -> list:
    """The shared libraries the runner's ldd resolves for tools (absolute paths)."""
    libs = []
    for t in tools:
        p = subprocess.run(["ldd", t], capture_output=True, text=True)
        for m in re.finditer(r"=>\s+(/\S+)", p.stdout or ""):
            if m.group(1) not in libs:
                libs.append(m.group(1))
    return libs


def missing_in_image(image: str, paths: list) -> list:
    """The paths that do not exist in the image (a throwaway container, no network)."""
    if not paths:
        return []
    p = _docker(["run", "--rm", "--network", "none", "--entrypoint", "sh", image, "-c",
                 'for f; do [ -e "$f" ] || echo "$f"; done', "sh", *paths])
    return [x for x in p.stdout.splitlines() if x.strip()]


def cli_root(cli_path: str) -> str:
    """The install folder of the AI command line (its npm prefix: the folder above bin/), mounted read-only."""
    p = Path(cli_path)
    root = str(p.parent.parent) if p.parent.name == "bin" else str(p.parent)
    if root.rstrip("/") in [d.rstrip("/") or "/" for d in SYSTEM_DIRS] or root in ("", "/"):
        raise EgressError(f"the AI command line at {cli_path} is not in its own install folder (setup-node's tool cache): "
                          "its folder cannot be mounted into the agent container")
    return root


def container_env(env: dict, state: dict, cli_bin: str) -> dict:
    """The agent container's environment: the scrubbed child environment without host paths and GitHub
    variables, plus the proxy, the container_env of egress.yml and the prefetched package folders."""
    out = {}
    for k, v in (env or {}).items():
        if k in DROP_ENV or k.startswith(DROP_PREFIX) or v is None:
            continue
        out[k] = str(v)
    path = [cli_bin]
    deps = state.get("deps") or {}
    if deps.get("venv"):
        path.insert(0, f"{DEPS}/venv/bin")
    out.update({"PATH": ":".join(path + [SAFE_PATH]), "HOME": HOME, "TMPDIR": "/tmp",
                "HTTPS_PROXY": PROXY_URL, "HTTP_PROXY": PROXY_URL, "https_proxy": PROXY_URL, "http_proxy": PROXY_URL,
                "NO_PROXY": "", "no_proxy": ""})
    out.update(state.get("container_env") or {})
    if deps.get("nuget"):
        out["NUGET_PACKAGES"] = f"{DEPS}/nuget"
        # Restore checks advisories online by default (NuGetAudit); the gate's PR-01 does that, not this container.
        out["NuGetAudit"] = "false"
    if deps.get("npm"):
        out["NODE_PATH"] = f"{DEPS}/npm/node_modules"
    if out.get("CLAUDE_CODE_USE_FOUNDRY") == "1" and not out.get("AZURE_CONFIG_DIR") and state.get("azure_config"):
        out["AZURE_CONFIG_DIR"] = state["azure_config"]
    if not state.get("bwrap"):
        # The fallback (INTEGRITY.md section F): without bubblewrap the scrub cannot run; the container then
        # holds exactly one credential, whose only exit is its provider.
        out.pop("CLAUDE_CODE_SUBPROCESS_ENV_SCRUB", None)
    return out


def git_mask(work: Path) -> list:
    """The checkout's git metadata is never visible in the agent container: an empty read-only tmpfs (root's,
    mode 0555; the container's user is not root and has no capability) over /work/.git, or /dev/null over a
    .git file. So nothing in the container can write a hook, a filter, a config or commondir that a harness
    step on the runner would later run (review MF1). The runner computes the patch with a copy of .git taken
    before the call (runner.extract_patch)."""
    g = Path(work) / ".git"
    if g.is_symlink():
        raise EgressError(f"{g} is a symlink: refused")
    if g.is_dir():
        return ["--mount", f"type=tmpfs,dst={WORK}/.git,tmpfs-size=4096,tmpfs-mode=0555"]
    if g.is_file():
        return _bind("/dev/null", f"{WORK}/.git", ro=True)
    return []


def container_argv(state: dict, cli_path: str, args: list, cwd: str, writable: bool, env: dict,
                   n: str = "") -> tuple:
    """(argv, env for the docker command) of one AI call in the agent container. The values of the
    container's variables are passed by name (`-e NAME`) from the docker command's own environment, so no
    credential is on a command line."""
    names = Names(state["prefix"])
    name = names.agent(n or f"{int(time.time() * 1000) % 10**10}")
    root = cli_root(cli_path)
    cenv = container_env(env, state, str(Path(cli_path).parent))
    uid, gid = state.get("uid", os.getuid()), state.get("gid", os.getgid())
    a = ["docker", "run", "--rm", "-i", "--name", name, "--network", names.internal,
         "--user", f"{uid}:{gid}", *security_opts(state), "--read-only",
         "--tmpfs", "/tmp:rw,nosuid,size=2g,mode=1777",
         "--tmpfs", f"{HOME}:rw,nosuid,size=1g,mode=0700,uid={uid},gid={gid}",
         "--pids-limit", "1024", "--memory", "6g", "--cpus", "3"]
    a += _bind(root, root, ro=True)
    if state.get("passwd"):
        a += _bind(state["passwd"], "/etc/passwd", ro=True) + _bind(state["group"], "/etc/group", ro=True)
    a += _host_tools(state)
    deps = state.get("deps") or {}
    for key in ("nuget", "npm", "venv"):
        if deps.get(key):
            a += _bind(deps[key], f"{DEPS}/{key}", ro=True)
    if deps.get("python_root"):
        a += _bind(deps["python_root"], deps["python_root"], ro=True)
    for k in PATH_ENV:
        v = cenv.get(k, "")
        if v and os.path.isabs(v) and Path(v).is_dir():
            a += _bind(v, v, ro=False)
    if cenv.get("CLAUDE_CODE_USE_FOUNDRY") == "1":
        for p in state.get("azure_mounts") or ():
            a += _bind(p, p, ro=True)
    work = Path(cwd).resolve()
    a += _bind(str(work), WORK, ro=not writable)
    a += git_mask(work)
    a += ["-w", WORK]
    for k in sorted(cenv):
        a += ["-e", k]
    a += ["--entrypoint", cli_path, state["image"], *[str(x) for x in args]]
    bad = problems(a)
    if bad:
        raise EgressError("the agent container command line is refused: " + "; ".join(bad))
    denv = {k: os.environ[k] for k in ("PATH", "HOME", "DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CONTEXT") if os.environ.get(k)}
    denv.update(cenv)
    return a, denv


def problems(argv: list) -> list:
    """What an agent container command line must never hold (the golden test and plant si-egress-socket-mount).
    Only docker's own options are read (everything before --entrypoint), never the AI command line's arguments."""
    argv = [str(x) for x in argv]
    argv = argv[:argv.index("--entrypoint")] if "--entrypoint" in argv else argv
    text = " ".join(argv)
    out = []
    if "docker.sock" in text:
        out.append("the Docker socket is mounted")
    for bad in ("--privileged", "--cap-add", "--network host", "--network=host", "--pid host", "--pid=host",
                "--userns host", "--ipc host", "--uts host"):
        if bad in text:
            out.append(f"{bad} is set")
    if "NET_ADMIN" in text:
        out.append("NET_ADMIN is named")
    i = argv.index("--network") if "--network" in argv else -1
    if i < 0 or not str(argv[i + 1]).startswith("si-int-"):
        out.append("the container is not on the internal network")
    passed = {x.split("=", 1)[0] for k, x in enumerate(argv) if k and argv[k - 1] == "-e"}
    for k in ("GITHUB_TOKEN", "GH_TOKEN", "HARNESS_SI_APP_PRIVATE_KEY", "HARNESS_SI_AGENT_TOKEN"):
        if k in passed:
            out.append(f"{k} is passed in")
    if any(x.startswith(("ACTIONS_", "GITHUB_")) and argv[k - 1] == "-e" for k, x in enumerate(argv)):
        out.append("a GitHub Actions variable is passed in")
    return out


def proxy_argv(names: Names, image: str, proxy_py: str, allow: str, logdir: str, user: str) -> list:
    """The proxy runs as the runner's own user (it writes the log the teardown step reads), no capability."""
    return ["docker", "run", "-d", "--name", names.proxy, "--network", names.outside, "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--user", user, "--memory", "256m", "--pids-limit", "64",
            *_bind(proxy_py, "/p/proxy.py", ro=True), *_bind(allow, "/p/allow.txt", ro=True),
            *_bind(logdir, "/p/log", ro=False), image, "python", "-I", "/p/proxy.py", "--allow", "/p/allow.txt",
            "--listen", f"0.0.0.0:{PROXY_PORT}", "--log", "/p/log/egress.jsonl"]


# The startup checks, run by bash in a throwaway agent container on the internal network (exit 3 on any).
STARTUP_SCRIPT = r"""
set -u
fail() { echo "egress startup check failed: $1"; exit 3; }
connect() {  # connect HOST: the proxy's status for CONNECT HOST:443
  local line
  exec 3<>"/dev/tcp/$PROXY_HOST/$PROXY_PORT" || { echo "no-proxy"; return; }
  printf 'CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n' "$1" "$1" >&3
  IFS= read -r -t 15 line <&3 || line=""
  exec 3>&- 3<&-
  set -- $line
  echo "${2:-none}"
}
if timeout 10 getent hosts example.com >/dev/null 2>&1; then fail "the internal network resolves outside names (a DNS exit)"; fi
if timeout 10 bash -c 'exec 3<>/dev/tcp/1.1.1.1/443' 2>/dev/null; then fail "a direct connection left the internal network"; fi
s=$(connect api.github.com); [ "$s" = 403 ] || fail "CONNECT api.github.com:443 through the proxy gave $s, not 403"
s=$(connect "$FIRST_HOST"); [ "$s" = 200 ] || fail "CONNECT $FIRST_HOST:443 through the proxy gave $s, not 200"
if [ "${BWRAP_PROBE:-}" = 1 ]; then
  bwrap --ro-bind / / --dev /dev --proc /proc --unshare-all --die-with-parent --clearenv /bin/true \
    || fail "bubblewrap does not start inside the agent container"
  socat -V >/dev/null || fail "socat (Claude Code's command sandbox needs it) does not start inside the agent container"
fi
echo "egress startup checks passed"
"""


def startup_argv(state: dict) -> list:
    names = Names(state["prefix"])
    uid, gid = state.get("uid", os.getuid()), state.get("gid", os.getgid())
    a = ["docker", "run", "--rm", "--name", names.agent("check"), "--network", names.internal,
         "--user", f"{uid}:{gid}", *security_opts(state), "--read-only", "--tmpfs", "/tmp:rw,nosuid,size=64m",
         "--pids-limit", "64", "--memory", "256m"]
    a += _host_tools(state)
    first = (state.get("hosts") or [""])[0]
    a += ["-e", f"PROXY_HOST={PROXY_ALIAS}", "-e", f"PROXY_PORT={PROXY_PORT}", "-e", f"FIRST_HOST={first}",
          "-e", f"BWRAP_PROBE={'1' if state.get('role') == 'code' and state.get('bwrap') else '0'}",
          "--entrypoint", "bash", state["image"], "-c", STARTUP_SCRIPT]
    return a


# ---------------------------------------------------------------- the log


def read_log(path, offset: int = 0) -> list:
    out = []
    p = Path(path)
    if not p.is_file():
        return out
    for i, ln in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines()):
        if i < offset or not ln.strip():
            continue
        try:
            rec = json.loads(ln)
        except ValueError:
            continue
        if isinstance(rec, dict):
            out.append(rec)
    return out


def summarize(records: list) -> tuple:
    """(markdown table, [refused hosts]) of the proxy log: per host, connections, bytes and refusals."""
    rows: dict = {}
    for r in records:
        h = re.sub(r"[^a-z0-9.:\[\]-]", "?", str(r.get("host") or "?").lower())[:120]
        row = rows.setdefault(h, {"count": 0, "up": 0, "down": 0, "refused": 0})
        row["count"] += 1
        row["up"] += int(r.get("up") or 0)
        row["down"] += int(r.get("down") or 0)
        if not r.get("allowed") or int(r.get("status") or 0) in (403, 405):
            row["refused"] += 1
    lines = ["### Outbound connections (self-improvement agent container)", "",
             "| Host | Connections | Bytes up | Bytes down | Refused |", "|---|---:|---:|---:|---:|"]
    for h in sorted(rows):
        r = rows[h]
        lines.append(f"| `{h}` | {r['count']} | {r['up']} | {r['down']} | {r['refused']} |")
    if not rows:
        lines.append("| (none) | 0 | 0 | 0 | 0 |")
    return "\n".join(lines) + "\n", sorted(h for h, r in rows.items() if r["refused"])


# ---------------------------------------------------------------- commands (workflow steps)


def _docker(args: list, check: bool = True, **kw) -> subprocess.CompletedProcess:
    p = subprocess.run(["docker", *args], capture_output=True, text=True, **kw)
    if check and p.returncode != 0:
        raise EgressError(f"docker {args[0]} failed: {(p.stderr or p.stdout).strip()[-300:]}")
    return p


def _env_names() -> Names:
    e = os.environ
    return Names.for_job(e.get("GITHUB_RUN_ID", ""), e.get("GITHUB_RUN_ATTEMPT", ""), e.get("GITHUB_JOB", ""),
                         e.get("SI_EGRESS_LEG", ""))


def _image(var: str) -> str:
    v = str(os.environ.get(var, "")).strip()
    if not re.match(r"^[a-z0-9][a-z0-9._/:-]*@sha256:[0-9a-f]{64}$", v):
        raise EgressError(f"{var} is not an image pinned by digest (setup-job.sh sets it from harness/images)")
    return v


def job_hosts(role: str, providers: list) -> list:
    """The allowlist of one job: its providers' hosts; the code role adds the repo's package mirrors."""
    from .cli import _settings
    cfg = load()
    mirrors = ()
    if role == "code":
        mirrors = tuple(getattr(_settings(), "egress_mirrors", ()) or ())
    return allowlist(cfg, providers, os.environ.get(FOUNDRY_ENV, ""), mirrors)


def cmd_up(a) -> int:
    state_dir = Path(a.state)
    state_dir.mkdir(parents=True, exist_ok=True)
    want = agent_ubuntu()
    why = release_problem(Path(a.os_release).read_text(encoding="utf-8") if Path(a.os_release).is_file() else "", want)
    if why:
        raise EgressError(why)
    providers = [p for p in re.split(r"[\s,]+", a.providers or "") if p]
    msg = refused(providers)
    if msg:
        raise EgressError(msg)
    hosts = job_hosts(a.role, providers)
    if not hosts:
        raise EgressError("no AI provider host to allow: the job's providers make no network call")
    names = _env_names()
    image, proxy_image = _image("AGENT_BASE_IMAGE"), _image("EGRESS_PROXY_IMAGE")
    seccomp = home() / SECCOMP_FILE
    bwrap = a.role == "code" and not a.no_bwrap
    tools = []
    if bwrap:
        for t, dst in ((a.bwrap, "/usr/bin/bwrap"), (a.socat, "/usr/bin/socat")):
            if not Path(t).is_file():
                raise EgressError(f"{Path(dst).name} is not installed on the runner ({t}); the code role's container needs it "
                                  "(Claude Code's command sandbox)")
            tools.append([str(t), dst])
    allow = state_dir / "allow.txt"
    allow.write_text("".join(h + "\n" for h in hosts), encoding="utf-8")
    logdir = state_dir / "log"
    logdir.mkdir(mode=0o700, exist_ok=True)
    uid, gid = os.getuid(), os.getgid()
    (state_dir / "passwd").write_text(f"root:x:0:0:root:/root:/usr/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:"
                                      f"/usr/sbin/nologin\nagent:x:{uid}:{gid}:agent:{HOME}:/bin/bash\n", encoding="utf-8")
    (state_dir / "group").write_text(f"root:x:0:\nnogroup:x:65534:\nagent:x:{gid}:\n", encoding="utf-8")
    proxy_py = state_dir / "proxy.py"
    shutil.copyfile(Path(__file__).with_name("egressproxy.py"), proxy_py)
    cfg = load()
    state = {"version": 1, "prefix": names.prefix, "role": a.role, "image": image, "proxy_image": proxy_image,
             "hosts": hosts, "seccomp": str(seccomp), "bwrap": bwrap, "host_tools": tools,
             "systempaths_unconfined": bool(bwrap and a.systempaths_unconfined),
             "uid": uid, "gid": gid, "passwd": str(state_dir / "passwd"), "group": str(state_dir / "group"),
             "container_env": cfg["container_env"], "log": str(logdir / "egress.jsonl"), "log_offset": 0,
             "deps": json.loads((Path(a.deps) / "deps.json").read_text()) if a.deps and (Path(a.deps) / "deps.json").is_file() else {},
             "azure_config": str(Path(os.environ.get("HOME", "/nonexistent")) / ".azure"),
             "azure_mounts": [p for p in ("/opt/az", "/usr/bin/az") if Path(p).exists()]}
    (state_dir / "state.json").write_text(json.dumps(state, indent=1), encoding="utf-8")
    if os.environ.get("GITHUB_ENV"):
        with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as fh:
            fh.write(f"{STATE_ENV}={state_dir / 'state.json'}\n")
    if not a.no_pull:
        _docker(["pull", "-q", image])
        if _docker(["image", "inspect", proxy_image], check=False).returncode != 0:
            _docker(["pull", "-q", proxy_image])
    if bwrap:
        libs = tool_libs([t for t, _d in tools]) if shutil.which("ldd") else []
        for lib in missing_in_image(image, libs):
            state["host_tools"].append([lib, lib])
        for m in a.extra_mount:
            src, _, dst = m.partition(":")
            state["host_tools"].append([src, dst or src])
        (state_dir / "state.json").write_text(json.dumps(state, indent=1), encoding="utf-8")
    _docker(["network", "create", "--internal", names.internal])
    _docker(["network", "create", names.outside])
    _docker(proxy_argv(names, proxy_image, str(proxy_py), str(allow), str(logdir), f"{uid}:{gid}")[1:])
    _docker(["network", "connect", "--alias", PROXY_ALIAS, names.internal, names.proxy])
    for _ in range(50):
        if "egress proxy on" in _docker(["logs", names.proxy], check=False).stdout:
            break
        time.sleep(0.2)
    else:
        raise EgressError("the egress proxy did not start")
    p = subprocess.run(startup_argv(state), capture_output=True, text=True, timeout=180)
    print((p.stdout or "").strip())
    # The startup checks' own connections are never counted as the AI's (also when a check failed).
    state["log_offset"] = len(read_log(state["log"]))
    (state_dir / "state.json").write_text(json.dumps(state, indent=1), encoding="utf-8")
    if p.returncode != 0:
        print((p.stderr or "").strip()[-400:], file=sys.stderr)
        raise EgressError("the egress startup checks failed (see above); no AI call is made")
    print(f"egress: {names.internal} (internal) -> {names.proxy} -> {', '.join(hosts)}")
    return 0


def cmd_down(a) -> int:
    sp = Path(a.state) / "state.json"
    if not sp.is_file():
        print("egress: nothing was set up in this job")
        return 0
    state = json.loads(sp.read_text(encoding="utf-8"))
    names = Names(state["prefix"])
    left = _docker(["ps", "-a", "--format", "{{.Names}}", "--filter", f"name={names.agent_prefix}"], check=False).stdout
    for n in sorted({x.strip() for x in left.splitlines() if x.strip().startswith(names.agent_prefix)}):
        _docker(["rm", "-f", n], check=False)
    _docker(["rm", "-f", names.proxy], check=False)
    for net in (names.internal, names.outside):
        _docker(["network", "rm", net], check=False)
    startup = read_log(state["log"])[: state.get("log_offset", 0)]
    table, bad = summarize(read_log(state["log"], state.get("log_offset", 0)))
    print(table)
    if startup:
        print(f"(the {len(startup)} startup check connections are not counted)")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(table + "\n")
    if bad:
        for h in bad:
            print(f"::warning title=egress::the AI or a command it ran tried to reach {h}; nothing left the runner")
        return 2
    return 0


def cmd_prefetch(a) -> int:
    """Packages, fetched before any AI call (nothing model-written runs on the runner itself): NuGet by
    `dotnet restore` in a container that holds no credential, npm with --ignore-scripts, and a Python
    venv from hash-pinned wheels only (harness repo). Each folder is mounted read-only into the agent
    container. A failure is a warning: the code role is told restores of new packages fail anyway."""
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    work = Path(a.work).resolve()
    deps: dict = {}
    if a.solution:
        nuget = out / "nuget"
        nuget.mkdir(exist_ok=True)
        uid, gid = os.getuid(), os.getgid()
        cmd = ["run", "--rm", "--name", f"si-prefetch-{_env_names().prefix}", "--user", f"{uid}:{gid}",
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
               "--tmpfs", "/tmp:rw,nosuid,size=4g,mode=1777", "--tmpfs", f"{HOME}:rw,nosuid,size=1g,mode=1777",
               *_bind(str(work), "/src", ro=True), *_bind(str(nuget), f"{DEPS}/nuget", ro=False),
               "-e", f"HOME={HOME}", "-e", "DOTNET_CLI_TELEMETRY_OPTOUT=1", "-e", f"NUGET_PACKAGES={DEPS}/nuget",
               "-e", "NUGET_XMLDOC_MODE=skip", "-e", f"SLN={a.solution}", "--entrypoint", "bash", _image("AGENT_BASE_IMAGE"),
               "-c", 'cp -a /src /tmp/w && cd /tmp/w && dotnet restore "$SLN"']
        p = _docker(cmd, check=False, timeout=1500)
        if p.returncode == 0:
            deps["nuget"] = str(nuget)
            print("prefetch: NuGet packages restored (outside the agent container, no credential)")
        else:
            print(f"::warning title=prefetch::dotnet restore did not finish ({(p.stderr or p.stdout).strip()[-200:]}); "
                  "the code role's restores may fail")
    lock = work / "package-lock.json"
    if lock.is_file() and shutil.which("npm"):
        npm = out / "npm"
        npm.mkdir(exist_ok=True)
        for f in ("package.json", "package-lock.json"):
            shutil.copyfile(work / f, npm / f)
        p = subprocess.run(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], cwd=npm, capture_output=True,
                           text=True, timeout=900)
        if p.returncode == 0:
            deps["npm"] = str(npm)
        else:
            print(f"::warning title=prefetch::npm ci did not finish ({(p.stderr or '').strip()[-200:]})")
    reqs = [work / "harness" / r for r in ("requirements.txt", "requirements-dev.txt") if (work / "harness" / r).is_file()]
    if a.python and reqs:
        venv = out / "venv"
        py = sys.executable
        p = subprocess.run([py, "-m", "venv", str(venv)], capture_output=True, text=True)
        args = [str(venv / "bin" / "python"), "-m", "pip", "install", "-q", "--disable-pip-version-check", "--no-deps",
                "--require-hashes", "--only-binary", ":all:"]
        for r in reqs:
            args += ["-r", str(r)]
        p = subprocess.run(args, capture_output=True, text=True, timeout=900) if p.returncode == 0 else p
        if p.returncode == 0:
            deps["venv"] = str(venv)
            deps["python_root"] = str(Path(sys.base_prefix).resolve())
        else:
            print(f"::warning title=prefetch::the Python venv did not install ({(p.stderr or '').strip()[-200:]})")
    (out / "deps.json").write_text(json.dumps(deps, indent=1), encoding="utf-8")
    print(f"prefetch: {', '.join(sorted(deps)) or 'nothing'}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="harnesslib.selfimprove.egress")
    sub = ap.add_subparsers(dest="cmd", required=True)
    up = sub.add_parser("up", help="networks, proxy and startup checks (before the AI step)")
    up.add_argument("--state", required=True)
    up.add_argument("--role", required=True, choices=("text", "code"))
    up.add_argument("--providers", required=True, help="the job's providers (si-switch outputs)")
    up.add_argument("--deps", default="", help="the prefetch folder (si-code)")
    up.add_argument("--bwrap", default="/usr/bin/bwrap")
    up.add_argument("--socat", default="/usr/bin/socat")
    up.add_argument("--extra-mount", action="append", default=[], help="SRC[:DST] read-only (a library the runner's ldd "
                    "does not report)")
    up.add_argument("--no-bwrap", action="store_true", help="the fallback: no bubblewrap and no env scrub")
    up.add_argument("--systempaths-unconfined", action="store_true",
                    help="let bubblewrap mount /proc (Docker masks parts of it otherwise)")
    up.add_argument("--os-release", default="/etc/os-release")
    up.add_argument("--no-pull", action="store_true")
    down = sub.add_parser("down", help="remove by name, the outbound table, exit 2 on a refused host")
    down.add_argument("--state", required=True)
    pre = sub.add_parser("prefetch", help="packages before the AI call (si-code)")
    pre.add_argument("--work", required=True)
    pre.add_argument("--out", required=True)
    pre.add_argument("--solution", default="")
    pre.add_argument("--python", action="store_true")
    a = ap.parse_args(argv)
    try:
        return {"up": cmd_up, "down": cmd_down, "prefetch": cmd_prefetch}[a.cmd](a)
    except EgressError as exc:
        print(f"::error title=egress::{exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
