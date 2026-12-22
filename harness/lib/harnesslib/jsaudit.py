"""PR-01-JS: npm and yarn package audit (row 37, plan 5.1).

Every package.json outside installed or vendored folders is matched to the lock file that pins it:
the one in its own folder, or one in a folder above whose package.json lists it as a workspace (npm
and yarn workspaces keep one lock at the root). A lock above that does not list it pins nothing of
it. Each lock file is audited twice by the package manager's own audit, from the lock file alone,
with install scripts off and the public registry pinned (a registry set in the repo could answer
with an empty report): once for runtime packages only and once for all packages. Nothing is
installed.

- A High or Critical advisory in a runtime package is a new finding (it blocks once the rollout
  mode blocks; `block-new` is the intended end state).
- A High or Critical advisory that only reaches build-only packages (devDependencies) is a backlog
  finding: it warns under `block-new` and is never a pass.
- A package.json that declares dependencies with no lock file this check reads is a finding too (the
  audit cannot see what would be installed; a pnpm or bun lock is not read): new for runtime
  dependencies, backlog for build-only ones.
- Audit switched off or narrowed in the repo (`audit=false` in an .npmrc, advisories or packages
  ignored in a .yarnrc.yml) is a new finding: exceptions live in suppressions.yml only.
- Yarn settings that make `yarn` run the repo's own code (`yarn-path` in a .yarnrc, `yarnPath` or
  `plugins` in a .yarnrc.yml, a `packageManager` in package.json that names a URL or a file) are a new
  finding too, and yarn is then not run at all: the audit must never run code from the pull request.
- Suppressions: suppressions.yml entries with `check: PR-01-JS` and `finding: GHSA-xxxx-xxxx-xxxx`,
  with owner, approved_by (someone else), reason, severity, created and expires, the same rules as
  the NuGet suppressions (life by severity; an entry whose severity is lower than the advisory's is
  not applied). An expired or invalid entry is never applied and is itself a new finding.
- Moderate and Low advisories are not this check's business (they are listed in nothing).
- No package.json, or nothing to audit: NOT_RUN not_configured. The audit tool missing or its output not
  readable: ERROR (could not run, never a pass).

The runner is injectable (`run(..., runner=...)`): tests and plants feed recorded audit output and
never reach the network.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from . import paths, policy, result

CHECK_ID = "PR-01-JS"

# Folders a package manager or a library copy step fills: their package.json files are someone
# else's, always skipped.
INSTALLED_DIRS = frozenset({"node_modules", "bower_components", "jspm_packages", ".git", ".yarn", ".pnpm-store"})
# Copied front-end libraries under a web root (ASP.NET wwwroot/lib, libman, copied libs).
VENDORED_PAIRS = frozenset({("wwwroot", "lib"), ("wwwroot", "libs")})
# Folders that usually hold vendored or built copies. A package.json in one is skipped unless a lock
# file sits next to it: then it is a project of the repo's own, and moving it there hides nothing.
MAYBE_VENDORED_DIRS = frozenset({"vendor", "vendors", "third_party", "third-party", "dist", "obj", "bin"})
NPM_LOCKS = ("npm-shrinkwrap.json", "package-lock.json")
YARN_LOCK = "yarn.lock"
OTHER_LOCKS = ("pnpm-lock.yaml", "bun.lockb", "bun.lock")
ALL_LOCKS = NPM_LOCKS + (YARN_LOCK,) + OTHER_LOCKS
BLOCKING = ("critical", "high")
_RANK = {"info": 0, "low": 1, "moderate": 2, "medium": 2, "high": 3, "critical": 4}
_GHSA = re.compile(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}", re.I)
_FINDING = re.compile(r"^GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}$", re.I)
_NPMRC_AUDIT_OFF = re.compile(r"^\s*audit\s*=\s*(false|0|no|off)\s*(?:[#;].*)?$", re.I | re.M)
# .yarnrc.yml is YAML and yarn reads it with a YAML parser, so the harness reads it as YAML too (GS3-1):
# a flow or JSON line, a quoted key with an escape, a byte order mark or an explicit key all name the
# same setting. A file that does not read as a YAML mapping is a finding.
_YARNRC_IGNORE_KEYS = ("npmAuditIgnoreAdvisories", "npmAuditExcludePackages")
# Yarn settings that hand the run to a file in the repo: Yarn 1 `yarn-path` (.yarnrc), Yarn 2 and later
# `yarnPath` and `plugins` (.yarnrc.yml). Yarn reads these files in the folder and every folder above.
_YARNRC1_CODE_KEYS = ("yarn-path",)
_YARNRC_YML_CODE_KEYS = ("yarnPath", "plugins")
# Settings that change how the audit request reaches the registry (GS3-2): a proxy, no certificate check,
# another certificate authority. The npm audit runs in a clean copy of the lock file's folder, so the repo's
# .npmrc is never read there; yarn reads its own files (and Yarn 1 also .npmrc) from the folder and every
# folder above, and the environment cannot reset every one of them, so these are findings for yarn.
_YARNRC_YML_ROUTE_KEYS = ("httpProxy", "httpsProxy", "enableStrictSsl", "caFilePath", "httpsCaFilePath",
                          "httpsCertFilePath", "httpsKeyFilePath", "networkSettings", "npmAuditRegistry")
_YARNRC1_ROUTE_KEYS = ("proxy", "https-proxy", "strict-ssl", "cafile", "ca", "noproxy", "no-proxy", "cert", "key")
# packageManager in package.json: corepack fetches the named version from the registry. A URL or a file
# path there would make corepack run something else.
_PACKAGE_MANAGER_OK = re.compile(r"^(npm|yarn|pnpm)@[0-9][0-9A-Za-z.+-]*$")
# The audit asks this registry, whatever the repo's .npmrc, .yarnrc or .yarnrc.yml say: a registry
# set in the repo could answer the audit with an empty report.
NPM_REGISTRY = "https://registry.npmjs.org/"
YARN_REGISTRY = "https://registry.yarnpkg.com"
MAX_FILES = 2000


class AuditError(Exception):
    """The audit could not run or its output is not readable."""


@dataclass(frozen=True)
class Advisory:
    ghsa: str          # upper-case GHSA id ("" when the tool gave none)
    package: str
    severity: str      # critical, high, moderate, low, info
    title: str = ""
    url: str = ""

    @property
    def key(self) -> str:
        return self.ghsa or self.url or f"{self.package}:{self.title}"


@dataclass
class LockTarget:
    lock: str                       # repo-relative path of the lock file
    manager: str                    # npm, yarn-classic, yarn-berry
    manifests: list[str] = field(default_factory=list)


@dataclass
class Finding:
    kind: str          # runtime, build-only, lock-missing, lock-not-read, audit-off, suppression
    file: str
    message: str
    blocks: bool       # True: a new finding; False: backlog (warns under block-new)
    advisory: Advisory | None = None

    def sidecar(self) -> dict:
        d = {"file": self.file, "line": None, "message": self.message[:300], "rule": self.kind}
        if self.advisory:
            d.update({"package": self.advisory.package, "advisory": self.advisory.url or self.advisory.ghsa,
                      "severity": self.advisory.severity})
        return d


# --------------------------------------------------------------------------- the tree


def _installed(rel_parts: tuple[str, ...]) -> bool:
    low = [p.lower() for p in rel_parts]
    if any(p in INSTALLED_DIRS for p in low):
        return True
    return any((a, b) in VENDORED_PAIRS for a, b in zip(low, low[1:]))


def _maybe_vendored(rel_parts: tuple[str, ...]) -> bool:
    return any(p.lower() in MAYBE_VENDORED_DIRS for p in rel_parts)


def _walk(root: Path):
    """os.walk below root, never into installed folders or through links."""
    for dirpath, dirnames, filenames in os.walk(root):
        rel = Path(dirpath).relative_to(root).parts
        dirnames[:] = sorted(d for d in dirnames if not _installed(rel + (d,)) and not os.path.islink(os.path.join(dirpath, d)))
        yield rel, filenames


def manifests(root: Path) -> list[str]:
    """Repo-relative package.json paths outside vendored folders, sorted."""
    root = Path(root)
    out: list[str] = []
    for rel, filenames in _walk(root):
        if "package.json" not in filenames:
            continue
        if _maybe_vendored(rel) and not any(n in filenames for n in ALL_LOCKS):
            continue
        out.append((Path(*rel) / "package.json").as_posix())
        if len(out) >= MAX_FILES:
            break
    return sorted(out)


def _lock_in(folder: Path) -> tuple[str, str] | None:
    """(lock file name, manager) of the first lock this check reads in folder, else None."""
    for name in NPM_LOCKS:
        if (folder / name).is_file():
            return name, "npm"
    if (folder / YARN_LOCK).is_file():
        head = (folder / YARN_LOCK).read_text(encoding="utf-8", errors="replace")[:400]
        return YARN_LOCK, ("yarn-berry" if "__metadata:" in head else "yarn-classic")
    return None


def _other_lock_in(folder: Path) -> str:
    return next((n for n in OTHER_LOCKS if (folder / n).is_file()), "")


def _workspace_globs(folder: Path) -> list[str]:
    """The workspace patterns of folder/package.json (npm and yarn `workspaces`, a list or yarn's
    `{packages: [...]}`), else []."""
    try:
        data = json.loads((folder / "package.json").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return []
    ws = data.get("workspaces") if isinstance(data, dict) else None
    if isinstance(ws, dict):
        ws = ws.get("packages")
    return [str(g).strip().rstrip("/").removeprefix("./") for g in ws if isinstance(g, str)] if isinstance(ws, list) else []


def _in_workspace(ancestor: Path, folder: Path) -> bool:
    """True when ancestor/package.json lists folder as a workspace (`*` also matches across `/`)."""
    rel = folder.relative_to(ancestor).as_posix()
    for g in _workspace_globs(ancestor):
        if g and (fnmatch.fnmatchcase(rel, g) or (g.endswith("/**") and rel.startswith(g[:-3] + "/"))):
            return True
    return False


def _deps(root: Path, manifest: str) -> tuple[bool, bool]:
    """(declares runtime dependencies, declares build-only dependencies)."""
    try:
        data = json.loads((root / manifest).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return True, False      # unreadable: assume it matters
    if not isinstance(data, dict):
        return True, False
    runtime = any(isinstance(data.get(k), dict) and data[k] for k in ("dependencies", "optionalDependencies"))
    build = isinstance(data.get("devDependencies"), dict) and bool(data["devDependencies"])
    return runtime, build


def plan(root: Path) -> tuple[list[LockTarget], list[Finding]]:
    """The lock files to audit and the findings the tree alone gives (missing or unread locks)."""
    root = Path(root).resolve()
    targets: dict[str, LockTarget] = {}
    findings: list[Finding] = []
    for m in manifests(root):
        folder = (root / m).parent
        # The lock in the package's own folder, or in a folder above whose package.json lists this one
        # as a workspace. A lock above that does not list it pins none of its dependencies.
        found, other = _lock_in(folder), _other_lock_in(folder)
        cur = folder
        while not found and not other and cur != root:
            cur = cur.parent
            if not _in_workspace(cur, folder):
                continue
            found, other = _lock_in(cur), _other_lock_in(cur)
        if found:
            lock = (cur / found[0]).relative_to(root).as_posix()
            targets.setdefault(lock, LockTarget(lock, found[1])).manifests.append(m)
            continue
        runtime, build = _deps(root, m)
        if not (runtime or build):
            continue
        if other:
            findings.append(Finding("lock-not-read", m, f"{m}: dependencies pinned by {other}, which this check does not "
                                    "read (it reads package-lock.json, npm-shrinkwrap.json and yarn.lock)", blocks=runtime))
        else:
            what = "runtime" if runtime else "build-only"
            findings.append(Finding("lock-missing", m, f"{m} declares {what} dependencies and no lock file pins them; commit "
                                    "package-lock.json or yarn.lock next to it so the audit can read the versions",
                                    blocks=runtime))
    return sorted(targets.values(), key=lambda t: t.lock), findings


def _read_text(p: Path) -> str | None:
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return text[1:] if text.startswith("\ufeff") else text


def _yarnrc_yml_keys(text: str) -> set | None:
    """The top-level keys of a .yarnrc.yml (None when it is not a YAML mapping; an empty file has none)."""
    import yaml
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        return None
    if data is None:
        return set()
    if not isinstance(data, dict):
        return None
    return {str(k) for k in data}


_RC1_KEY = re.compile(r'^\s*("(?:[^"\\]|\\.)*"|'"'"r"[^']*'|[^\s\"']+)")


def _rc1_keys(text: str) -> set:
    """The keys of a Yarn 1 .yarnrc or an .npmrc: the first word of each line, a quoted one read as JSON,
    a leading -- dropped, and for .npmrc the part before '='. Lower-cased."""
    out = set()
    for line in text.splitlines():
        m = _RC1_KEY.match(line)
        if not m or m.group(1).startswith(("#", ";")):
            continue
        k = m.group(1)
        if k.startswith('"'):
            try:
                k = json.loads(k)
            except json.JSONDecodeError:
                k = k.strip('"')
        elif k.startswith("'"):
            k = k.strip("'")
        k = str(k).split("=", 1)[0].strip().lstrip("-").lower()
        if k:
            out.add(k)
    return out


def _rc_files(root: Path, names: tuple):
    for rel, filenames in _walk(root):
        for name in filenames:
            low = name.lower()
            if low in names:
                p = root.joinpath(*rel) / name
                yield low, p, p.relative_to(root).as_posix()


def _has_yarn_lock(root: Path) -> bool:
    return any(YARN_LOCK in (n.lower() for n in filenames) for _, filenames in _walk(root))


def yarn_runs_repo_code(root: Path) -> list[Finding]:
    """Settings that would make `yarn` run a file from the repo (4.0.0 FXR2, GATE-5): each is a new
    finding, and run() then does not start yarn at all. A .yarnrc.yml that does not read as YAML counts
    too: nothing can be proven about it."""
    root = Path(root).resolve()
    out: list[Finding] = []
    fix = ("the audit never runs the repo's own code, so yarn was not run. Remove it and name the yarn version "
           "in package.json instead (\"packageManager\": \"yarn@4.5.0\")")
    for low, p, relp in _rc_files(root, (".yarnrc", ".yarnrc.yml", ".yarnrc.yaml", "package.json")):
        text = _read_text(p)
        if text is None:
            continue
        if low == "package.json":
            try:
                pm = json.loads(text).get("packageManager")
            except (json.JSONDecodeError, AttributeError):
                continue
            if pm is not None and not _PACKAGE_MANAGER_OK.match(str(pm)):
                out.append(Finding("audit-off", relp, f"{relp}: packageManager {str(pm)[:80]!r} is not a plain "
                                   "name@version, so corepack would fetch and run something else; write e.g. "
                                   "\"yarn@4.5.0\". yarn was not run", blocks=True))
            continue
        if low == ".yarnrc":
            keys = _rc1_keys(text)
            hits = [k for k in _YARNRC1_CODE_KEYS if k in keys]
        else:
            keys = _yarnrc_yml_keys(text)
            if keys is None:
                out.append(Finding("audit-off", relp, f"{relp} cannot be read as a YAML mapping, so the harness cannot "
                                   "tell whether it makes yarn run a file from the repo; yarn was not run. Fix the file",
                                   blocks=True))
                continue
            hits = [k for k in _YARNRC_YML_CODE_KEYS if k in keys]
        for k in hits:
            out.append(Finding("audit-off", relp, f"{relp} sets {k}, which makes yarn run a file from the repo; {fix}",
                               blocks=True))
    return out


def audit_switched_off(root: Path) -> list[Finding]:
    """`.npmrc` with audit=false, `.yarnrc.yml` ignoring advisories or packages, and (when yarn audits a lock
    file) a yarn or .npmrc setting that sends the audit request another way (outside vendored folders)."""
    root = Path(root).resolve()
    out: list[Finding] = []
    yarn = _has_yarn_lock(root)
    route = ("changes how the audit request reaches the public registry (a proxy, no certificate check or "
             "another certificate authority), so an answer could come from somewhere else; remove it from the "
             "repo (a runner that needs a proxy sets it in the runner's own config)")
    for low, p, relp in _rc_files(root, (".npmrc", ".yarnrc", ".yarnrc.yml", ".yarnrc.yaml")):
        text = _read_text(p)
        if text is None:
            continue
        if low == ".npmrc":
            if _NPMRC_AUDIT_OFF.search(text):
                out.append(Finding("audit-off", relp, f"{relp} switches npm audit off (audit=false); remove the line. "
                                   "An advisory the team accepts is a dated PR-01-JS suppression in suppressions.yml",
                                   blocks=True))
            if yarn:
                for k in sorted(_rc1_keys(text) & set(_YARNRC1_ROUTE_KEYS)):
                    out.append(Finding("audit-off", relp, f"{relp} sets {k}, which yarn reads too and which {route}",
                                       blocks=True))
        elif low == ".yarnrc":
            for k in sorted(_rc1_keys(text) & set(_YARNRC1_ROUTE_KEYS)):
                out.append(Finding("audit-off", relp, f"{relp} sets {k}, which {route}", blocks=True))
        else:
            keys = _yarnrc_yml_keys(text)
            if keys is None:
                continue        # reported by yarn_runs_repo_code; yarn is not run
            for k in _YARNRC_IGNORE_KEYS:
                if k in keys:
                    out.append(Finding("audit-off", relp, f"{relp} sets {k}, which hides advisories from the audit; "
                                       "remove it and use a dated PR-01-JS suppression in suppressions.yml", blocks=True))
            for k in _YARNRC_YML_ROUTE_KEYS:
                if k in keys:
                    out.append(Finding("audit-off", relp, f"{relp} sets {k}, which {route}", blocks=True))
    return out


def clean_copy(root: Path, t: LockTarget, dest: Path) -> Path:
    """Copy the lock file and the manifests in its folder (and below, for workspaces) into dest, keeping
    their places, and nothing else: no .npmrc, so a proxy, a certificate setting or any other repo setting
    cannot change where the npm audit asks (GS3-2). Links are not followed. Returns the folder to run in."""
    lock_dir = (root / t.lock).parent
    for rel in [t.lock, *t.manifests]:
        src = root / rel
        try:
            inner = src.relative_to(lock_dir)
        except ValueError:
            continue
        if src.is_symlink() or not src.is_file():
            continue
        out = dest / inner
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(src.read_bytes())
    return dest


# --------------------------------------------------------------------------- running the audit


def commands(manager: str, runtime_only: bool) -> list[str]:
    """The audit command line (run in the lock file's folder). Reads the lock file only."""
    if manager == "npm":
        cmd = ["npm", "audit", "--json", "--package-lock-only", f"--registry={NPM_REGISTRY}"]
        return cmd + (["--omit=dev"] if runtime_only else ["--include=dev"])
    if manager == "yarn-classic":
        cmd = ["yarn", "audit", "--json", "--no-progress", "--non-interactive", "--registry", YARN_REGISTRY]
        return cmd + (["--groups", "dependencies", "optionalDependencies"] if runtime_only else [])
    if manager == "yarn-berry":
        cmd = ["yarn", "npm", "audit", "--json", "--all", "--recursive"]
        return cmd + (["--environment", "production"] if runtime_only else [])
    raise AuditError(f"unknown package manager {manager!r}")


def audit_env(base: dict | None = None) -> dict:
    """The environment for the audit: install scripts off, audit on and the public registry whatever
    the repo's own config says (environment settings win over a project .npmrc and .yarnrc.yml),
    no progress output, no update notices."""
    env = dict(os.environ if base is None else base)
    env.update({"npm_config_ignore_scripts": "true", "npm_config_audit": "true", "npm_config_fund": "false",
                "npm_config_update_notifier": "false", "npm_config_progress": "false",
                "npm_config_strict_ssl": "true", "YARN_ENABLE_STRICT_SSL": "true",
                "YARN_ENABLE_SCRIPTS": "false", "YARN_ENABLE_PROGRESS_BARS": "false", "YARN_ENABLE_TELEMETRY": "0",
                "YARN_IGNORE_SCRIPTS": "true", "CI": "true",
                # never hand over to a yarn binary the repo names (yarn-path, yarnPath)
                "YARN_IGNORE_PATH": "1", "COREPACK_ENABLE_DOWNLOAD_PROMPT": "0",
                "npm_config_registry": NPM_REGISTRY, "YARN_REGISTRY": YARN_REGISTRY,
                "YARN_NPM_REGISTRY_SERVER": YARN_REGISTRY, "YARN_NPM_AUDIT_REGISTRY": NPM_REGISTRY.rstrip("/")})
    # The job's command files: the audit has no business writing to them.
    for k in ("GITHUB_ENV", "GITHUB_PATH", "GITHUB_OUTPUT", "GITHUB_STATE", "GITHUB_STEP_SUMMARY"):
        env.pop(k, None)
    return env


def subprocess_runner(argv: list[str], cwd: Path, timeout: int = 300) -> tuple[int, str, str]:
    if not shutil.which(argv[0]):
        raise AuditError(f"{argv[0]} is not installed on this runner")
    try:
        p = subprocess.run(argv, cwd=str(cwd), env=audit_env(), capture_output=True, text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired as exc:
        raise AuditError(f"{' '.join(argv[:3])} took longer than {timeout} seconds") from exc
    return p.returncode, p.stdout, p.stderr


def _severity(value) -> str:
    v = str(value or "").strip().lower()
    return "moderate" if v == "medium" else v


def _ghsa(*values) -> str:
    for v in values:
        m = _GHSA.search(str(v or ""))
        if m:
            return m.group(0).upper()
    return ""


def _json_objects(text: str) -> list:
    """One JSON document, or newline-delimited JSON (yarn)."""
    text = (text or "").strip()
    if not text:
        return []
    try:
        return [json.loads(text)]
    except json.JSONDecodeError:
        pass
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue    # a progress or warning line between the JSON lines
    return out


def parse_audit(text: str) -> list[Advisory]:
    """Advisories from npm audit (report v2, npm 7+, or v1 `advisories`), yarn classic (NDJSON
    auditAdvisory) or yarn berry (`yarn npm audit --json`, v3 object or v4 NDJSON) output."""
    objs = _json_objects(text)
    if not objs:
        raise AuditError("the audit printed no JSON")
    out: dict[tuple, Advisory] = {}
    seen_report = False

    def add(pkg, sev, title, url, *ids):
        a = Advisory(_ghsa(*ids, url), str(pkg or ""), _severity(sev), str(title or "")[:200], str(url or ""))
        out.setdefault((a.key, a.package), a)

    for o in objs:
        if not isinstance(o, dict):
            continue
        if isinstance(o.get("error"), (dict, str)) and "vulnerabilities" not in o and "advisories" not in o:
            err = o["error"]
            msg = err.get("summary") or err.get("code") or "" if isinstance(err, dict) else err
            raise AuditError(f"the audit failed: {str(msg)[:200]}")
        if o.get("type") == "error":
            raise AuditError(f"the audit failed: {str(o.get('data'))[:200]}")
        if isinstance(o.get("vulnerabilities"), dict):           # npm 7+ report v2
            seen_report = True
            for name, v in o["vulnerabilities"].items():
                for via in (v.get("via") or []) if isinstance(v, dict) else []:
                    if isinstance(via, dict):
                        add(via.get("name") or name, via.get("severity"), via.get("title"), via.get("url"), via.get("source"))
        if isinstance(o.get("advisories"), dict):                # npm 6 / yarn berry 3
            seen_report = True
            for adv in o["advisories"].values():
                if isinstance(adv, dict):
                    add(adv.get("module_name"), adv.get("severity"), adv.get("title"), adv.get("url"),
                        adv.get("github_advisory_id"))
        if o.get("type") == "auditAdvisory":                      # yarn classic
            seen_report = True
            adv = (o.get("data") or {}).get("advisory") or {}
            add(adv.get("module_name"), adv.get("severity"), adv.get("title"), adv.get("url"), adv.get("github_advisory_id"))
        if o.get("type") == "auditSummary":
            seen_report = True
        if isinstance(o.get("children"), dict) and "value" in o:  # yarn berry 4
            seen_report = True
            c = o["children"]
            add(o.get("value"), c.get("Severity"), c.get("Issue"), c.get("URL"), c.get("ID"))
        if "metadata" in o and isinstance(o.get("metadata"), dict) and "vulnerabilities" in o["metadata"]:
            seen_report = True
    if not seen_report:
        raise AuditError("the audit output is not an audit report")
    return sorted(out.values(), key=lambda a: (-_RANK.get(a.severity, 0), a.package, a.key))


# --------------------------------------------------------------------------- suppressions


@dataclass
class Suppressions:
    active: dict[str, policy.Suppression] = field(default_factory=dict)   # GHSA -> entry
    problems: list[Finding] = field(default_factory=list)
    expiring_soon: list[str] = field(default_factory=list)


def finding_problem(finding: str) -> str:
    """'' when a PR-01-JS suppression's finding is one GHSA id."""
    if not _FINDING.match(str(finding or "").strip()):
        return f"a PR-01-JS suppression names one advisory by its GHSA id (GHSA-xxxx-xxxx-xxxx), not {str(finding)[:60]!r}"
    return ""


def load_suppressions(path: Path, today: date, soon_days: int = 14) -> Suppressions:
    """The PR-01-JS entries of suppressions.yml, held to the same rules as the other suppressions
    (policy.load_suppressions): required keys, approved_by someone other than the owner, created not
    in the future, life by severity, not expired. An entry that breaks a rule is never applied and
    is a new finding."""
    out = Suppressions()
    p = Path(path)
    if not p.is_file():
        return out
    data = policy.load_yaml(p)
    entries = data.get("suppressions") or []
    if not isinstance(entries, list):
        raise policy.PolicyError("suppressions.yml: 'suppressions' must be a list")
    rel = "suppressions.yml"

    def bad(sid, msg):
        out.problems.append(Finding("suppression", rel, f"suppression {sid}: {msg}", blocks=True))

    for e in entries:
        if not isinstance(e, dict) or str(e.get("check", "")).strip() != CHECK_ID:
            continue
        sid = str(e.get("id") or "?")
        missing = [k for k in policy.REQUIRED + ("approved_by",) if not str(e.get(k) or "").strip()]
        if missing:
            bad(sid, f"missing {', '.join(missing)}")
            continue
        try:
            created = policy.to_date(e["created"], f"suppression {sid} created")
            expires = policy.to_date(e["expires"], f"suppression {sid} expires")
        except policy.PolicyError as exc:
            bad(sid, str(exc))
            continue
        s = policy.Suppression(id=sid, check=CHECK_ID, finding=str(e["finding"]).strip().upper(), reason=str(e["reason"]),
                               owner=str(e["owner"]), expires=expires, severity=str(e["severity"]).strip().lower(),
                               created=created, approved_by=str(e["approved_by"]).strip())
        problem = finding_problem(s.finding)
        if problem:
            bad(sid, problem)
        elif s.severity not in policy.SEVERITIES:
            bad(sid, f"severity must be one of {', '.join(policy.SEVERITIES)}, not {s.severity!r}")
        elif s.approved_by.casefold() == s.owner.strip().casefold():
            bad(sid, "approver must not be the owner")
        elif created > today:
            bad(sid, f"created {created} is in the future; use the day the entry is added")
        elif created > expires:
            bad(sid, f"created {created} is after expires {expires}")
        elif (life := policy.max_life_days(CHECK_ID, s.severity)) is not None and (expires - created).days > life:
            bad(sid, f"a {s.severity} exception may last at most {life} days ({created} to {expires})")
        elif expires < today:
            bad(sid, f"({s.finding}) expired on {expires}; owner {s.owner}. Upgrade the package, or renew the entry with a "
                     "reviewed change")
        elif s.finding in out.active:
            bad(sid, f"a second suppression for {s.finding}")
        else:
            out.active[s.finding] = s
            if (expires - today).days <= soon_days:
                out.expiring_soon.append(f"{sid} ({s.finding}) expires {expires}")
    return out


def _understated(claimed: str, actual: str) -> bool:
    c, a = _RANK.get(_severity(claimed), -1), _RANK.get(_severity(actual), -1)
    return c >= 0 and a >= 0 and c < a


# --------------------------------------------------------------------------- the check


@dataclass
class Report:
    status: str
    reason: str
    findings: list[Finding] = field(default_factory=list)
    audited: list[str] = field(default_factory=list)
    suppressed: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    detail: str = ""

    @property
    def new(self) -> int:
        return sum(1 for f in self.findings if f.blocks)

    @property
    def backlog(self) -> int:
        return sum(1 for f in self.findings if not f.blocks)


def _short(items, n=4) -> str:
    items = list(items)
    more = f" (+{len(items) - n} more)" if len(items) > n else ""
    return "; ".join(items[:n]) + more


def run(root: Path, suppressions_file: Path | None, today: date, runner=None) -> Report:
    """Audit every lock file under root. runner(argv, cwd) -> (exit code, stdout, stderr)."""
    root = Path(root).resolve()
    runner = runner or subprocess_runner
    found_manifests = manifests(root)
    if not found_manifests:
        return Report("NOT_RUN", result.NOT_CONFIGURED, detail="no package.json outside vendored folders")
    sup = load_suppressions(suppressions_file, today) if suppressions_file else Suppressions()
    targets, findings = plan(root)
    yarn_code = yarn_runs_repo_code(root)
    findings = audit_switched_off(root) + yarn_code + findings + sup.problems
    rep = Report("PASS", "ok", findings=findings)
    errors: list[str] = []
    for t in targets:
        if yarn_code and t.manager.startswith("yarn"):
            rep.notes.append(f"{t.lock} not audited: the repo's yarn settings would run its own code")
            continue
        cwd = (root / t.lock).parent
        try:
            per_mode = {}
            with tempfile.TemporaryDirectory(prefix="harness-js-audit-") as tmp:
                if t.manager == "npm":
                    cwd = clean_copy(root, t, Path(tmp))
                for runtime_only in (True, False):
                    code, out, err = runner(commands(t.manager, runtime_only), cwd)
                    try:
                        per_mode[runtime_only] = parse_audit(out)
                    except AuditError as exc:
                        hint = (err or "").strip().splitlines()[-1:] or [""]
                        raise AuditError(f"{exc} (exit {code}) {hint[0][:150]}".strip()) from None
        except (AuditError, OSError) as exc:
            errors.append(f"{t.lock}: {exc}")
            continue
        rep.audited.append(t.lock)
        runtime_keys = {(a.key, a.package) for a in per_mode[True]}
        union = {(x.key, x.package): x for x in per_mode[False] + per_mode[True]}
        for a in union.values():
            if a.severity not in BLOCKING:
                continue
            in_runtime = (a.key, a.package) in runtime_keys
            label = f"{a.package} {a.ghsa or a.url or a.title} ({a.severity})"
            s = sup.active.get(a.ghsa) if a.ghsa else None
            if s is not None and not _understated(s.severity, a.severity):
                rep.suppressed.append(f"{label} by {s.id}")
                continue
            if s is not None:
                rep.notes.append(f"suppression {s.id} says severity {s.severity} but {a.package} {a.ghsa} is {a.severity}: "
                                 "not applied")
            where = "runtime" if in_runtime else "build-only"
            rep.findings.append(Finding("runtime" if in_runtime else "build-only", t.lock,
                                        f"{where} package {label} via {t.lock}" + (f": {a.title}" if a.title else ""),
                                        blocks=in_runtime, advisory=a))
    if errors:
        rep.status, rep.reason = "ERROR", "audit_could_not_run"
        rep.detail = _short(errors, 3) + (f"; also {rep.new} new and {rep.backlog} backlog findings" if rep.findings else "")
        return rep
    rep.notes += [f"expiring: {x}" for x in sup.expiring_soon]
    if not rep.findings and not rep.audited:
        # Nothing was checked (no lock file, and no package.json that declares a dependency): never a pass.
        return Report("NOT_RUN", result.NOT_CONFIGURED, detail="package.json found, but no dependencies and no lock file "
                      "to audit")
    if rep.findings:
        rep.status = "FAIL"
        kinds = {f.kind for f in rep.findings}
        rep.reason = ("npm_audit_high_or_critical" if "runtime" in kinds else
                      "audit_switched_off" if "audit-off" in kinds else
                      "suppression_invalid" if "suppression" in kinds else
                      "lock_file_missing" if "lock-missing" in kinds else
                      "npm_audit_build_only" if "build-only" in kinds else "lock_file_not_read")
        head = [f.message for f in sorted(rep.findings, key=lambda f: (not f.blocks, f.kind))]
        rep.detail = f"{rep.new} new, {rep.backlog} build-only or backlog: " + _short(head)
    else:
        rep.detail = (f"{len(rep.audited)} lock file(s) audited, no High or Critical advisory"
                      + (f"; {len(rep.suppressed)} suppressed" if rep.suppressed else ""))
    if rep.notes:
        rep.detail += "; " + _short(rep.notes, 2)
    return rep


def write(rep: Report, results_dir: Path, findings_dir: Path | None) -> result.Result:
    if findings_dir is not None:
        result.write_findings(findings_dir, CHECK_ID, [f.sidecar() for f in rep.findings])
    if rep.status == "NOT_RUN":
        return result.not_configured(results_dir, CHECK_ID, detail=rep.detail)
    total = len(rep.audited) if rep.status == "PASS" else 1
    passed = total if rep.status == "PASS" else 0
    return result.finish(results_dir, CHECK_ID, rep.status, rep.reason, passed=passed, total=total,
                         new_findings=rep.new, backlog_findings=rep.backlog, detail=rep.detail[:400])


def _today() -> date:
    """Today as the other suppressions see it: with the base commit's rollout.yml offset on a pull
    request, so a pull request cannot move the expiry date (harnesslib's own _today)."""
    from . import __main__ as cli
    return cli._today()


def add_args(command: str, parser) -> None:
    parser.add_argument("--root", default="", help="the folder to scan (default: the repo root)")
    parser.add_argument("--results-dir", default="", help="default: $HARNESS_RESULTS_DIR or harness-out/results")
    parser.add_argument("--findings-dir", default="", help="default: $HARNESS_FINDINGS_DIR or <results>/../findings")


def main(a) -> int:
    """`python -m harnesslib js-audit`: writes the PR-01-JS result. Exit 0 when the result is
    written (the verdict decides), 2 when it could not be written."""
    if getattr(a, "check", CHECK_ID) != CHECK_ID:
        raise policy.PolicyError(f"js-audit writes {CHECK_ID} only")
    results_dir = Path(getattr(a, "results_dir", "") or os.environ.get("HARNESS_RESULTS_DIR") or "harness-out/results")
    findings_dir = Path(getattr(a, "findings_dir", "") or os.environ.get("HARNESS_FINDINGS_DIR") or results_dir.parent / "findings")
    root = Path(getattr(a, "root", "") or paths.repo())
    result.start(results_dir, CHECK_ID)
    try:
        rep = run(root, paths.setting("suppressions.yml"), _today())
    except policy.PolicyError as exc:
        rep = Report("ERROR", "configuration_error", detail=str(exc)[:300])
    except Exception as exc:  # noqa: BLE001 - anything unexpected stays ERROR, never PASS
        rep = Report("ERROR", "harness_error", detail=f"{type(exc).__name__}: {exc}"[:300])
    r = write(rep, results_dir, findings_dir)
    print(f"{CHECK_ID}: {r.status} {r.reason} new={r.new_findings} backlog={r.backlog_findings} {r.detail[:300]}")
    return 0
