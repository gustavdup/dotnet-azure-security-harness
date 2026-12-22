"""Where the application lives: .harness/app.yml (harness/config/app.yml in the harness repo),
the one place that says so.

Every path in app.yml is relative to `root`, and `root` is relative to the repo root. The default
for everything is the repo root, so a repo whose solution, global.json and infra/ sit at the top
needs no app.yml at all. Workflows read the values through `python -m harnesslib app-env`
(harness/bin/setup-job.sh writes them to $GITHUB_ENV); harness code reads them through load().
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .policy import PolicyError, load_yaml
from .result import _SAFE as _CONTROL

# How messages name the file: a product repo keeps it in its settings folder.
APP_YML = ".harness/app.yml (harness/config/app.yml in the harness repo)"

DEFAULTS = {
    "root": ".",
    "solution": "",            # empty: the only *.sln or *.slnx in root
    "global_json": "global.json",
    "nuget_config": "",        # empty: NuGet's own search (root and its parents)
    "infra_dir": "infra",      # "none": no infrastructure code here (PR-07 and PR-07-BASICAUTH NOT_CONFIGURED)
    "test_globs": ["**/*.csproj"],
    "security_test_projects": ["*.SecurityTests", "*.ProductionExposureTests"],
    "anonymous_allowlist_file": "",
    "require_unit_tests": False,  # true: a solution with no unit test project fails PR-06 (else NOT_CONFIGURED)
    # Projects (repo-relative .csproj/.vbproj/.fsproj paths) that are deliberately not in the solution, so
    # not restored, audited, analysed or tested by the gate (3.3.1, F-NEW-3). Any other project outside
    # the solution fails PR-01 project_outside_solution.
    "projects_not_built": [],
    # 4.0.0 (F0). startup_smoke: the "app starts" gate PR-10 and nightly EST-10 (plan 5.2).
    # critical_paths: code that must have a test carrying [Trait("Harness", "critical:<name>")] (plan 3.4).
    # coverage: the coverage drift check HX-COVERAGE (plan 3.4). Shapes and defaults: SMOKE_*, below.
    "startup_smoke": {},
    "critical_paths": [],
    "coverage": {},
}

# The keys that decide what the gate scans (3.3.1, owner decision 2). On a pull request they are read
# from the base commit, so a pull request cannot narrow the scan it is judged by; a change to them
# takes effect from the next pull request after it merges. The other keys come from the pull request.
SCOPE_KEYS = ("root", "solution", "infra_dir", "test_globs", "security_test_projects", "require_unit_tests",
              "projects_not_built", "startup_smoke", "critical_paths", "coverage")

# ---------------------------------------------------------------- 4.0.0 keys (group F0)
SMOKE_RUN_ON = ("off", "all", "dependency-and-agent")
SMOKE_MODES = ("test-project", "process")
SMOKE_DATABASES = ("none", "sqlite-inmemory", "sql-container")
SMOKE_DEFAULT_FILES = ("**/Program.cs", "**/Startup*.cs", "**/*Module.cs", "**/appsettings*.json")
SMOKE_MAX_TIMEOUT = 900
# A smoke host's env holds plain values only: a name or value that looks like a secret is refused.
_SECRET_NAME = re.compile(r"(?i)(passw|pwd|secret|token|api_?key|accountkey|connectionstring|credential|private|signingkey)")
_SECRET_VALUE = re.compile(r"(?i)(password=|pwd=|accountkey=|sharedaccess|-----begin|[A-Za-z0-9+/_=-]{32,})")
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,99}$")
_PATH_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")


@dataclass(frozen=True)
class SmokeHost:
    project: str                # repo-relative .csproj
    mode: str = "test-project"  # SMOKE_MODES
    health_path: str = "/health"
    timeout_seconds: int = 120
    database: str = "none"      # SMOKE_DATABASES
    env: tuple = ()             # ((NAME, value), ...) plain values only


@dataclass(frozen=True)
class StartupSmoke:
    run_on: str = "dependency-and-agent"   # SMOKE_RUN_ON
    also_when_changed: bool = True         # also a person's pull request that changes a startup file
    startup_files: tuple = SMOKE_DEFAULT_FILES
    hosts: tuple = ()                      # SmokeHost; none: PR-10 and EST-10 are NOT_CONFIGURED


@dataclass(frozen=True)
class CriticalPath:
    name: str                   # the trait value is critical:<name>
    files: tuple                # globs relative to the app root: where this path's code lives
    contains: tuple = ()        # optional regexes a file must match for its code to count
    example: str = ""           # the example test to copy (shown in the missing-test issue)


@dataclass(frozen=True)
class CoverageSettings:
    collect: bool = False       # phase 2: changed-line coverage from Cobertura (main pushes only)
    min_files: int = 3          # a language counts once the repo has this many files of it
    exclude: tuple = ()         # extra vendored or generated paths (globs) the inventory leaves out


@dataclass(frozen=True)
class App:
    root: str                   # repo-relative, "." for the repo root
    solution: str               # repo-relative
    global_json: str            # repo-relative
    nuget_config: str           # repo-relative or ""
    infra_dir: str              # repo-relative; "" when app.yml says infra_dir: none
    test_globs: list = field(default_factory=list)            # relative to root
    security_test_projects: list = field(default_factory=list)
    anonymous_allowlist_file: str = ""                         # repo-relative or ""
    require_unit_tests: bool = False                           # no unit test project: PR-06 FAIL, not NOT_CONFIGURED
    projects_not_built: list = field(default_factory=list)     # repo-relative project paths outside the solution on purpose
    startup_smoke: StartupSmoke = field(default_factory=StartupSmoke)   # 4.0.0
    critical_paths: tuple = ()                                 # 4.0.0: CriticalPath
    coverage: CoverageSettings = field(default_factory=CoverageSettings)   # 4.0.0

    def rel(self, p: str) -> str:
        """A path relative to the app root -> repo-relative."""
        return _join(self.root, p)

    def from_root(self, repo_rel: str) -> str:
        """A repo-relative path -> relative to the app root."""
        if self.root == ".":
            return repo_rel
        return str(PurePosixPath(repo_rel).relative_to(self.root))


def _clean(key: str, value) -> str:
    v = str(value if value is not None else "").strip().replace("\\", "/")
    # A value goes into $GITHUB_ENV as NAME=value (setup-job.sh): a line break or any other control
    # character would start a line of its own choosing there, such as PYTHONPATH or BASH_ENV (3.3.0
    # final fix R1-B2). A deny set, not an allow set, so a path with accents or spaces still works.
    if _CONTROL.search(v):
        raise PolicyError(f"{APP_YML}: {key} holds a line break or another control character: {v!r}")
    p = PurePosixPath(v) if v else PurePosixPath(".")
    if p.is_absolute() or ".." in p.parts:
        raise PolicyError(f"{APP_YML}: {key} must be a path inside the repo, not {v!r}")
    return str(p)


def _join(root: str, p: str) -> str:
    return str(PurePosixPath(root) / p) if root != "." else str(PurePosixPath(p))


def config_file(repo: Path, config_dir: Path | None = None) -> Path:
    """The app.yml load() reads (it may not exist: then every key has its default)."""
    repo = Path(repo)
    if config_dir is None:
        from . import paths
        own = paths.settings_dir() / "app.yml"
        if os.environ.get("HARNESS_SETTINGS_DIR") and own.exists():
            config_dir = own.parent
        elif (repo / ".harness" / "app.yml").exists():
            config_dir = repo / ".harness"
        else:
            config_dir = repo / "harness" / "config"
    return config_dir / "app.yml"


def check_raw(raw, where: str = APP_YML) -> dict:
    """app.yml as read (a mapping), refused when it holds a key the harness does not know."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise PolicyError(f"{where}: top level must be a mapping")
    unknown = set(raw) - set(DEFAULTS) - {"version"}
    if unknown:
        raise PolicyError(f"{where}: unknown keys {sorted(unknown)}")
    return raw


def read_raw(f: Path) -> dict:
    return check_raw(load_yaml(f) or {}) if Path(f).exists() else {}


def with_base_scope(head_raw: dict, base_raw: dict) -> dict:
    """The pull request's app.yml with the scope keys (SCOPE_KEYS) taken from the base commit's."""
    out = {k: v for k, v in head_raw.items() if k not in SCOPE_KEYS}
    out.update({k: v for k, v in base_raw.items() if k in SCOPE_KEYS})
    return out


def scope_changes(head_raw: dict, base_raw: dict) -> list[str]:
    """The scope keys whose value (default filled in) differs between the base commit and the pull request."""
    def val(raw, k):
        v = raw.get(k)
        return DEFAULTS[k] if v is None else v
    return [f"{k}: {val(base_raw, k)!r} -> {val(head_raw, k)!r}" for k in SCOPE_KEYS if val(base_raw, k) != val(head_raw, k)]


def load(repo: Path, config_dir: Path | None = None, base_raw: dict | None = None) -> App:
    """app.yml. base_raw (a pull request: the base commit's app.yml, {} when it had none): the scope
    keys come from it, checked against this checkout's files."""
    repo = Path(repo)
    raw = read_raw(config_file(repo, config_dir))
    if base_raw is not None:
        raw = with_base_scope(raw, check_raw(base_raw, f"{APP_YML} on the base commit"))
    return from_raw(repo, raw)


def from_raw(repo: Path, raw: dict) -> App:
    repo = Path(repo)
    data = dict(DEFAULTS)
    data.update({k: v for k, v in check_raw(raw).items() if v is not None and k != "version"})
    root = _clean("root", data["root"])
    if not (repo / root).is_dir():
        raise PolicyError(f"{APP_YML}: root {root!r} is not a folder in the repo")
    sln = str(data["solution"] or "")
    if not sln:
        found = sorted(p.name for p in (repo / root).iterdir() if p.is_file() and p.suffix.lower() in (".sln", ".slnx"))
        if len(found) != 1:
            raise PolicyError(f"{APP_YML}: set solution; "
                              f"{root!r} holds {len(found)} .sln/.slnx files")
        sln = found[0]
    sln = _join(root, _clean("solution", sln))
    if not (repo / sln).is_file():
        raise PolicyError(f"{APP_YML}: solution {sln!r} not found")
    nuget = _clean("nuget_config", data["nuget_config"]) if data["nuget_config"] else ""
    if nuget and not (repo / root / nuget).is_file():
        raise PolicyError(f"{APP_YML}: nuget_config {_join(root, nuget)!r} not found")
    allow = _clean("anonymous_allowlist_file", data["anonymous_allowlist_file"]) if data["anonymous_allowlist_file"] else ""
    globs = data["test_globs"]
    pats = data["security_test_projects"]
    if not isinstance(globs, list) or not globs or not isinstance(pats, list) or not pats:
        raise PolicyError(f"{APP_YML}: test_globs and security_test_projects must be non-empty lists")
    if not isinstance(data["require_unit_tests"], bool):
        raise PolicyError(f"{APP_YML}: require_unit_tests must be true or false")
    nb = data["projects_not_built"]
    if not isinstance(nb, list) or not all(isinstance(x, str) and x.strip() for x in nb):
        raise PolicyError(f"{APP_YML}: projects_not_built must be a list of project paths")
    not_built = sorted({_clean("projects_not_built", x) for x in nb})
    smoke = startup_smoke_from(data["startup_smoke"], root)
    critical = critical_paths_from(data["critical_paths"])
    cov = coverage_from(data["coverage"])
    return App(root=root, solution=sln,
               # global.json may be missing: that is PR-09's finding, not a configuration error.
               global_json=_join(root, _clean("global_json", data["global_json"])),
               nuget_config=_join(root, nuget) if nuget else "",
               infra_dir="" if _clean("infra_dir", data["infra_dir"]).lower() == "none"
               else _join(root, _clean("infra_dir", data["infra_dir"])),
               test_globs=[str(g) for g in globs], security_test_projects=[str(p) for p in pats],
               anonymous_allowlist_file=_join(root, allow) if allow else "",
               require_unit_tests=data["require_unit_tests"], projects_not_built=not_built,
               startup_smoke=smoke, critical_paths=critical, coverage=cov)


def _only(where: str, raw: dict, allowed: tuple) -> dict:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise PolicyError(f"{APP_YML}: {where} must be a mapping")
    unknown = set(raw) - set(allowed)
    if unknown:
        raise PolicyError(f"{APP_YML}: {where}: unknown keys {sorted(unknown)}")
    return raw


def _globs(where: str, value, allow_empty: bool = True) -> tuple:
    if not isinstance(value, list) or (not value and not allow_empty):
        raise PolicyError(f"{APP_YML}: {where} must be a {'' if allow_empty else 'non-empty '}list of paths or globs")
    out = []
    for g in value:
        if not isinstance(g, str) or not g.strip():
            raise PolicyError(f"{APP_YML}: {where} must be a list of paths or globs")
        _clean(where, g)
        out.append(g.strip().replace("\\", "/"))
    return tuple(out)


def startup_smoke_from(raw, root: str = ".") -> StartupSmoke:
    r = _only("startup_smoke", raw, ("run_on", "also_when_changed", "startup_files", "hosts"))
    run_on = r.get("run_on", "dependency-and-agent")
    if run_on is False:
        run_on = "off"          # YAML reads an unquoted `off` as false; true stays refused (no such value)
    if run_on not in SMOKE_RUN_ON:
        raise PolicyError(f"{APP_YML}: startup_smoke.run_on must be one of {', '.join(SMOKE_RUN_ON)}")
    also = r.get("also_when_changed", True)
    if not isinstance(also, bool):
        raise PolicyError(f"{APP_YML}: startup_smoke.also_when_changed must be true or false")
    files = _globs("startup_smoke.startup_files", r["startup_files"]) if "startup_files" in r else SMOKE_DEFAULT_FILES
    hosts = []
    for i, h in enumerate(r.get("hosts") or []):
        w = f"startup_smoke.hosts[{i}]"
        h = _only(w, h, ("project", "mode", "health_path", "timeout_seconds", "database", "env"))
        proj = h.get("project")
        if not isinstance(proj, str) or not proj.strip().lower().endswith(".csproj"):
            raise PolicyError(f"{APP_YML}: {w}.project must be the host's .csproj path")
        mode, db = h.get("mode", "test-project"), h.get("database", "none")
        if mode not in SMOKE_MODES:
            raise PolicyError(f"{APP_YML}: {w}.mode must be one of {', '.join(SMOKE_MODES)}")
        if db not in SMOKE_DATABASES:
            raise PolicyError(f"{APP_YML}: {w}.database must be one of {', '.join(SMOKE_DATABASES)}")
        hp = h.get("health_path", "/health")
        if not isinstance(hp, str) or not hp.startswith("/") or _CONTROL.search(hp) or " " in hp:
            raise PolicyError(f"{APP_YML}: {w}.health_path must be a path starting with /")
        t = h.get("timeout_seconds", 120)
        if not isinstance(t, int) or isinstance(t, bool) or not 1 <= t <= SMOKE_MAX_TIMEOUT:
            raise PolicyError(f"{APP_YML}: {w}.timeout_seconds must be 1 to {SMOKE_MAX_TIMEOUT}")
        env = h.get("env") or {}
        if not isinstance(env, dict):
            raise PolicyError(f"{APP_YML}: {w}.env must be a mapping of plain values")
        pairs = []
        for k, v in env.items():
            if not isinstance(k, str) or not _ENV_NAME.match(k) or not isinstance(v, (str, int, bool)) or _CONTROL.search(str(v)):
                raise PolicyError(f"{APP_YML}: {w}.env: {k!r} must be NAME: plain value")
            if _SECRET_NAME.search(k) or _SECRET_VALUE.search(str(v)):
                raise PolicyError(f"{APP_YML}: {w}.env.{k} looks like a secret; the smoke test takes plain values only "
                                  "(the harness never puts a secret in app.yml)")
            pairs.append((k, str(v).lower() if isinstance(v, bool) else str(v)))
        hosts.append(SmokeHost(project=_join(root, _clean(w + ".project", proj)), mode=mode, health_path=hp,
                               timeout_seconds=t, database=db, env=tuple(pairs)))
    return StartupSmoke(run_on=run_on, also_when_changed=also, startup_files=files, hosts=tuple(hosts))


def critical_paths_from(raw) -> tuple:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise PolicyError(f"{APP_YML}: critical_paths must be a list")
    out, seen = [], set()
    for i, c in enumerate(raw):
        w = f"critical_paths[{i}]"
        c = _only(w, c, ("name", "files", "contains", "example"))
        name = c.get("name")
        if not isinstance(name, str) or not _PATH_NAME.match(name):
            raise PolicyError(f"{APP_YML}: {w}.name: lower case letters, digits and dashes (the trait is critical:<name>)")
        if name in seen:
            raise PolicyError(f"{APP_YML}: critical_paths: {name} is listed twice")
        seen.add(name)
        contains = c.get("contains") or []
        if not isinstance(contains, list) or not all(isinstance(x, str) and 0 < len(x) <= 200 for x in contains):
            raise PolicyError(f"{APP_YML}: {w}.contains must be a list of regular expressions")
        for x in contains:
            try:
                re.compile(x)
            except re.error as exc:
                raise PolicyError(f"{APP_YML}: {w}.contains: {x!r} is not a regular expression ({exc})") from None
        ex = c.get("example", "")
        if not isinstance(ex, str) or _CONTROL.search(ex):
            raise PolicyError(f"{APP_YML}: {w}.example must be a path")
        out.append(CriticalPath(name=name, files=_globs(w + ".files", c.get("files"), allow_empty=False),
                                contains=tuple(contains), example=ex.strip()))
    return tuple(out)


def coverage_from(raw) -> CoverageSettings:
    r = _only("coverage", raw, ("collect", "min_files", "exclude"))
    collect = r.get("collect", False)
    if not isinstance(collect, bool):
        raise PolicyError(f"{APP_YML}: coverage.collect must be true or false")
    mf = r.get("min_files", 3)
    if not isinstance(mf, int) or isinstance(mf, bool) or not 1 <= mf <= 1000:
        raise PolicyError(f"{APP_YML}: coverage.min_files must be 1 to 1000")
    return CoverageSettings(collect=collect, min_files=mf, exclude=_globs("coverage.exclude", r.get("exclude", [])))


def env_lines(app: App) -> list[str]:
    """NAME=value lines for $GITHUB_ENV. APP_SOLUTION is relative to APP_ROOT: run dotnet from
    inside APP_ROOT so the app's global.json (found from the working directory up) applies."""
    return [f"APP_ROOT={app.root}", f"APP_SOLUTION={app.from_root(app.solution)}",
            f"APP_GLOBAL_JSON={app.global_json}", f"APP_INFRA_DIR={app.infra_dir or 'none'}"]
