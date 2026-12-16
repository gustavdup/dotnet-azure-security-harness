"""Where the application lives: .harness/app.yml (harness/config/app.yml in the harness repo),
the one place that says so.

Every path in app.yml is relative to `root`, and `root` is relative to the repo root. The default
for everything is the repo root, so a repo whose solution, global.json and infra/ sit at the top
needs no app.yml at all. Workflows read the values through `python -m harnesslib app-env`
(harness/bin/setup-job.sh writes them to $GITHUB_ENV); harness code reads them through load().
"""
from __future__ import annotations

import os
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
}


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


def load(repo: Path, config_dir: Path | None = None) -> App:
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
    f = config_dir / "app.yml"
    data = dict(DEFAULTS)
    if f.exists():
        raw = load_yaml(f) or {}
        unknown = set(raw) - set(DEFAULTS) - {"version"}
        if unknown:
            raise PolicyError(f"{APP_YML}: unknown keys {sorted(unknown)}")
        data.update({k: v for k, v in raw.items() if v is not None and k != "version"})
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
    return App(root=root, solution=sln,
               # global.json may be missing: that is PR-09's finding, not a configuration error.
               global_json=_join(root, _clean("global_json", data["global_json"])),
               nuget_config=_join(root, nuget) if nuget else "",
               infra_dir="" if _clean("infra_dir", data["infra_dir"]).lower() == "none"
               else _join(root, _clean("infra_dir", data["infra_dir"])),
               test_globs=[str(g) for g in globs], security_test_projects=[str(p) for p in pats],
               anonymous_allowlist_file=_join(root, allow) if allow else "",
               require_unit_tests=data["require_unit_tests"])


def env_lines(app: App) -> list[str]:
    """NAME=value lines for $GITHUB_ENV. APP_SOLUTION is relative to APP_ROOT: run dotnet from
    inside APP_ROOT so the app's global.json (found from the working directory up) applies."""
    return [f"APP_ROOT={app.root}", f"APP_SOLUTION={app.from_root(app.solution)}",
            f"APP_GLOBAL_JSON={app.global_json}", f"APP_INFRA_DIR={app.infra_dir or 'none'}"]
