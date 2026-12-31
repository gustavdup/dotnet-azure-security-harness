"""Agent-locked paths and what each category may change (plan 3.6, 4.2). One list, used by
HX-BOTPR, the runner's guard before push and the agents' hook templates
(harness/selfimprove/hooks/harness-guard.py carries a copy of LOCKED_PATTERNS; a test keeps the two equal).

Paths are repo-relative with forward slashes. Matching ignores case (a path that differs only in case
is treated the same, which can only refuse more). A path that cannot be read as a plain repo path
(absolute, `..`, a backslash, a NUL) is locked: nothing can be proven about it.
"""
from __future__ import annotations

import fnmatch
import os
import re

# Agent-locked: no agent pull request and no agent patch may touch these, whatever the category.
# Patterns are fnmatch globs on the lower-cased path; "**/" at the start also matches the top folder.
LOCKED_PATTERNS = (
    # workflows, local actions and everything else that decides what a run does
    ".github/workflows/**",
    ".github/actions/**",
    "**/action.yml",
    "**/action.yaml",
    # who reviews, and what the agents are told
    ".github/codeowners",
    "codeowners",
    "docs/codeowners",
    ".github/hooks/**",
    ".github/agents/**",
    ".github/copilot/**",
    ".github/instructions/**",
    ".github/copilot-instructions.md",
    "**/agents.md",
    "**/claude.md",
    "**/.claude/**",
    # how git reads the tree: a .gitattributes at any depth (-diff, binary, working-tree-encoding hide
    # content from a scan, linguist-* from the coverage inventory; 4.0.0-beta.5 FR10-2) and git's own folder
    "**/.gitattributes",
    ".gitmodules",
    "**/.git/**",
    # the repo's self-improvement settings and dismissals
    "**/self-improve.yml",
    "**/self-improve-ignores.yml",
    # rollout, suppressions, baselines, accepted access, advisory decisions, alert routes, quarantine
    "**/rollout.yml",
    "**/suppressions.yml",
    "**/baselines/**",
    "**/baseline.toml",
    "**/*.baseline.json",
    "**/accepted-access.yml",
    "**/advisory-decisions.yml",
    "**/alert-routes.yml",
    "**/flaky-tests.yml",
    "**/guard.yml",
    "**/locked-rules.yml",
    "**/.gitleaksignore",
    # secret detection rules: a person's change only, never an agent's, in any category (D14, owner decision c)
    "**/gitleaks.toml",
    "**/.gitleaks.toml",
    "**/.semgrepignore",
    "**/.trivyignore",
    # the harness repo: the code that judges an agent pull request, and what products copy and run
    "harness/lib/harnesslib/agentpaths.py",
    "harness/lib/harnesslib/botpr.py",
    "harness/lib/harnesslib/agentworkflows.py",
    "harness/config/agent-workflow-actions.yml",
    "harness/config/coverage-exclusions.yml",
    "harness/lib/harnesslib/shellscan.py",
    "harness/lib/harnesslib/weaken.py",
    "harness/lib/harnesslib/guards.py",
    # FR12-3: the pin check (its reusable workflow is under .github/workflows/**, its caller template under templates/caller/**)
    "harness/lib/harnesslib/pincheck.py",
    "harness/lib/harnesslib/selfimprove/**",
    "harness/lib/harnesslib/aggregate.py",
    "harness/lib/harnesslib/result.py",
    "harness/lib/harnesslib/prcomment.py",
    "harness/lib/harnesslib/gateproof.py",
    "harness/lib/harnesslib/verdict_missing.py",
    "harness/lib/harnesslib/paths.py",
    # 4.0.0-beta.5: the integrity checks (Group 2), their config and the plant corpus the sentinel runs.
    # Agents cannot add plant rows any more: a person adds the plant row for an agent's new check.
    "harness/lib/harnesslib/integrity/**",
    "harness/config/integrity.yml",
    "harness/lib/harnesslib/prclass.py",
    "harness/lib/harnesslib/unicodeclass.py",
    "harness/lib/harnesslib/ghread.py",
    "harness/lib/harnesslib/__init__.py",
    "harness/lib/harnesslib/wfregistry.py",
    "harness/config/workflow-rules.d/**",
    "harness/config/companion-calls.d/**",
    "harness/config/egress.yml",
    "harness/config/agent-seccomp.json",
    # what the Group 2 venvs install (round 13, I4): a person changes the harness's own pins
    "harness/requirements*.txt",
    "harness/validate/sentinel/**",
    "harness/validate/plants/**",
    "harness/validate/release-suite.sh",
    "**/conftest.py",
    "harness/version",
    "harness/dockerfile",
    "harness/versions.yml",
    "harness/images/**",
    "harness/bin/setup-job.sh",
    "harness/config/versions.product.yml",
    "harness/selfimprove/**",
    "harness/templates/agents/**",
    "harness/templates/caller/**",
    "harness/templates/githooks/**",
    "harness/github/repo-baseline/**",
    # the startup smoke test (PR-10, EST-10): the harness-owned template and a repo's smoke project
    "**/*.startupsmoketests/**",
    "harness/lib/harnesslib/startup.py",
    "harness/templates/tests/startupsmoketests/**",
    # the scheduled drills: the planted scenarios and what each must show
    "harness/validate/live/**",
    # SEC10-2: what goes into the harness image (an ignore line can leave the rule files out) and the
    # check that compares the built image with the source tree
    "**/.dockerignore",
    "**/*.dockerignore",
    "harness/*dockerfile*",
    "harness/bin/image-tree-check.sh",
    "harness/bin/req-check.sh",
    # SEC10-4: the release's attestation switch and the estate deadlines (a person's change only)
    "harness/config/release.yml",
    "**/estate.yml",
    # SI-off PR-4: EST-07's code and its 56-day hold for a new core CodeQL language (a later date weakens EST-07)
    "harness/lib/harnesslib/estate.py",
    "harness/lib/harnesslib/scanholds.py",
    "harness/config/scan-holds.yml",
    # 4.0.0-beta.7 (the beta group, plan J2, MF6): core check fragments are a person's (an agent's new check is a
    # beta fragment under harness/beta/), and the code that runs beta checks or graduates one to core
    "harness/config/checks.d/**",
    # PR D: a graduated rule check's window (people only, like the core fragments)
    "harness/config/rules.d/**",
    "harness/lib/harnesslib/betarun.py",
    "harness/lib/harnesslib/graduate.py",
)
# policy.py is not locked as a whole (a new gate may need a line there); a change to its lock sets is
# refused by content (botpr: protected_path) and a smaller set is a weakening (weaken.lock_set_*).
POLICY_FILE = "harness/lib/harnesslib/policy.py"

# repo-config may change only these (and app.yml by additions only, checked by botpr on content).
# .harness/ stands for the repo's settings folder (the caller's settings-dir, GATE-14).
REPO_CONFIG_PATHS = (".github/dependabot.yml", ".github/dependabot.yaml", ".harness/updates.yml", ".harness/app.yml")
# repo-config in the harness repo also: its own update settings, which the drift check (updates.config_drift,
# WF-02 and HX-VERSIONS) compares with dependabot.yml, so a new Dependabot entry needs its job there too.
HARNESS_REPO_CONFIG_PATHS = ("harness/config/updates.yml",)
# dependency-fix may never change these folders.
DEPENDENCY_FIX_NEVER = (".github/", ".harness/", "harness/config/")


def settings_dir() -> str:
    """The repo's settings folder as a pattern prefix ('.harness/' unless HARNESS_SETTINGS_DIR, the
    caller's settings-dir that the gate checked, names another plain repo folder)."""
    d = norm(str(os.environ.get("HARNESS_SETTINGS_DIR") or "").strip().rstrip("/"))
    return f"{d}/" if d else ".harness/"


def _repo_config_paths() -> tuple:
    sd = settings_dir()
    return tuple(sd + x[len(".harness/"):] if x.startswith(".harness/") else x for x in REPO_CONFIG_PATHS)


def _dependency_fix_never() -> tuple:
    return tuple(dict.fromkeys(DEPENDENCY_FIX_NEVER + (settings_dir(),)))
# dependency-fix in the harness repo: the dependency files only. The rest of the harness repo is the
# gate itself (result parsers, the verdict's helpers, scanner settings such as gitleaks.toml), so a
# low-risk task that starts on its own must not reach it; a code change there is harness-fix or
# new-gate, which need a person's go-ahead.
DEPENDENCY_FILES = re.compile(
    r"^(requirements[\w.-]*\.(txt|in)|package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|"
    r"pnpm-lock\.yaml|[^/]+\.(csproj|fsproj|vbproj)|directory\.packages\.props|packages\.lock\.json|go\.mod|go\.sum)$")
# Inside the harness repo these folders hold the gate's own test inputs and scanner settings, never a
# dependency a task fixes.
DEPENDENCY_FIX_NEVER_HARNESS = ("harness/github/pr-gate/", "harness/validate/")
# new-gate (harness repo only): additions under these folders, plus test files anywhere. An existing file
# there (not a doc or a test) may only gain lines: botpr checks that on the diff.
NEW_GATE_FOLDERS = ("harness/", "fixture-app/")

# Folders: tests, test, __tests__, spec(s), or a name ending in .Tests, -tests, _test or ...Tests (UnitTests).
_TEST_DIR = re.compile(r"^(tests?|__tests__|specs?)$|[._-]tests?$|.tests$")
# The same for what an agent may add (SI-4): "...Tests" only in PascalCase (UnitTests, not contests).
_TEST_DIR_STRICT = re.compile(r"^(tests?|__tests__|specs?)$|[._-]tests?$", re.IGNORECASE)
_TEST_DIR_PASCAL = re.compile(r"[a-z0-9]Tests?$")
# Files, on the lower-cased name: test_x.py, x_test.py, x_test.go, x.test.js, x.spec.ts, conftest.py.
_TEST_FILE = re.compile(r"(^test_.*\.py$|_test\.py$|_test\.go$|\.(test|spec)\.[cm]?[jt]sx?$|^conftest\.py$)")
# .NET files by their PascalCase name: FooTests.cs, FooTest.cs (not Latest.cs).
_TEST_FILE_NET = re.compile(r"[a-z0-9_]Tests?\.(cs|fs|vb)$")


def norm(path: str) -> str | None:
    """The repo path in the form the patterns use (lower case, no ./), or None when it is not a plain
    repo-relative path."""
    p = str(path or "")
    if not p or "\\" in p or "\0" in p or p.startswith("/") or re.match(r"^[A-Za-z]:", p):
        return None
    while p.startswith("./"):
        p = p[2:]
    parts = p.split("/")
    if any(s in ("", ".", "..") for s in parts):
        return None
    return p.lower()


def _match(p: str, pattern: str) -> bool:
    if fnmatch.fnmatchcase(p, pattern):
        return True
    if pattern.startswith("**/") and fnmatch.fnmatchcase(p, pattern[3:]):
        return True
    return False


# Locked in the harness repo only (SEC10-2): a Dockerfile or Containerfile anywhere, by its file name
# (Dockerfile, Dockerfile.dev, x.Dockerfile is not one). A product repo's Dockerfile stays open to a
# dependency fix (a base image pin); in the harness repo every image build file is a person's change.
HARNESS_REPO_LOCKED_NAMES = ("dockerfile*", "containerfile*")


def locked_by(path: str, harness_repo: bool = False) -> str:
    """The pattern that locks this path ('' when none). An unreadable path is locked by '<path>'.
    harness_repo: also the harness repo's own locks (HARNESS_REPO_LOCKED_NAMES)."""
    p = norm(path)
    if p is None:
        return "<not a plain repo path>"
    for pat in LOCKED_PATTERNS:
        if _match(p, pat):
            return pat
    if harness_repo:
        name = p.rsplit("/", 1)[-1]
        for pat in HARNESS_REPO_LOCKED_NAMES:
            if fnmatch.fnmatchcase(name, pat):
                return f"{pat} (harness repo)"
    return ""


def is_locked(path: str) -> bool:
    """True for an agent-locked path (workflows, CODEOWNERS, hooks, agents, AGENTS.md, CLAUDE.md,
    copilot instructions, .claude/, .harness/self-improve.yml, rollout, suppressions, baselines,
    accepted access, advisory decisions, alert routes, flaky quarantine, the guard's own code)."""
    return bool(locked_by(path))


def is_workflow(path: str) -> bool:
    p = norm(path)
    return p is not None and p.startswith(".github/workflows/") and p.endswith((".yml", ".yaml"))


def is_test_path(path: str) -> bool:
    """A file in a test project or a test file by its name (any language)."""
    p = norm(path)
    if p is None:
        return False
    parts = p.split("/")
    if _TEST_FILE.search(parts[-1]) or _TEST_FILE_NET.search(str(path).rsplit("/", 1)[-1]):
        return True
    return any(_TEST_DIR.search(d) for d in parts[:-1])


def is_agent_test_path(path: str) -> bool:
    """is_test_path with the stricter folder rule for what an agent may add (SI-4). Whether the file
    sits in a test project, not in an app project, is decided by botpr on the tree (project files)."""
    p = norm(path)
    if p is None:
        return False
    parts, orig = p.split("/"), str(path).split("/")
    if _TEST_FILE.search(parts[-1]) or _TEST_FILE_NET.search(orig[-1]):
        return True
    return any(_TEST_DIR_STRICT.search(d) or _TEST_DIR_PASCAL.search(d) for d in orig[:-1])


# What an agent may add as a test (SI3-1): test source files and a test project file only. A file in a
# test folder can also be a test runner's or build tool's settings file (pytest.ini, Directory.Build.targets,
# jest.config.js, xunit.runner.json, ...), which can make the tests run nothing; those are never test files.
AGENT_TEST_EXT = (".py", ".cs", ".fs", ".vb", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".go",
                  ".csproj", ".fsproj", ".vbproj")
_RUNNER_SETTINGS = re.compile(
    r"^\.|^(setup|noxfile|sitecustomize|usercustomize|conftest|manage)\.py$|"
    r"(^|[.-])(config|conf|setup|rc)\.[cm]?[jt]sx?$|^(gulpfile|gruntfile|jakefile)\.|^directory\.")


# Test data an agent may add next to its tests (FIX4-9): plain data in a test folder, read by the test
# code only. Never a name a tool reads by itself (package.json, tsconfig.json, global.json,
# xunit.runner.json, appsettings*.json, launchSettings.json, *.config.json, *rc.json, ...).
AGENT_TEST_DATA_EXT = (".json", ".txt", ".csv", ".tsv", ".xml", ".sql", ".resx", ".snap")
_DATA_SETTINGS = re.compile(
    r"^(package|package-lock|npm-shrinkwrap|tsconfig|jsconfig|global|deno|cypress|nodemon|testenvironments|"
    r"packages|launchsettings|appsettings|composer|lerna|nx|turbo|project|requirements|constraints|nuget|"
    r"stryker|codecov|renovate|dependabot)([.\-_].*)?$|"
    r"(config|settings|(^|[.\-_])(conf|setup|rc|runner|props|targets))$", re.IGNORECASE)


def is_agent_test_data(path: str) -> bool:
    """A plain test data file an agent may add: in a test folder (by the folder, not only the name),
    with a data extension, and not a name any runner, build or package tool reads by itself."""
    p = norm(path)
    if p is None:
        return False
    orig = str(path).split("/")
    name = p.rsplit("/", 1)[-1]
    if not name.endswith(AGENT_TEST_DATA_EXT) or _RUNNER_SETTINGS.search(name):
        return False
    if fnmatch.fnmatchcase(name, "test*.txt"):
        return False          # SEC6-1: pytest runs test*.txt as a doctest file by default
    stem = name.rsplit(".", 1)[0]
    if not stem or _DATA_SETTINGS.search(stem):
        return False
    return any(_TEST_DIR_STRICT.search(d) or _TEST_DIR_PASCAL.search(d) for d in orig[:-1])


# A Python file an agent may add as a test: only the names pytest collects (test_*.py, *_test.py), never
# __init__.py or a helper module next to the tests (SEC6-1).
_PY_COLLECTED = re.compile(r"(^test_[^/]*|_test)\.py$")

# Files pytest reads or imports by itself, without a test naming them (SEC6-1): its settings files, the
# rootdir marker setup.py, and __init__.py (with rootdir-based packages pytest imports every __init__.py
# from a test folder up to the first folder without one). Taken from pytest 9.2 config/findpaths.py.
PYTEST_SETTINGS_NAMES = ("pytest.ini", ".pytest.ini", "pytest.toml", ".pytest.toml", "tox.ini")
PYTEST_SHARED_SETTINGS = ("pyproject.toml", "setup.cfg")


def in_test_folder(path: str) -> bool:
    """True when a folder of the path is a test folder (tests, test, __tests__, spec(s), *.Tests ...)."""
    p = norm(path)
    return p is not None and any(_TEST_DIR.search(d) for d in p.split("/")[:-1])


def is_agent_test_file(path: str) -> bool:
    """A file an agent may add for missing-test (and the strictest set): a test path by is_agent_test_path,
    with a test source or project extension, and not a runner or build settings name; or plain test
    data in a test folder (is_agent_test_data)."""
    p = norm(path)
    if p is None or not is_agent_test_path(path):
        return False
    name = p.rsplit("/", 1)[-1]
    if name.endswith(AGENT_TEST_DATA_EXT):
        return is_agent_test_data(path)
    if name.endswith(".py") and not _PY_COLLECTED.search(name):
        return False          # SEC6-1: __init__.py or a helper module runs when a test imports it
    return name.endswith(AGENT_TEST_EXT) and not _RUNNER_SETTINGS.search(name)



def allowed(category: str, path: str, harness_repo: bool = False, go_ahead: bool = False,
            plan_paths: tuple | list | None = None) -> bool:
    """Whether a task of this category may change this path (model.Category value; plan 3.6 table).

    Path only: whether a file may be added, changed or removed (missing-test adds new files only;
    repo-config changes app.yml by additions only; no category deletes a test) is decided by
    botpr.judge on the diff. A locked path is never allowed here; the one workflow exception (plan
    4.2) is decided by botpr on content. An unknown or unproven category ("") gets the strictest set:
    test files only (the missing-test set). go_ahead does not widen any path set; it is accepted so
    callers can pass the task's facts unchanged. plan_paths: the globs a harness-fix issue's plan
    names (harness-fix allows nothing without them)."""
    p = norm(path)
    if p is None or locked_by(path, harness_repo=bool(harness_repo)):
        return False
    cat = str(category or "")
    if cat == "dependency-fix":
        if p.startswith(_dependency_fix_never()):
            return False
        if harness_repo:
            return bool(DEPENDENCY_FILES.match(p.rsplit("/", 1)[-1])) and not p.startswith(DEPENDENCY_FIX_NEVER_HARNESS)
        return True
    if cat == "repo-config":
        return p in _repo_config_paths() or (bool(harness_repo) and p in HARNESS_REPO_CONFIG_PATHS)
    if cat == "new-gate":
        return bool(harness_repo) and (p.startswith(NEW_GATE_FOLDERS) or is_test_path(path))
    if cat == "harness-fix":
        globs = [g for g in (norm(x) for x in (plan_paths or ())) if g]
        return bool(harness_repo) and any(_match(p, g) for g in globs)
    # missing-test, and the strictest set for an unknown category: test source and test project files
    return is_agent_test_file(path)
