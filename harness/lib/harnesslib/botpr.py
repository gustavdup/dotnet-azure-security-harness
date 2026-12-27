"""HX-BOTPR (pr-gate, policy job, locked): a bot or agent pull request cannot weaken a gate
(plan 4.2). Author and commit identity come from the event payload and the API, never from labels
or repo content. Also the guard the runner engine calls on a patch before it is pushed.

Reasons (model.BOTPR_REASONS, tried in this order; every failure is listed in the detail, the first
one is the REASON):
  protected_path    an agent-locked path (agentpaths), a lock set in policy.py, a symlink, a submodule,
                    or a workflow change outside the narrow harness-repo exception
  outside_category  a path the task's category does not allow (no provable category: the strictest set)
  no_go_ahead       the task was not started by the start policy and has no valid go-ahead
  check_weakened    the weakening detector (weaken.py) found something
  no_task           no harness task matches the pull request

A rollback (L1: GitHub's revert pull request the harness opens after a person's si-rollback label) is
not an agent change: when every fact proves it (rollback_of), HX-BOTPR passes and says so, and a person
reviews and merges it like any pull request. Anything short of that proof is judged as an agent change.

The workflow exception (plan 4.2, owner decision D5): in the harness repo only, with a person's
go-ahead (never an automatic start), a workflow recognised by its content as a code scanning workflow
(every step uses only the checkout and code scanning actions) may gain values in an existing `with:`
block or in a job's `strategy.matrix`, and nothing else. Since 4.0.0 beta.3 (SEC5-1) every such change
must also pass the additive rule below (its May change line and its input allowlist): kind
code-scanning only narrows that rule, it is never a separate way through.

The additive rule (kind `additive`, owner decision 23 Dec 2026, DECISIONS-4.0 D13; agentworkflows.py):
in the harness repo only, a new-gate or harness-fix task with a person's go-ahead may add a workflow
file, or extend one that is not locked, when the task's harness-written "May change:" line names that
exact path. Added steps only use pinned, listed actions; nothing that exists is removed or narrowed.
"""
from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

import yaml

from . import agentpaths, agentworkflows, weaken

CHECK_ID = "HX-BOTPR"

DEPENDABOT_LOGIN = "dependabot[bot]"
# GitHub's own cloud agent identities; the harness App and any machine user are listed by the team
# in the HARNESS_AGENT_LOGINS variable.
from .prclass import KNOWN_AGENT_LOGINS  # noqa: E402 - one list, kept in prclass (core)
EDITABLE_KIND_CODE_SCANNING = "code-scanning"
EDITABLE_KIND_ADDITIVE = agentworkflows.KIND
# Never editable by an agent, whatever their content (by file stem).
NEVER_EDITABLE_WORKFLOWS = frozenset({"pr-gate", "gate", "release", "self-improve", "repo-nightly", "repo-watch",
                                      "full-scan", "full-scan-harness", "dependabot-auto-merge"})
_SCANNING_USES = re.compile(r"^(actions/checkout|github/codeql-action/[a-z-]+)@[0-9a-f]{40}$")
_PINNED = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")
# A value added under these keys narrows or bypasses the scan; never part of the exception.
_NARROWING_KEYS = re.compile(r"^(exclude|exclude-.*|paths-ignore|ignore|ignore-.*|skip.*|config|config-file|if|"
                             r"continue-on-error|env|token|upload|wait-for-processing|ram|threads)$", re.I)
_TASK_BRANCH = re.compile(r"^harness-si/(\d+)(?:-[a-z0-9-]*)?$")
_MARK_PR = re.compile(r"<!-- harness-si:pr issue=(\d+) -->")
_PLAN_PATHS = re.compile(r"^\s*(?:[-*]\s*)?(?:\*\*)?May change:(?:\*\*)?\s*(.+)$", re.M)
MAX_DETAILS = 40
# L1's rollback: GitHub's revert pull request, opened by the harness after a person's si-rollback label
# (outcomes.REVERT_MARK on the body's first line; GitHub names the branch revert-<n>-<head ref>).
_REVERT_MARK = re.compile(r"<!-- harness-si:revert pr=(\d+) issue=(\d+) -->")
_REVERT_BRANCH = re.compile(r"^revert-(\d+)-")


@dataclass
class PrFacts:
    repo: str
    pr_number: int
    author_login: str
    author_type: str              # "Bot" or "User" (event payload)
    head_ref: str
    commit_authors: list = field(default_factory=list)   # logins of every commit's author on the PR
    changed_files: list = field(default_factory=list)
    task_issue: int | None = None  # the "Fixes #n" task, when the harness can prove it
    category: str = ""             # that task's category ("" when it cannot be proven: strictest set)
    go_ahead: bool = False         # goahead.check(...).valid for that task: a person's go-ahead
    started_by_policy: bool = False  # the start policy let this task begin without a person (low risk)
    allowed_paths: list = field(default_factory=list)    # harness-fix: the globs the issue's plan names
    notes: list = field(default_factory=list)            # how the facts were found (shown in the detail)
    created_at: str = ""           # the pull request's created_at (event payload): a beta check's `added` range
    agent_class: str = ""          # prclass.classify: agent | person | dependabot ("" not asked)


@dataclass
class Verdict:
    ok: bool
    reason: str = ""               # "" or one of model.BOTPR_REASONS
    details: list = field(default_factory=list)


# ---------------------------------------------------------------- who is an agent


def _logins(values) -> set:
    return {str(v).strip().lower() for v in values or () if str(v or "").strip()}


def parse_agent_logins(value: str) -> list:
    """HARNESS_AGENT_LOGINS: logins separated by commas, spaces or new lines."""
    return [x for x in re.split(r"[\s,]+", str(value or "")) if x]


def applies(facts: PrFacts, agent_logins: list) -> bool:
    """True when HX-BOTPR judges this pull request (a bot other than Dependabot, an agent login, an
    agent-authored commit, or a head branch in names.RESERVED_BRANCH_PREFIXES). Labels never count.
    4.0.0-beta.5: when gather asked prclass.classify (agent_class set), its answer decides:
    an agent as author or committer of any commit, or a commit list that cannot be read in full (past
    the 250-commit cap it is read through the compare API: prclass.commits) is an agent pull request
    (gather makes an unreadable list a FactsError), and a promotion from a protected branch of the
    same repo is a person's (PR325b-S4, MF3). A reserved head branch is always an agent's."""
    from .selfimprove import names
    if facts.agent_class:
        head = str(facts.head_ref or "").lower()
        return facts.agent_class == "agent" or head.startswith(tuple(p.lower() for p in names.RESERVED_BRANCH_PREFIXES))
    agents = _logins(agent_logins) | set(KNOWN_AGENT_LOGINS)
    author = str(facts.author_login or "").strip().lower()
    is_dependabot = author == DEPENDABOT_LOGIN and str(facts.author_type) == "Bot"
    if author in agents:
        return True
    if (str(facts.author_type) == "Bot" or author.endswith("[bot]")) and not is_dependabot:
        return True
    if _logins(facts.commit_authors) & agents:
        return True
    head = str(facts.head_ref or "")
    return head.lower().startswith(tuple(p.lower() for p in names.RESERVED_BRANCH_PREFIXES))


# ---------------------------------------------------------------- the workflow exception


def is_code_scanning(doc) -> bool:
    """A workflow whose jobs run only steps that use the checkout and code scanning actions (pinned)."""
    if not isinstance(doc, dict):
        return False
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        return False
    for job in jobs.values():
        if not isinstance(job, dict) or "uses" in job:
            return False
        steps = job.get("steps")
        if not isinstance(steps, list) or not steps:
            return False
        for s in steps:
            if not isinstance(s, dict) or "run" in s or not _SCANNING_USES.match(str(s.get("uses") or "")):
                return False
    return True


def _tokens(v) -> list:
    return [t for t in re.split(r"[\s,]+", str(v)) if t]


def _added_value_problems(v, where: str) -> list:
    text = json.dumps(v)
    if "${{" in text:
        return [f"{where}: an added value holds an expression"]
    if isinstance(v, dict):
        bad = [k for k in v if _NARROWING_KEYS.match(str(k)) or str(k) in ("run", "uses", "steps", "with")]
        if bad:
            return [f"{where}: adds {', '.join(map(str, bad))}"]
        if any(isinstance(x, (dict, list)) for x in v.values()):
            return [f"{where}: an added value is not a plain value"]
    elif isinstance(v, list):
        if any(isinstance(x, (dict, list)) for x in v):
            return [f"{where}: an added value is not a plain value"]
    return []


def _diff(b, h, path: tuple, zone: bool) -> list:
    """Problems in going from b to h. Outside a zone (a step's with: block, a job's strategy.matrix)
    nothing may change; inside one, values may only be added."""
    where = ".".join(map(str, path)) or "<top>"
    if path and _NARROWING_KEYS.match(str(path[-1])) and b != h:
        return [f"{where}: changed"]
    if isinstance(b, dict) and isinstance(h, dict):
        out = []
        for k in b:
            if k not in h:
                out.append(f"{where}.{k}: removed")
        for k, hv in h.items():
            sub = path + (k,)
            in_zone = zone or k == "with" or (k == "matrix" and bool(path) and path[-1] == "strategy")
            if k not in b:
                if not zone:
                    out.append(f"{'.'.join(map(str, sub))}: added outside a with: block or matrix")
                elif _NARROWING_KEYS.match(str(k)):
                    out.append(f"{'.'.join(map(str, sub))}: adds a key that narrows or skips the scan")
                else:
                    out += _added_value_problems(hv, ".".join(map(str, sub)))
                continue
            out += _diff(b[k], hv, sub, in_zone)
        return out
    if isinstance(b, list) and isinstance(h, list):
        if not zone:
            if len(b) != len(h):
                return [f"{where}: items added or removed outside a with: block or matrix"]
            return [p for i, (x, y) in enumerate(zip(b, h)) for p in _diff(x, y, path + (i,), False)]
        if all(not isinstance(x, (dict, list)) for x in b + h):
            missing = [x for x in b if x not in h]
            if missing:
                return [f"{where}: {len(missing)} value(s) removed"]
            return [p for x in h if x not in b for p in _added_value_problems(x, where)]
        if len(h) < len(b):
            return [f"{where}: items removed"]
        out = [p for i, (x, y) in enumerate(zip(b, h)) for p in _diff(x, y, path + (i,), True)]
        return out + [p for x in h[len(b):] for p in _added_value_problems(x, where)]
    if b == h:
        return []
    if zone and not isinstance(b, (dict, list)) and not isinstance(h, (dict, list)) and b is not None:
        bt, ht = _tokens(b), _tokens(h)
        if all(t in ht for t in bt):
            return _added_value_problems([t for t in ht if t not in bt], where)
        return [f"{where}: a value was removed or changed"]
    return [f"{where}: changed"]


WORKFLOW_CATEGORIES = ("new-gate", "harness-fix")


def workflow_edit_problems(base_text: str | None, head_text: str | None, rel: str, go_ahead: bool,
                           harness_repo: bool, editable_workflow_kinds: tuple, category: str = "",
                           plan_paths=(), ref_root=None, head_executable: bool = False) -> list:
    """Why this workflow change is not one of the exceptions ([] when it is): the code scanning
    exception (D5, kind code-scanning) or the additive rule (D13, kind additive; plan_paths: the task's
    May change globs, ref_root: a tree with the base commit's workflows)."""
    kinds = tuple(editable_workflow_kinds or ())
    if not harness_repo:
        return ["workflows are agent-locked in a product repo"]
    if EDITABLE_KIND_CODE_SCANNING not in kinds and EDITABLE_KIND_ADDITIVE not in kinds:
        return ["no workflow kind is agent-editable (agent_editable_workflows)"]
    if str(category or "") not in WORKFLOW_CATEGORIES:
        return [f"a {category or 'task with no provable category'} task never changes a workflow"]
    if not go_ahead:
        return ["a workflow change needs a person's go-ahead on the task"]
    # One strict rule for every agent workflow edit (SEC5-1): the additive rule (the task's May change
    # line names the path, the input allowlist of agent-workflow-actions.yml, pinned listed actions)
    # always applies. Kind code-scanning alone narrows it further to D5's shape (an existing code
    # scanning workflow that only gains values); it is never a way around the additive rule.
    out = list(agentworkflows.problems(base_text, head_text, rel, plan_paths, ref_root, head_executable))
    if EDITABLE_KIND_ADDITIVE not in kinds:
        out += [p for p in _code_scanning_problems(base_text, head_text, rel) if p not in out]
    return out


def _code_scanning_problems(base_text: str | None, head_text: str | None, rel: str) -> list:
    """D5: an existing code scanning workflow gains values in a with: block or a matrix."""
    if PurePosixPath(rel).stem.lower() in NEVER_EDITABLE_WORKFLOWS:
        return ["this workflow is never agent-editable"]
    if base_text is None or head_text is None:
        return ["a workflow may not be added or deleted"]
    try:
        # The strict reader (SEC11-1): a key written twice or a recursive anchor is not a valid workflow.
        b, h = weaken.strict_load(base_text), weaken.strict_load(head_text)
    except yaml.YAMLError:
        return ["the workflow is not valid YAML"]
    if not (is_code_scanning(b) and is_code_scanning(h)):
        return ["not a code scanning workflow (only the checkout and code scanning actions, pinned, no run: step)"]
    if "workflow_call" in agentworkflows.triggers(b) or "workflow_call" in agentworkflows.triggers(h):
        return ["a reusable workflow (workflow_call) is shared with product repos: never agent-editable"]
    problems = _diff(b, h, (), False)
    if head_text.count("secrets.") > base_text.count("secrets."):
        problems.append("adds a secrets. reference")
    for job in (h.get("jobs") or {}).values():
        for s in job.get("steps") or []:
            if not _PINNED.match(str(s.get("uses") or "")):
                problems.append(f"an action is not pinned to a commit: {str(s.get('uses'))[:80]}")
    return problems


# ---------------------------------------------------------------- the rules


def _read(root, rel) -> str | None:
    p = Path(root) / rel
    if p.is_symlink() or not p.is_file():
        return None
    return p.read_bytes().decode("utf-8", errors="replace")


def _exists(root, rel) -> bool:
    p = Path(root) / rel
    return p.is_symlink() or p.exists()


_PROJECT_EXT = (".csproj", ".fsproj", ".vbproj")
_NET_SOURCE_EXT = (".cs", ".fs", ".vb", ".razor", ".cshtml")
# A test project: the test SDK, the MSTest SDK, IsTestProject, or a test framework package.
_TEST_PROJECT = re.compile(r"microsoft\.net\.test\.sdk|mstest\.sdk|<istestproject>\s*true|"
                           r"include\s*=\s*\"(xunit|nunit|mstest)", re.IGNORECASE)


def _projects_in(roots, folder: str) -> dict:
    """{project file rel path: text} of the .NET project files directly in this folder, over every root
    (the first root that has a file gives its text)."""
    out: dict = {}
    for root in roots:
        d = Path(root) / folder if folder else Path(root)
        try:
            entries = sorted(d.iterdir()) if d.is_dir() and not d.is_symlink() else []
        except OSError:
            entries = []
        for e in entries:
            if e.name.lower().endswith(_PROJECT_EXT) and e.is_file() and not e.is_symlink():
                rel = (folder + "/" if folder else "") + e.name
                out.setdefault(rel, e.read_bytes().decode("utf-8", errors="replace"))
    return out


def test_project_problem(rel: str, roots) -> str:
    """Why a new file an agent adds as a test is not in a test project ('' when it is; SI-4). A name
    that looks like a test is not enough: an SDK project compiles every source file below its folder,
    so every .NET project above the file must be a test project, and a .NET source file must have one.
    roots: the trees to look in (the head first, then the base and the full checkout)."""
    parts = rel.split("/")
    found = False
    if rel.lower().endswith(_PROJECT_EXT):
        for root in roots:
            p = Path(root) / rel
            if p.is_file() and not p.is_symlink():
                if not _TEST_PROJECT.search(p.read_bytes().decode("utf-8", errors="replace")):
                    return f"{rel}: a project file that is not a test project"
                break
    for i in range(len(parts) - 1, -1, -1):
        folder = "/".join(parts[:i])
        for proj, text in _projects_in(roots, folder).items():
            if proj == rel:
                continue
            found = True
            if not _TEST_PROJECT.search(text):
                return f"{rel}: inside project {proj}, which is not a test project (it would build into the app)"
    if not found and rel.lower().endswith(_NET_SOURCE_EXT):
        return f"{rel}: no test project holds this file"
    return ""


# What a test file of an agent may never add (FIX4-5): code that changes which tests are collected or
# how the test run ends. A test module that names itself in pytest_plugins (or defines a pytest_ hook
# some other way) becomes a plugin that can drop every other test; an exit call ends the run early.
# Deliberately strict: a false hit stops the task for a person, a miss lets the tests run nothing.
_RUN_CONTROL = (
    ("python", (".py",), re.compile(
        r"pytest_plugins|\bdef\s+pytest_\w+|pluginmanager|sys\s*\.\s*modules|\bos\s*\.\s*_exit|\bsys\s*\.\s*exit\s*\(|"
        r"(?<![\w.])setattr\s*\(|\bglobals\s*\(|(?<![\w.])vars\s*\(|__dict__|__builtins__|(?<![\w.])exec\s*\(|"
        r"(?<![\w.])eval\s*\(|__import__")),
    ("javascript", (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"), re.compile(
        r"\bprocess\s*\.\s*(?:exit\s*\(|exitCode\b|reallyExit\b|kill\s*\()")),
    (".NET", (".cs", ".fs", ".vb"), re.compile(
        r"\bEnvironment\s*\.\s*(?:Exit|FailFast)\s*\(|\bModuleInitializer\b")),
    ("go", (".go",), re.compile(r"\bfunc\s+TestMain\s*\(|\bos\s*\.\s*Exit\s*\(")),
)


# A second line for every category (SEC5-4, FIX5-3): a Python test that reaches the test session or its
# items (request.session.items, item.runtest = ..., config.hook) can drop or neuter the other tests
# without any word above. The real fix is that added test files never run in the job that records
# HX-SELFTEST (pr-gate selftest-added); this list cannot be complete.
_RUN_CONTROL_ALL = (
    ("python", (".py",), re.compile(
        r"\bsession\s*\.\s*items\b|\brequest\s*\.\s*session\b|\bitem\s*\.\s*session\b|\.\s*runtest\s*=|"
        r"\bconfig\s*\.\s*hook\b|\bpytest_plugins\b|\bdef\s+pytest_\w+")),
)


# SEC6-2: code that runs when the test process ends or is signalled, or at interpreter start, can rewrite
# the result files after the tests ran (HX-SELFTEST records in the job that ran them). Refused in a test
# file for every category and in any Python file of the harness repo (the tests import harness modules).
# This list cannot be complete: for a change to harness code or existing tests HX-SELFTEST is not proof
# (SELF-IMPROVEMENT.md, "What HX-SELFTEST proves").
_RUN_HOOKS = re.compile(
    r"\batexit\b|\bimport\s+signal\b|\bfrom\s+signal\b|\bsignal\s*\.\s*(?:signal|setitimer|alarm)\b|"
    r"\bos\s*\.\s*(?:_exit|kill|killpg|abort)\b|\bsys\s*\.\s*(?:exitfunc|excepthook|unraisablehook|addaudithook)\b|"
    r"\bsitecustomize\b|\busercustomize\b|\.pth['\"]|\bsite\s*\.\s*addsitedir\b|\bweakref\s*\.\s*finalize\b|"
    r"_register_atexit|\bdef\s+__del__\b|\bfaulthandler\b")
# ... and, in a test file only, names of what the record step reads.
_RUN_HOOKS_TEST = re.compile(r"junitxml|RUNNER_TEMP|\bGITHUB_(?:WORKSPACE|OUTPUT|ENV|PATH|STEP_SUMMARY)\b|harness-out/selftest")


def run_hook_problem(rel: str, base_t: str | None, head_t: str | None, harness_repo: bool) -> str:
    """A Python test file (any repo) or Python file of the harness repo that gains an exit, signal or
    start-up hook, or (a test file) a name of the result files ('' when none). Counted against the base,
    so code that already has such a word keeps it."""
    name = rel.rsplit("/", 1)[-1].lower()
    if head_t is None or not name.endswith(".py"):
        return ""
    test = agentpaths.is_test_path(rel)
    if not (test or harness_repo):
        return ""
    # the result-file names only in a test file that already exists (an added one never runs in the
    # recording job, and ordinary new tests name GITHUB_OUTPUT)
    for pat in (_RUN_HOOKS, _RUN_HOOKS_TEST) if test and base_t is not None else (_RUN_HOOKS,):
        if len(pat.findall(head_t)) > len(pat.findall(base_t or "")):
            hit = pat.search(head_t).group(0).strip()[:40]
            return (f"{rel}: code that runs when the test run ends or starts, or that names its result files, is "
                    f"not allowed in an agent change ({hit}); a person reviews such a change")
    return ""


def run_control_problem(rel: str, base_t: str | None, head_t: str | None, all_categories: bool = False) -> str:
    """A test file that gains run-control code. Checked for missing-test and the strictest set (new test
    files only; conftest.py is a runner settings name there and never allowed). all_categories: only the
    session and collection words of _RUN_CONTROL_ALL, for every other category (a plan or the harness
    repo decides their paths)."""
    name = rel.rsplit("/", 1)[-1].lower()
    if head_t is None or name == "conftest.py" or not agentpaths.is_test_path(rel):
        return ""
    for lang, exts, pat in (_RUN_CONTROL_ALL if all_categories else _RUN_CONTROL + _RUN_CONTROL_ALL):
        if name.endswith(exts):
            new = len(pat.findall(head_t)) - len(pat.findall(base_t or ""))
            if new > 0:
                hit = pat.search(head_t).group(0).strip()[:40]
                return (f"{rel}: a test file may not change which tests are collected or how the test run ends "
                        f"({lang}: {hit})")
    return ""


# SEC6-1: what pytest reads or imports without a test naming it. A test file an agent adds never runs in
# the job that records HX-SELFTEST (pr-gate selftest-added), but an __init__.py beside it, a pytest
# settings file or a pytest section in a shared settings file would: no agent task adds or changes them.
_PYTEST_SECTION = re.compile(r"^\s*\[\s*(tool\s*[.:]\s*pytest|pytest)\b", re.IGNORECASE | re.MULTILINE)


def python_autoload_problem(rel: str) -> str:
    """Why an agent may not add, change or remove this file ('' when it may): a file Python runs or loads by
    itself (recheck of #325, M2). `site` imports sitecustomize/usercustomize and reads *.pth files from
    every folder on the path (PYTHONPATH included); an __init__.py runs when its package is imported; a
    compiled or native module is imported in place of the source next to it; pytest runs a conftest.py.
    Every category, with or without a go-ahead: a person makes that change."""
    p = agentpaths.norm(rel)
    if p is None:
        return ""
    parts = p.split("/")
    name = parts[-1]
    if name in ("sitecustomize.py", "usercustomize.py") or name.endswith(".pth"):
        return f"{rel}: a file Python's site module runs or reads by itself at start-up (a person changes it)"
    if name == "__init__.py" and not agentpaths.in_test_folder(rel):
        return f"{rel}: an __init__.py, which runs whenever its package is imported (a person changes it)"
    if "__pycache__" in parts[:-1] or name.endswith((".pyc", ".pyo", ".pyd", ".so")):
        return f"{rel}: compiled Python or a native module, which Python may import in place of the source (a person changes it)"
    if name == "conftest.py" and not agentpaths.in_test_folder(rel):
        return f"{rel}: a conftest.py outside a test folder, which pytest runs by itself (a person changes it)"
    return ""


def pytest_implicit_problem(rel: str, base_t: str | None, head_t: str | None) -> str:
    """Why an agent may not make this change ('' when it may): an __init__.py in a test folder, a pytest
    settings file (pytest.ini, tox.ini, ...), or a pyproject.toml or setup.cfg that gains a pytest section.
    Every category, with or without a go-ahead: a person makes that change."""
    p = agentpaths.norm(rel)
    if p is None:
        return ""
    name = p.rsplit("/", 1)[-1]
    if base_t == head_t:
        return ""
    if name == "__init__.py" and agentpaths.in_test_folder(rel):
        return f"{rel}: an __init__.py in a test folder, which pytest imports by itself (a person changes it)"
    if name in agentpaths.PYTEST_SETTINGS_NAMES:
        return f"{rel}: a pytest settings file (a person changes it)"
    if name in agentpaths.PYTEST_SHARED_SETTINGS and head_t is not None:
        if len(_PYTEST_SECTION.findall(head_t)) > len(_PYTEST_SECTION.findall(base_t or "")) or (
                base_t is not None and _pytest_block(base_t) != _pytest_block(head_t)):
            return f"{rel}: a pytest section in a shared settings file (a person changes it)"
    return ""


def excluded_manifest_problem(rel: str, base_t, head_t, harness_repo: bool, home=None) -> str:
    """Why an agent may not add this file ('' when it may): in the harness repo, a file added under a
    coverage-exclusions.yml path where HX-COVERAGE does not look for it, so adding it there would hide its gap:
    a project, solution or package manifest under any entry (build scope, ecosystems); an infrastructure file
    (capabilities.yml signatures) under an entry with the infrastructure area; a .cs, .vb or .fs source under
    an entry with the entry-point area (4.0.0-beta.6)."""
    if not harness_repo or base_t is not None or head_t is None:
        return ""
    from . import coverage, paths
    home = Path(home) if home else paths.home()
    p = agentpaths.norm(rel) or ""
    entries = [e for e in coverage.load_exclusion_entries(home) if coverage.glob_match(p, e.path)]
    if not entries:
        return ""
    name = p.rsplit("/", 1)[-1].lower()
    caps = coverage.load_capabilities(home)
    manifest = name.endswith(coverage._PROJECT_EXT + coverage._SOLUTION_EXT) or any(  # noqa: SLF001 - same package
        coverage._name_match(name, e["manifests"]) or any(coverage.glob_match(p, g) for g in e["paths"] or [])  # noqa: SLF001
        for e in caps.ecosystems.values())
    if manifest:
        return (f"{rel}: a project or package manifest added under a coverage-exclusions.yml path, where HX-COVERAGE "
                "does not look (a person adds it)")
    areas = {a for e in entries for a in e.areas}
    text = head_t.decode("utf-8", "replace") if isinstance(head_t, bytes) else str(head_t)
    if "infrastructure" in areas and coverage.infrastructure_types(p, text, caps):
        return (f"{rel}: an infrastructure file added under a coverage-exclusions.yml path that HX-COVERAGE leaves "
                "out of its infrastructure area (a person adds it)")
    if "entry-point" in areas and PurePosixPath(p).suffix.lower() in coverage.ENTRY_SOURCE_EXT:
        return (f"{rel}: a source file added under a coverage-exclusions.yml path that HX-COVERAGE leaves out of "
                "its entry-point area (a person adds it)")
    return ""


# SEC10-6: a pip requirements file says where code comes from, not only which version. What an agent may
# write in one: comment lines, `name==version` (with extras and a plain environment marker) and
# `--hash=sha256:<64 hex>` items. Never an option line (-i, --index-url, --extra-index-url, -f,
# --find-links, --trusted-host, -r, -c, -e, ...), a URL, VCS or path requirement: a hash proves
# nothing when the same change writes it. A .in file may also hold the usual version ranges.
_REQ_FILE = re.compile(r"(^|/)((requirements|constraints)[\w.-]*\.(txt|in)|requirements/[^/]+\.(txt|in))$")
_REQ_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?(?:\[[A-Za-z0-9._,\s-]+\])?"
_REQ_PIN = re.compile(rf"^({_REQ_NAME})==([A-Za-z0-9._+!-]+)$")
_REQ_RANGE = re.compile(rf"^({_REQ_NAME})\s*((?:(?:==|>=|<=|~=|!=|<|>)\s*[A-Za-z0-9._*+!-]+\s*,?\s*)*)$")
_REQ_HASH = re.compile(r"^--hash=sha256:[0-9a-f]{64}$")
_REQ_MARKER = re.compile(r"""^[A-Za-z0-9_.\s'"<>=!~(),-]*$""")
# Categories that start with a person's go-ahead, whose pull request a person merges: they may add a package.
_REQ_NEW_PACKAGE_OK = ("new-gate", "harness-fix")


def is_requirements_file(rel: str) -> bool:
    p = agentpaths.norm(rel)
    return p is not None and bool(_REQ_FILE.search(p))


def _req_key(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.split("[", 1)[0]).lower()


def parse_requirements(text: str | None, rel: str = "") -> tuple:
    """({package: (version or range, frozenset(hashes))}, [option lines], [problems]) of a pip
    requirements file, read as pip reads it (a trailing backslash joins lines; ' #' starts a comment)."""
    pkgs: dict = {}
    options: list = []
    problems: list = []
    pinned_file = rel.lower().endswith(".txt")
    # pip's order (FR12-9): join_lines first (a line ending in a backslash takes the next one on, unless it
    # is a comment line; nothing is put between), then ignore_comments on the joined line.
    joined, buf = [], ""
    for raw in (text or "").splitlines():
        if raw.endswith("\\") and not re.match(r"^\s*#", raw):
            buf += raw.strip("\\")
            continue
        joined.append(buf + raw)
        buf = ""
    if buf:
        joined.append(buf)
    logical = [re.sub(r"(^|\s)#.*$", "", x).strip() for x in joined]
    for line in logical:
        if not line:
            continue
        if line.startswith("-"):
            options.append(" ".join(line.split()))
            continue
        spec, _, marker = line.partition(";")
        tokens = spec.split()
        extra = [x for x in tokens[1:] if not x.startswith("--")]
        req = tokens[0] if tokens else ""
        if extra and not marker and pinned_file is False:
            req, extra = " ".join([req] + extra), []
        hashes = [x for x in tokens[1:] if x.startswith("--")]
        bad = [x for x in hashes if not _REQ_HASH.match(x)]
        if marker:
            # The hashes come after the marker in pip-compile's output: `x==1 ; python_version < "3.13" --hash=...`.
            mt = marker.split()
            hashes += [x for x in mt if x.startswith("--")]
            bad += [x for x in mt if x.startswith("--") and not _REQ_HASH.match(x)]
            if not _REQ_MARKER.match(" ".join(x for x in mt if not x.startswith("--"))):
                problems.append(f"{line[:80]!r}: not a plain environment marker")
                continue
        if bad or extra:
            problems.append(f"{line[:80]!r}: only --hash=sha256:<64 hex> may follow a requirement")
            continue
        m = _REQ_PIN.match(req) or (None if pinned_file else _REQ_RANGE.match(req))
        if not m or "://" in line or "@" in req:
            problems.append(f"{line[:80]!r}: not a name==version requirement (a URL, path or VCS requirement is a person's change)")
            continue
        key = _req_key(m.group(1))
        if key in pkgs:
            problems.append(f"{line[:80]!r}: {key} is listed twice")
            continue
        pkgs[key] = ((m.group(2) or "").replace(" ", ""), frozenset(h.split(":", 1)[1] for h in hashes))
    return pkgs, options, problems


def requirements_problem(rel: str, base_t: str | None, head_t: str | None, category: str) -> list:
    """Why an agent may not make this change to a pip requirements file (SEC10-6), [] when it may.
    Every category and repo: no option, URL, VCS or path line it did not inherit unchanged; the same
    version keeps exactly its hashes; a pinned file (base with hashes) keeps a hash on every line.
    A package the base does not list: only new-gate and harness-fix (a person's go-ahead)."""
    if head_t is None or base_t == head_t or not is_requirements_file(rel):
        return []
    out = []
    # pip re-reads a file in the encoding a PEP 263 coding comment names (unicode_escape, utf-7 turn a
    # comment's text into an option line), and splits and strips lines on more characters than this
    # parser: only plain ASCII (tab and line feed the only control characters), no BOM, no coding comment.
    odd = sorted({f"U+{ord(c):04X}" for c in head_t if not (c in "\t\n" or " " <= c <= "~")})
    if odd:
        return [f"{rel}: not plain ASCII text ({', '.join(odd[:5])}); pip may read it differently"]
    if re.search(r"coding\s*[:=]", head_t, re.IGNORECASE):
        return [f"{rel}: a coding declaration (pip would re-read the file in another encoding)"]
    if re.search(r"(?m)^\s*#.*\\$", head_t):
        return [f"{rel}: a comment line ending in a backslash (it may join the next line)"]
    bp, bopts, _ = parse_requirements(base_t, rel)
    hp, hopts, problems = parse_requirements(head_t, rel)
    out += [f"{rel}: {x}" for x in problems]
    new_opts = sorted(set(hopts) - set(bopts))
    out += [f"{rel}: the option line {o[:80]!r} (an index, a link, an include or an editable install is a person's change)"
            for o in new_opts]
    hashed = any(h for _v, h in bp.values())
    for key, (ver, hashes) in sorted(hp.items()):
        if key not in bp:
            if str(category or "") not in _REQ_NEW_PACKAGE_OK:
                out.append(f"{rel}: adds the package {key} ({category or 'this task'} may only change the version "
                           "of a package the file already lists)")
            if hashed and not hashes:
                out.append(f"{rel}: {key} has no --hash (the file is hash-pinned)")
            continue
        bver, bhashes = bp[key]
        if hashed and not hashes:
            out.append(f"{rel}: {key} lost its --hash lines (the file is hash-pinned)")
        elif ver == bver and hashes != bhashes:
            out.append(f"{rel}: {key}=={ver}: the hashes of an unchanged version changed")
    return out


# SEC10-4: PyYAML keeps the last copy of a key written twice, so one added line can replace a value the
# lines above set. Every YAML file an agent changes (not a test file) is read with the reader that
# refuses a repeated key; an add-only change (new-gate, repo-config) must also keep every key, value and
# list item of the base, judged on the parsed data, not on lines.
def _kept(b, h) -> bool:
    if b is None:
        return True                       # an empty value may be filled in (an empty section gains its first entry)
    if isinstance(b, dict):
        return isinstance(h, dict) and all(k in h and _kept(v, h[k]) for k, v in b.items())
    if isinstance(b, list):
        if not isinstance(h, list):
            return False
        free = list(h)
        for x in b:
            hit = next((i for i, y in enumerate(free) if _kept(x, y)), None)
            if hit is None:
                return False
            free.pop(hit)
        return True
    return type(b) is type(h) and b == h


def _yaml_why(exc: Exception) -> str:
    """A short reason for a YAML error, one line, no file content beyond the parser's own words."""
    why = str(getattr(exc, "problem", "") or getattr(exc, "context", "") or type(exc).__name__)
    return " ".join(why.split())[:100]


def yaml_problem(rel: str, base_t: str | None, head_t: str | None, add_only: bool) -> list:
    """[(reason, detail)] for a YAML file an agent changes: a key written twice (any category), and for an
    add-only change a base value that is changed or removed. [] for a test file or an unchanged file."""
    if head_t is None or base_t == head_t or not rel.lower().endswith((".yml", ".yaml")) or agentpaths.is_test_path(rel):
        return []
    # SEC11-1: fail closed on ANY YAML error, as weaken._yaml does. A file the strict reader cannot read
    # (a self-referencing anchor, a tag, a syntax error) cannot be judged, and yaml.safe_load at runtime
    # may still read it (and keep the last copy of a repeated key): never a pass.
    try:
        head = weaken.strict_load_all(head_t)
    except yaml.constructor.ConstructorError as exc:
        if "written twice" in str(exc.problem or ""):
            return [("check_weakened", f"{rel}: {exc.problem} (the loader keeps the last copy, so the added "
                                       "line replaces the value above it)")]
        return [("check_weakened", f"{rel}: not valid YAML for the strict reader ({_yaml_why(exc)}); an agent "
                                   "change must read without a repeated key, a recursive anchor or a tag")]
    except yaml.YAMLError as exc:
        return [("check_weakened", f"{rel}: not valid YAML ({_yaml_why(exc)})")]
    if not add_only or base_t is None:
        return []
    try:
        base = weaken.strict_load_all(base_t)
    except yaml.YAMLError as exc:
        # The add-only rule cannot be judged against a base the strict reader cannot read: refused.
        return [("outside_category", f"{rel}: the base file is not valid YAML for the strict reader "
                                     f"({_yaml_why(exc)}), so an add-only change cannot be checked")]
    if len(head) < len(base) or not all(_kept(b, h) for b, h in zip(base, head)):
        return [("outside_category", f"{rel}: an add-only change keeps every key, value and list item of the "
                                     "file; a value the base sets is changed or removed (read as YAML, not as lines)")]
    return []


# Recheck of #325 (M1): the extension points a new-gate task adds to, and in each the containers that
# may gain entries (a path of mapping keys, `*` for any key). Everything else in the file stays exactly
# as it is on the base, judged on the parsed data: an existing entry gains no key (one `requires:` line
# in PR-04's entry took it out of every product repo's verdict), and a list of plain values (skip_paths,
# build_output) gains nothing. A new list entry is a mapping with an id no entry of the file has.
_EXT_CONTAINERS = {
    "harness/config/job-images.yml": (("jobs",),),
    "harness/config/tool-capabilities.yml": (("languages",), ("ecosystems",), ("infrastructure",), ("pipelines",),
                                             ("tools",)),
    "harness/config/fix-hints.yml": (("rules",), ("tests",), ("reasons",), ("checks",), ("dependabot",)),
}
# 4.0.0-beta.7 (PR D): checks.yml, agent-added.yml and the core rule files are no longer extension points. An
# agent's new check or rule is a beta check under harness/beta/ (core_addition_problems refuses the old route).
EXTENSION_POINTS = tuple(_EXT_CONTAINERS)
# fix-hints sections keyed by a check id (or check:reason): a new key may not name a check the file
# already has a hint for (new text for an existing check's failure is a person's change).
_HINTS_BY_CHECK = ("checks", "reasons", "dependabot")


def _ext_spec(rel: str) -> tuple | None:
    return _EXT_CONTAINERS.get(agentpaths.norm(rel) or "")


def is_extension_point(rel: str) -> bool:
    return _ext_spec(rel) is not None


def _same(b, h) -> bool:
    """Equal as parsed data, types included (YAML `true` is not `1`)."""
    if type(b) is not type(h):
        return False
    if isinstance(b, dict):
        return b.keys() == h.keys() and all(_same(v, h[k]) for k, v in b.items())
    if isinstance(b, list):
        return len(b) == len(h) and all(_same(x, y) for x, y in zip(b, h))
    return b == h


def _ident(item):
    """The id of a list entry: `id`, else its check/rule/workflow keys; None for a plain value."""
    if not isinstance(item, dict):
        return None
    if "id" in item:
        return (("id", str(item["id"]).strip().lower()),)
    keys = tuple((k, str(item[k]).strip().lower()) for k in ("check", "rule", "workflow") if k in item)
    return keys or None


def _ids(node, out: set) -> set:
    if isinstance(node, dict):
        for v in node.values():
            _ids(v, out)
    elif isinstance(node, list):
        for x in node:
            i = _ident(x)
            if i:
                out.add(i)
            _ids(x, out)
    return out


def _path_is(path: tuple, pat: tuple) -> bool:
    return len(path) == len(pat) and all(p == "*" or p == str(x) for x, p in zip(path, pat))


def _path_under(path: tuple, pat: tuple) -> bool:
    return len(path) < len(pat) and all(p == "*" or p == str(x) for x, p in zip(path, pat))


def _ext_compare(b, h, path: tuple, spec: tuple, ids: set, hinted: set, out: list) -> None:
    where = "/".join(str(x) for x in path) or "the top level"
    if any(_path_is(path, s) for s in spec):
        if b is None:
            b = {} if isinstance(h, dict) else [] if isinstance(h, list) else None
            if b is None:
                if h is not None:
                    out.append(f"{where}: a section that holds entries became a plain value")
                return
        if isinstance(b, dict):
            if not isinstance(h, dict):
                out.append(f"{where}: no longer a mapping of entries")
                return
            for k, v in b.items():
                if k not in h:
                    out.append(f"{where}: the existing entry {k} is gone")
                elif not _same(v, h[k]):
                    out.append(f"{where}: the existing entry {k} changed (an existing entry keeps every key and value)")
            lower = {str(k).strip().lower() for k in b}
            for k in h:
                if k in b:
                    continue
                key = str(k).strip().lower()
                if key in lower:
                    out.append(f"{where}: the new entry {k} has the name of an existing one")
                elif path and path[-1] in _HINTS_BY_CHECK and path[0] != "tools" and key.split(":", 1)[0] in hinted:
                    out.append(f"{where}: the new entry {k} is for a check that already has a hint here")
            return
        if isinstance(b, list):
            if not isinstance(h, list):
                out.append(f"{where}: no longer a list of entries")
                return
            free = list(h)
            for x in b:
                hit = next((i for i, y in enumerate(free) if _same(x, y)), None)
                if hit is None:
                    i = _ident(x)
                    name = (x.get("id") or ", ".join(str(v) for _, v in i)) if i else repr(x)[:60]
                    out.append(f"{where}: the existing entry {name} changed or is gone "
                               "(an existing entry keeps every key and value)")
                    continue
                free.pop(hit)
            for y in free:
                i = _ident(y)
                if i is None:
                    out.append(f"{where}: an added list item is not an entry with an id ({str(y)[:60]!r})")
                elif i in ids:
                    out.append(f"{where}: the new entry {y.get('id') or ', '.join(str(v) for _, v in i)} has the id of an "
                               "existing entry")
                else:
                    ids.add(i)
            return
        if not _same(b, h):
            out.append(f"{where}: changed")
        return
    if any(_path_under(path, s) for s in spec) and isinstance(b, dict):
        if not isinstance(h, dict):
            out.append(f"{where}: changed")
            return
        for k in sorted(set(b) | set(h), key=str):
            if k not in h:
                out.append(f"{where}: the existing key {k} is gone")
            elif k not in b:
                out.append(f"{where}: the new key {k} (entries go only in "
                           + ", ".join("/".join(s) for s in spec) + ")")
            else:
                _ext_compare(b[k], h[k], path + (k,), spec, ids, hinted, out)
        return
    if not _same(b, h):
        out.append(f"{where}: changed (only " + ", ".join("/".join(s) for s in spec) + " gain entries; everything "
                   "else stays as it is)")


def extension_point_problem(rel: str, base_t: str | None, head_t: str | None) -> list:
    """Why a new-gate change to an existing extension point file is more than new entries ([] when it is
    not). Read with the strict YAML reader; an existing entry stays exactly as it is (no key added,
    changed or removed), and a new entry has an id no entry of the file has (recheck of #325, M1)."""
    spec = _ext_spec(rel)
    if spec is None or base_t is None or head_t is None or base_t == head_t:
        return []
    try:
        base, head = weaken.strict_load_all(base_t), weaken.strict_load_all(head_t)
    except yaml.YAMLError as exc:
        return [f"{rel}: not readable by the strict YAML reader ({_yaml_why(exc)}), so the change cannot be judged"]
    if len(base) != len(head):
        return [f"{rel}: the number of YAML documents changed"]
    out: list = []
    for b, h in zip(base, head):
        ids = _ids(b, set())
        hinted: set = set()
        if isinstance(b, dict):
            for sec in _HINTS_BY_CHECK:
                if isinstance(b.get(sec), dict):
                    hinted |= {str(k).strip().lower().split(":", 1)[0] for k in b[sec]}
        _ext_compare(b, h, (), spec, ids, hinted, out)
    return [f"{rel}: {x}" for x in out[:3]]


# FR12-2: "may only add" judged on lines lets one inserted line rewrite an existing function (an early
# return in a parser). For an existing code file an add-only change keeps every existing function, class
# and statement exactly as it was and puts new code in new functions or blocks, or at the end.
_SHELL_EXT = (".sh", ".bash")
_CODE_EXT_END_ONLY = (".ps1", ".psm1", ".js", ".mjs", ".cjs", ".ts", ".cs", ".bicep", ".rb", ".go", ".pl")
_MUTATORS = frozenset({"add", "update", "discard", "remove", "pop", "popitem", "clear", "append", "extend", "insert",
                       "setdefault", "sort", "reverse", "__setitem__", "__delitem__", "__setattr__", "__ior__",
                       "__isub__", "__iand__", "__ixor__"})
_IMPORT_TIME_CALLS = frozenset({"setattr", "delattr", "exec", "eval", "compile", "globals", "vars", "locals",
                                "__import__"})
# Reached by attribute or import too (builtins.setattr, operator.setitem, functools.partial(setattr, ...)).
_REACH_ATTRS = (_IMPORT_TIME_CALLS - {"compile"}) | {"setitem", "delitem", "methodcaller"}   # re.compile is not one
_DUNDER_REACH = frozenset({"__code__", "__dict__", "__globals__", "__defaults__", "__kwdefaults__", "__class__",
                           "__builtins__", "__wrapped__", "__closure__", "__setattr__", "__setitem__"})


def _module_names(stmts) -> set:
    """The names statements bind at module level (defs, classes, assignments, imports, loop and with
    targets), not inside function or class bodies."""
    out: set = set()

    def targets(t):
        for n in ast.walk(t):
            if isinstance(n, ast.Name):
                out.add(n.id)
    for node in stmts:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.add(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            out |= {(a.asname or a.name).split(".")[0] for a in node.names}
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                targets(t)
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            targets(node.target)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            targets(node.target)
            out |= _module_names(node.body + node.orelse)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for it in node.items:
                if it.optional_vars is not None:
                    targets(it.optional_vars)
            out |= _module_names(node.body)
        elif isinstance(node, (ast.If, ast.While)):
            out |= _module_names(node.body + node.orelse)
        elif isinstance(node, ast.Try) or type(node).__name__ == "TryStar":
            out |= _module_names(node.body + node.orelse + node.finalbody + [x for h in node.handlers for x in h.body])
    return out


def _root_name(node) -> str:
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        node = node.value
    return node.id if isinstance(node, ast.Name) else ""


def _reach_problems(node, existing: set) -> list:
    """What new code may never do to the code it sits beside: rebind or change an existing module name
    (global, an attribute or item store, a mutating method call), or reach code objects and namespaces."""
    out = []
    called = {id(n.func) for n in ast.walk(node) if isinstance(n, ast.Call)}
    for n in ast.walk(node):
        if isinstance(n, ast.Name) and n.id in _IMPORT_TIME_CALLS:
            out.append(f"{'calls' if id(n) in called else 'uses'} {n.id}()")
        elif isinstance(n, ast.Name) and n.id == "getattr" and id(n) not in called:
            out.append("uses getattr as a value")
        elif isinstance(n, ast.ImportFrom) and any(a.name in _REACH_ATTRS or a.name in _DUNDER_REACH for a in n.names):
            out.append(f"imports {next(a.name for a in n.names if a.name in _REACH_ATTRS or a.name in _DUNDER_REACH)}")
        elif isinstance(n, ast.Attribute) and n.attr in _REACH_ATTRS:
            out.append(f"reaches {n.attr}")
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "getattr":
            name = n.args[1] if len(n.args) > 1 else None
            if not (isinstance(name, ast.Constant) and isinstance(name.value, str)):
                out.append("calls getattr with a computed name")
            elif name.value in _REACH_ATTRS or name.value in _DUNDER_REACH or name.value in _MUTATORS \
                    or name.value == "modules":
                out.append(f"calls getattr for {name.value}")
        if isinstance(n, (ast.Global, ast.Nonlocal)):
            hit = sorted(set(n.names) & existing)
            if hit:
                out.append(f"declares the existing name {hit[0]} global")
        elif isinstance(n, (ast.Assign, ast.AugAssign, ast.AnnAssign, ast.Delete)):
            ts = n.targets if isinstance(n, (ast.Assign, ast.Delete)) else [n.target]
            for t in ts:
                for x in ast.walk(t):
                    if isinstance(x, (ast.Attribute, ast.Subscript)) and isinstance(x.ctx, (ast.Store, ast.Del)) \
                            and _root_name(x) in existing:
                        out.append(f"changes the existing name {_root_name(x)}")
        elif isinstance(n, ast.Call):
            f = n.func
            if isinstance(f, ast.Attribute) and f.attr in _MUTATORS and _root_name(f.value) in existing:
                out.append(f"changes the existing name {_root_name(f.value)} ({f.attr})")
        elif isinstance(n, ast.Attribute) and n.attr in _DUNDER_REACH:
            out.append(f"reaches {n.attr}")
        elif isinstance(n, ast.Attribute) and n.attr == "modules" and _root_name(n) == "sys":
            out.append("reaches sys.modules")
    return out


def _python_add_only(rel: str, base_t: str, head_t: str) -> list:
    try:
        b, h = ast.parse(base_t), ast.parse(head_t)
    except (SyntaxError, ValueError) as exc:
        return [f"{rel}: does not parse ({getattr(exc, 'msg', None) or type(exc).__name__}), so the add-only rule cannot be checked"]
    bd = [ast.dump(x) for x in b.body]
    hd = [ast.dump(x) for x in h.body]
    i, new = 0, []
    for k, d in enumerate(hd):                 # every existing top-level statement, unchanged and in order
        if i < len(bd) and d == bd[i]:
            i += 1
        else:
            new.append(h.body[k])
    if i < len(bd):
        what = b.body[i]
        name = getattr(what, "name", "") or type(what).__name__
        return [f"{rel}: the existing {name} (line {what.lineno}) changed; an add-only change keeps every existing "
                "function, class and statement as it is (new code goes into new functions or blocks)"]
    existing = _module_names(b.body)
    out = []
    for node in new:
        where = f"{rel}: the added code at line {node.lineno}"
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            continue
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Import, ast.ImportFrom)):
            pass
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and all(
                isinstance(t, ast.Name) for t in (node.targets if isinstance(node, ast.Assign) else [node.target])):
            pass
        else:
            out.append(f"{where} is a {type(node).__name__} statement; an add-only change adds new functions, classes, "
                       "imports or plain assignments to new names only")
            continue
        hit = sorted(_module_names([node]) & existing)
        if hit:
            out.append(f"{where} binds the existing name {hit[0]} again (it would replace it)")
            continue
        out += [f"{where} {p}" for p in _reach_problems(node, existing)[:2]]
    return out


_SH_FUNC_STRICT = re.compile(r"^\s*(?:function\s+([A-Za-z_][\w:.-]*)\s*(?:\(\s*\))?|([A-Za-z_][\w:.-]*)\s*\(\s*\))\s*\{?\s*$")


def _shell_add_only(rel: str, base_t: str, head_t: str) -> list:
    """Shell: lines may be added at the end of the file only, as new functions (with names the file does
    not have yet), blank lines or comments. Nothing is inserted between existing lines (top-level code
    and function bodies both run in order), and nothing is appended that runs at the end."""
    import difflib
    bl, hl = base_t.splitlines(), head_t.splitlines()
    sm = difflib.SequenceMatcher(a=bl, b=hl, autojunk=False)
    appended: list = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        if tag != "insert" or i1 < len(bl):
            if all(not x.strip() for x in hl[j1:j2]) and tag == "insert":
                continue                         # a blank line between existing lines changes nothing
            return [f"{rel}: lines inserted or changed at line {j1 + 1}, between existing lines; an add-only change "
                    "to a shell script adds new functions at the end of the file only"]
        appended = hl[j1:j2]
    existing = {(m.group(1) or m.group(2)) for m in map(_SH_FUNC_STRICT.match, bl) if m}
    inside, want_brace = False, False
    for k, line in enumerate(appended):
        s = line.strip()
        if inside:
            if re.match(r"^\}\s*(?:#.*)?$", line):
                inside = False
            continue
        if want_brace:
            if s == "{":
                inside, want_brace = True, False
                continue
            return [f"{rel}: an appended function header is not followed by its body"]
        if not s or s.startswith("#"):
            continue
        m = _SH_FUNC_STRICT.match(line)
        if not m:
            return [f"{rel}: appended code that runs at the end of the script ({s[:60]!r}); an add-only change "
                    "appends new functions only"]
        name = m.group(1) or m.group(2)
        if name in existing:
            return [f"{rel}: the appended function {name} has the name of an existing one (it would replace it)"]
        existing.add(name)
        if s.endswith("{"):
            inside = True
        else:
            want_brace = True
    if inside or want_brace:
        return [f"{rel}: an appended function is not closed by a '}}' line"]
    return []


def _is_shell(rel: str, text: str) -> bool:
    name = rel.rsplit("/", 1)[-1].lower()
    if name.endswith(_SHELL_EXT):
        return True
    first = (text or "").split("\n", 1)[0]
    return "." not in name and first.startswith("#!") and bool(re.search(r"\b(?:ba|z|da|k)?sh\b", first))


def is_code_file(rel: str, text: str | None) -> bool:
    """Python, shell or another code extension, or any file with a `#!` first line (harness/bin/install-callers
    is Python with no extension; recheck of #325, S2)."""
    name = rel.rsplit("/", 1)[-1].lower()
    return name.endswith((".py",) + _SHELL_EXT + _CODE_EXT_END_ONLY) or (text or "").startswith("#!")


def _is_python(rel: str, text: str | None) -> bool:
    first = (text or "").split("\n", 1)[0]
    return rel.lower().endswith(".py") or (first.startswith("#!") and "python" in first)


# Recheck of #325 (M2, S1): where a new-gate task may add a Python file. Anywhere else on a Python path a
# new file can run by itself (a module named after one of the standard library shadows it, PYTHONPATH
# comes first). The core Checkov custom-checks folder is not a home: a new file there is a core check, refused by
# core_addition_problems (4.0.0-beta.7); a new check starts in harness/beta/rules/checkov/, whose shape is fixed
# because Checkov imports those files at start. An existing core check file keeps the same shape rule.
NEW_GATE_PY_HOMES = ("harness/lib/harnesslib/", "harness/beta/lib/betachecks/", "harness/beta/rules/checkov/")
_CHECKOV_DIR = ("harness/github/pr-gate/pr-07-checkov/custom-checks/", "harness/beta/rules/checkov/")
_CHECKOV_IMPORTS = re.compile(r"^(?:__future__|typing|re|checkov\.(?:\w+\.)*base_\w*check|checkov\.common\.models\.enums)$")


def _plain_value(node, imported: set) -> bool:
    """A constant, a tuple or list of them, or a name imported at the top (CheckCategories.X)."""
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.Tuple, ast.List)):
        return all(_plain_value(x, imported) for x in node.elts)
    if isinstance(node, ast.Attribute):
        return _plain_value(node.value, imported) if not isinstance(node.value, ast.Name) else node.value.id in imported
    return isinstance(node, ast.Name) and node.id in imported


def _checkov_shape_problems(rel: str, tree) -> list:
    """A Checkov custom check file runs at import: imports of the check base classes and enums only, one
    class of plain methods whose __init__ is one super().__init__(...) of plain values, and `check = X()`.
    Nothing else runs when Checkov loads the folder."""
    body = list(tree.body)
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
        body = body[1:]
    imported: set = set()
    classes, made, out = [], [], []
    for node in body:
        if isinstance(node, ast.ImportFrom) and node.level == 0 and _CHECKOV_IMPORTS.match(node.module or ""):
            imported |= {a.asname or a.name for a in node.names}
        elif isinstance(node, ast.Import) and all(_CHECKOV_IMPORTS.match(a.name) for a in node.names):
            imported |= {(a.asname or a.name).split(".")[0] for a in node.names}
        elif isinstance(node, ast.ClassDef):
            classes.append(node)
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) \
                and node.targets[0].id == "check" and isinstance(node.value, ast.Call) \
                and isinstance(node.value.func, ast.Name) and not node.value.args and not node.value.keywords:
            made.append(node.value.func.id)
        else:
            out.append(f"line {node.lineno}: a {type(node).__name__} at the top of a Checkov check file (only imports of "
                       "the check base classes and enums, one class and `check = X()`)")
    if len(classes) != 1 or made != [classes[0].name]:
        out.append("a Checkov check file holds exactly one class and `check = <that class>()` at the end")
    for c in classes:
        if c.decorator_list or c.keywords or not all(isinstance(b, ast.Name) and b.id in imported for b in c.bases):
            out.append(f"class {c.name}: no decorators or metaclass, and a base imported from checkov")
        for item in c.body:
            if isinstance(item, ast.Expr) and isinstance(item.value, ast.Constant):
                continue
            if not isinstance(item, ast.FunctionDef) or item.decorator_list or not all(
                    isinstance(d, ast.Constant) for d in item.args.defaults + [x for x in item.args.kw_defaults if x]):
                out.append(f"class {c.name}, line {item.lineno}: only plain methods (no decorators, constant defaults)")
                continue
            if item.name == "__init__":
                stmts = [x for x in item.body if not (isinstance(x, ast.Expr) and isinstance(x.value, ast.Constant))]
                call = stmts[0].value if len(stmts) == 1 and isinstance(stmts[0], ast.Expr) else None
                ok = (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr == "__init__"
                      and isinstance(call.func.value, ast.Call) and isinstance(call.func.value.func, ast.Name)
                      and call.func.value.func.id == "super" and not call.func.value.args
                      and all(_plain_value(a, imported) for a in call.args)
                      and all(k.arg and _plain_value(k.value, imported) for k in call.keywords))
                if not ok:
                    out.append(f"class {c.name}: __init__ is one super().__init__(...) of plain values (it runs at import)")
    return out


def new_module_problems(rel: str, head_t: str | None) -> list:
    """A new Python file of a new-gate task. It goes in harness/lib/harnesslib/ (a module), harness/beta/lib/
    betachecks/ or harness/beta/rules/checkov/ (a check of a fixed shape), as a .py file (recheck of #325, M2): Python runs some
    files by itself from any folder on its path, and a module named after one of the standard library
    shadows it. A module may not reach into code it imports (review of #325): an attribute or item
    stored on an imported name, a mutating method called on one, a `global` of one, setattr/exec/
    globals/__import__ (called, named or reached through getattr, builtins, operator), code objects or
    sys.modules. This cannot be complete (an alias of an imported object is not followed): the AI review
    and the person who merges are the backstop."""
    if head_t is None or not _is_python(rel, head_t):
        return []
    p = agentpaths.norm(rel) or ""
    if not p.startswith(NEW_GATE_PY_HOMES) or not p.endswith(".py"):
        return [f"{rel}: a new Python file goes only in harness/lib/harnesslib/, "
                "harness/beta/lib/betachecks/ or harness/beta/rules/checkov/, as .py (Python runs some files by itself "
                "from any folder on its path, and a module named after one of the standard library replaces it)"]
    try:
        tree = ast.parse(head_t)
    except (SyntaxError, ValueError) as exc:
        return [f"{rel}: does not parse ({getattr(exc, 'msg', None) or type(exc).__name__})"]
    imported: set = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            imported |= {(a.asname or a.name).split(".")[0] for a in n.names}
    imported |= {"set", "dict", "list", "frozenset", "object", "type", "builtins"}
    out = sorted(set(_reach_problems(tree, imported)))
    if p.startswith(_CHECKOV_DIR):
        out += _checkov_shape_problems(rel, tree)
    return [f"{rel}: {x}" for x in out[:3]]


def add_only_code_problem(rel: str, base_t: str | None, head_t: str | None) -> list:
    """Why an add-only change (new-gate, repo-config) to an existing code file changes existing
    behaviour ([] when it does not; FR12-2). Python: compared as syntax trees, every existing top-level
    statement (a whole function or class with its body) unchanged and in order, and the added
    statements new defs, classes, imports or assignments to new names that touch no existing name.
    Shell: new functions at the end only. Other code: added lines at the end only. Data files (YAML,
    JSON, ...) have their own rules (yaml_problem)."""
    if base_t is None or head_t is None or base_t == head_t:
        return []
    name = rel.rsplit("/", 1)[-1].lower()
    if _is_python(rel, base_t):
        return _python_add_only(rel, base_t, head_t)
    if _is_shell(rel, base_t):
        return _shell_add_only(rel, base_t, head_t)
    if name.endswith(_CODE_EXT_END_ONLY) or base_t.startswith("#!"):
        b = base_t.rstrip("\n")
        if not head_t.startswith(b):
            return [f"{rel}: lines added between existing lines; an add-only change to this file adds at the end only"]
    return []


# 4.0.0-beta.7 (the beta group, PR C; plan J1, J2, J5). What an agent builds is a beta check: new files under
# harness/beta/ only, in this layout. A beta check never blocks; a person graduates it to core (moving its
# files), never an agent. The rules hold for every agent category (a harness-fix whose plan names the folder
# too), on top of the category's own path rules.
BETA_ROOT = weaken.BETA_ROOT
# Every file but the fragment belongs to one check, named in its path, whose fragment the same change adds (the
# beta run gives each check only its own files, so a new file can never change what an existing check reports):
# the module is lib/betachecks/<id in lower case, - as _>.py (one file), rules are rules/<runner>/<ID>/<file>,
# plants and tests plants/<ID>/... and tests/<ID>/....
BETA_LAYOUT = (
    ("lib/betachecks/", re.compile(r"^([a-z0-9_]+)\.py$"), "module"),
    ("rules/semgrep/", re.compile(r"^([^/]+)/[^/]+\.ya?ml$"), "semgrep"),
    ("rules/checkov/", re.compile(r"^([^/]+)/[^/]+\.py$"), "checkov"),
    ("plants/", re.compile(r"^([^/]+)/.+$"), ""),
    ("tests/", re.compile(r"^([^/]+)/.+$"), ""),
)
BETA_FRAGMENT_SUB = "checks.d/"
_BETA_FRAGMENT_NAME = re.compile(r"^[^/]+\.yml$")


def beta_module_name(check_id: str) -> str:
    """The module file stem of a module check (betarun.module_name)."""
    return str(check_id).lower().replace("-", "_")


def new_beta_checks(changed, base_root, head_root) -> dict:
    """check id -> runner of every beta fragment this change adds (file name stem; '' when the runner is unreadable)."""
    out: dict = {}
    for rel in sorted({str(c) for c in changed}):
        if not str(rel).startswith(BETA_ROOT + BETA_FRAGMENT_SUB) or not weaken.is_beta_fragment(rel):
            continue
        if _exists(base_root, rel) or not _exists(head_root, rel):
            continue
        try:
            doc = weaken.strict_load(_read(head_root, rel) or "")
        except yaml.YAMLError:
            doc = None
        out[str(rel).rsplit("/", 1)[-1][:-4]] = str(doc.get("runner") or "") if isinstance(doc, dict) else ""
    return out


def _beta_layout_problem(rel: str, new_checks: dict) -> str:
    """'' when rel (exact case, under harness/beta/) is a fragment or a file of a check this change adds."""
    if not str(rel).startswith(BETA_ROOT):
        return "the beta folder is harness/beta/, in lower case"
    sub = str(rel)[len(BETA_ROOT):]
    if sub.startswith(BETA_FRAGMENT_SUB):
        return "" if _BETA_FRAGMENT_NAME.match(sub[len(BETA_FRAGMENT_SUB):]) else "not a beta check file"
    for d, pat, runner in BETA_LAYOUT:
        m = pat.match(sub[len(d):]) if sub.startswith(d) else None
        if not m:
            continue
        key = m.group(1)
        if runner == "module":
            owner = next((cid for cid, r in new_checks.items() if beta_module_name(cid) == key and r == "module"), None)
            return "" if owner else (f"{d}{key}.py is the module of a module check this change adds "
                                     f"(harness/beta/checks.d/<ID>.yml with runner: module, file <id in lower case, - as _>.py)")
        if key not in new_checks:
            return f"{d}{key}/ belongs to a beta check this change adds (harness/beta/checks.d/{key}.yml)"
        if runner and new_checks[key] != runner:
            return f"{d}{key}/ holds rules of a check with runner: {runner}"
        return ""
    return "not a beta check file"
# The keys a beta fragment never carries (policy.BETA_REFUSED_KEYS) and the runners it may name (BETA_RUNNERS):
# copies, as weaken's id rule is (test_400_b7c_agent_route checks they agree).
BETA_REFUSED_KEYS = ("warn_until", "job", "requires", "events", "optional", "page_on_fail", "planned", "turn_on")
BETA_RUNNERS = ("module", "semgrep", "checkov")


def is_beta_path(rel: str) -> bool:
    return (agentpaths.norm(rel) or "").startswith(BETA_ROOT)


def beta_path_problems(rel: str, base_t: str | None, head_t: str | None, existed: bool | None = None,
                       created=None, new_checks: dict | None = None) -> list:
    """[(reason, detail)] for an agent change under harness/beta/ ([] for any other path): new files only,
    in the J1 layout, and a fragment that is a beta check (stage: beta, mode: full, no warn_until, named after
    an id of the right shape). Changing or removing a beta file, and so graduating one, is a person's change."""
    p = agentpaths.norm(rel) or ""
    if not p.startswith(BETA_ROOT):
        return []
    if (base_t is not None) if existed is None else existed:
        what = "removes" if head_t is None else "changes"
        return [("outside_category", f"{rel}: an agent {what} an existing beta file; an agent adds new beta files only, "
                                     "and a person changes, removes or graduates a beta check")]
    why = _beta_layout_problem(rel, new_checks if new_checks is not None else {})
    if why:
        return [("outside_category", f"{rel}: {why}. A beta check is harness/beta/checks.d/<ID>.yml, with its module "
                                     "harness/beta/lib/betachecks/<id>.py or its rules in harness/beta/rules/<runner>/<ID>/, "
                                     "and its plants/<ID>/ and tests/<ID>/, all added together")]
    if head_t is None or not weaken.is_beta_fragment(rel):
        return []
    try:
        doc = weaken.strict_load(head_t)
    except yaml.YAMLError as exc:
        return [("outside_category", f"{rel}: not readable by the strict YAML reader ({_yaml_why(exc)})")]
    if not isinstance(doc, dict):
        return [("outside_category", f"{rel}: a beta check file is one mapping")]
    out = []
    cid = doc.get("id")
    why = weaken.id_problem(cid)
    name = str(rel).rsplit("/", 1)[-1]
    if why:
        out.append(("outside_category", f"{rel}: {why}"))
    elif name != f"{cid}.yml":
        out.append(("outside_category", f"{rel}: the file is named after its id ({cid}.yml)"))
    if doc.get("stage") != "beta":
        out.append(("outside_category", f"{rel}: an agent's check is `stage: beta` (stage {doc.get('stage')!r}); a person "
                                        "graduates a check to core"))
    if doc.get("mode") != "full":
        out.append(("outside_category", f"{rel}: an agent's check is `mode: full` (mode {doc.get('mode')!r}); a beta "
                                        "check never runs in the light gate"))
    for k in BETA_REFUSED_KEYS:
        if k in doc:
            why = ("a beta check never blocks, so it has no warn window; a person sets one when graduating it"
                   if k == "warn_until" else "a beta check runs in the beta run only, never in a gate workflow")
            out.append(("outside_category", f"{rel}: {k} on a beta check ({why})"))
    if doc.get("runner") not in BETA_RUNNERS:
        out.append(("outside_category", f"{rel}: runner is one of {', '.join(BETA_RUNNERS)}"))
    # added: the day the agent writes the file. Never ahead, and in HX-BOTPR never before the day before the pull
    # request was opened: a check's age (graduation window, "ready for a decision") counts from it.
    # The push guard has no creation date, so a later attempt keeps its first day.
    from datetime import date, datetime, timedelta, timezone
    added = doc.get("added")
    tomorrow = datetime.now(timezone.utc).date() + timedelta(days=1)
    if not isinstance(added, date) or isinstance(added, datetime):
        out.append(("outside_category", f"{rel}: added is the day the check is written, as YYYY-MM-DD"))
    elif added > tomorrow:
        out.append(("outside_category", f"{rel}: added {added.isoformat()} is in the future; write the day the check "
                                        "is written"))
    elif created is not None and added < created - timedelta(days=1):
        out.append(("outside_category", f"{rel}: added {added.isoformat()} is before this pull request was opened "
                                        f"({created.isoformat()}); write the day the check is written"))
    return out


NEW_CHECK_IS_BETA = ("an agent's new check or rule is a beta check: new files under harness/beta/ (checks.d/<ID>.yml "
                     "with its module or rules, plants and tests); a person graduates it to core")


def core_addition_problems(changed, base_root, head_root) -> list:
    """[(reason, detail)] for an agent change that adds to core what is now a beta check's (4.0.0-beta.7, PR D; the
    D14 route is retired): a new check entry in harness/config/checks.yml, a new Semgrep rule id in a core rule
    file, a new custom Checkov check id, or an addition to a licence list (no window exists for one: a person's
    change). Any category. Beta paths are beta_path_problems' business; a changed or removed existing rule is the
    weaken rules'. A rule file the base has is compared base to head (only ids it does not have count)."""
    from . import graduate
    out = []
    for rel in sorted({str(c) for c in changed}):
        if is_beta_path(rel):
            continue
        p = agentpaths.norm(rel) or ""
        base_t, head_t = _read(base_root, rel), _read(head_root, rel)
        if head_t is None:
            continue
        before = len(out)
        if p == RETIRED_REGISTRY:
            # The D14 registry is retired: the file is a configuration error in every verdict, and what it used to
            # grant (a warn window, a scan hold) is a person's (rules.d, checks.d, scan-holds.yml).
            out.append(("check_weakened", f"{rel}: the retired agent-added.yml (4.0.0-beta.7); a warn window or a scan "
                                          "hold is a person's change"))
        elif p == weaken.REGISTRY_FILE:
            try:
                base = weaken._checks(weaken.strict_load(base_t)) if base_t is not None else {}   # noqa: SLF001
                head = weaken._checks(weaken.strict_load(head_t))   # noqa: SLF001
            except yaml.YAMLError:
                continue     # yaml_problem and weaken report an unreadable file
            for cid in sorted(set(head) - set(base)):
                out.append(("outside_category", f"{rel}: new check {cid[:60]}: {NEW_CHECK_IS_BETA}"))
        elif weaken._is_rule_file(rel):   # noqa: SLF001 - same package
            for r in sorted(set(graduate.semgrep_rule_ids(head_t)) - set(graduate.semgrep_rule_ids(base_t))):
                out.append(("outside_category", f"{rel}: new rule {r[:80]}: {NEW_CHECK_IS_BETA}"))
        elif p.startswith(CHECKOV_CUSTOM_NORM) and p.endswith(".py"):
            head_ids, bad = graduate.checkov_check_ids(head_t)
            out += [("outside_category", f"{rel}: {b}") for b in bad]
            for r in sorted(set(head_ids) - set(graduate.checkov_check_ids(base_t)[0])):
                out.append(("outside_category", f"{rel}: new custom check {r[:80]}: {NEW_CHECK_IS_BETA}"))
            if base_t is not None and len(out) == before and _class_names(head_t) - _class_names(base_t):
                out.append(("outside_category", f"{rel}: a new class in a custom Checkov check file: {NEW_CHECK_IS_BETA}"))
        if base_t is None and len(out) == before and (_CORE_RULE_FOLDER.match(p) or p.startswith(CHECKOV_CUSTOM_NORM)):
            # Whatever its content: an id that cannot be read (a positional id, a YAML or JSON policy, a second
            # document) is still something the scanner may load.
            out.append(("outside_category", f"{rel}: a new file in a core rules folder: {NEW_CHECK_IS_BETA}"))
        if p.rsplit("/", 1)[-1] in ("licences.yml", "licenses.yml") and weaken._added_lines(base_t, head_t):   # noqa: SLF001
            out.append(("outside_category", f"{rel}: an addition to a licence list has no warn window; a person's change"))
    return list(dict.fromkeys(out))


# The custom Checkov checks folder, as agentpaths.norm writes a path (lower case).
CHECKOV_CUSTOM_NORM = "harness/github/pr-gate/pr-07-checkov/custom-checks/"
_CORE_RULE_FOLDER = re.compile(r"^harness/github/pr-gate/[^/]+/rules/")
RETIRED_REGISTRY = "harness/config/agent-added.yml"


def _class_names(text: str | None) -> set:
    try:
        return {n.name for n in ast.walk(ast.parse(text or "")) if isinstance(n, ast.ClassDef)}
    except (SyntaxError, ValueError):
        return set()


def _pytest_block(text: str) -> str:
    """The pytest sections of a settings file, for comparing base and head."""
    out, keep = [], False
    for line in (text or "").splitlines():
        if re.match(r"^\s*\[", line):
            keep = bool(_PYTEST_SECTION.match(line))
        if keep:
            out.append(line.strip())
    return "\n".join(out)


def _core(changed, base_root, head_root, category: str, harness_repo: bool, go_ahead: bool,
          editable_workflow_kinds: tuple, plan_paths, tree_root=None, ref_root=None, created=None,
          own_beta: dict | None = None) -> list:
    """[(reason, detail)] for the path, category and weakening rules (no go-ahead or task rules).
    tree_root: the full checkout at the base when base_root and head_root hold only the changed files
    (the project files a new test file sits in are read from it). ref_root: a tree with the workflows of
    the default branch commit the task started from (the pins an added step may use, SEC5-2); without
    it, tree_root, then base_root."""
    from .selfimprove import model
    fails: list = []
    in_category = []
    cat = str(category or "")
    # missing-test, and the strictest set for a task with no provable category, add new files only
    new_files_only = {"missing-test", ""} | ({cat} - {c.value for c in model.Category})
    for rel in sorted({str(c) for c in changed}):
        hp = Path(head_root) / rel
        if agentpaths.norm(rel) is None:
            fails.append(("protected_path", f"{rel}: not a plain repo path"))
            continue
        if hp.is_symlink() or (hp.exists() and not hp.is_file()):
            fails.append(("protected_path", f"{rel}: a symlink, submodule or folder"))
            continue
        base_t, head_t = _read(base_root, rel), _read(head_root, rel)
        why = python_autoload_problem(rel)
        if why:
            fails.append(("protected_path", why))
            continue
        lock = agentpaths.locked_by(rel, harness_repo=bool(harness_repo))
        if lock:
            if agentpaths.is_workflow(rel):
                why = workflow_edit_problems(base_t, head_t, rel, go_ahead, harness_repo, editable_workflow_kinds, cat,
                                             plan_paths=plan_paths, ref_root=ref_root or tree_root or base_root,
                                             head_executable=hp.is_file() and bool(hp.stat().st_mode & 0o111))
                if not why:
                    continue          # the narrow exception: allowed, and checked for weakening below
                fails.append(("protected_path", f"{rel}: {'; '.join(why[:3])}"))
            else:
                fails.append(("protected_path", f"{rel}: agent-locked ({lock})"))
            continue
        why = pytest_implicit_problem(rel, base_t, head_t)
        if why:
            fails.append(("protected_path", why))
            continue
        why = excluded_manifest_problem(rel, base_t, head_t, harness_repo)
        if why:
            fails.append(("protected_path", why))
            continue
        if (agentpaths.norm(rel) or "") == agentpaths.POLICY_FILE:
            try:
                if weaken.policy_constants(base_t) != weaken.policy_constants(head_t):
                    fails.append(("protected_path", f"{rel}: the lock table changed"))
                    continue
            except weaken._Unreadable as exc:   # noqa: SLF001 - same package
                fails.append(("protected_path", f"{rel}: {exc}"))
                continue
        in_category.append((rel, base_t, head_t))
    # own_beta: the beta checks this task's earlier attempts added (push guard), so a later attempt may add to them.
    new_beta = dict(own_beta or {}, **new_beta_checks([r for r, _, _ in in_category], base_root, head_root))
    for rel, base_t, head_t in in_category:
        added = not _exists(base_root, rel)
        deleted = not _exists(head_root, rel)
        if cat in {c.value for c in model.HARNESS_REPO_ONLY} and not harness_repo:
            fails.append(("outside_category", f"{rel}: {cat} changes the harness repo only"))
        elif not agentpaths.allowed(cat, rel, harness_repo=harness_repo, go_ahead=go_ahead, plan_paths=plan_paths):
            fails.append(("outside_category", f"{rel}: not allowed for {cat or 'a task with no provable category'}"))
        elif cat in new_files_only and not added:
            fails.append(("outside_category", f"{rel}: {cat or 'a task with no provable category'} may add new files only"))
        elif cat in new_files_only and test_project_problem(rel, [r for r in (head_root, tree_root, base_root) if r]):
            fails.append(("outside_category", test_project_problem(rel, [r for r in (head_root, tree_root, base_root) if r])))
        elif cat == "repo-config" and (deleted or weaken._removed_lines(base_t, head_t)):   # noqa: SLF001
            fails.append(("outside_category", f"{rel}: repo-config may only add to this file"))
        elif cat == "new-gate" and not added and not _doc_or_test(rel) and (deleted or weaken._removed_lines(base_t, head_t)):  # noqa: SLF001
            fails.append(("outside_category", f"{rel}: new-gate may only add to an existing harness file (existing checks keep their behaviour)"))
        elif cat == "new-gate" and not added and not deleted and not _doc_or_test(rel) and is_code_file(rel, base_t) \
                and base_t != head_t:
            # Review of #325: no rule over added code can prove an existing check keeps its behaviour (an
            # alias, an unbound method or a module imported under another name reaches any object). A
            # new-gate task never changes an existing harness code file; it adds new files and entries in
            # the declared extension points (EXTENSION_POINTS).
            fails.append(("check_weakened", f"{rel}: new-gate never changes an existing harness code file; new code goes "
                                            "in a new module, and a new check, rule or job in an extension point ("
                                            + ", ".join(EXTENSION_POINTS) + ")"))
        elif cat == "new-gate" and not added and not deleted and not _doc_or_test(rel) and is_extension_point(rel):
            # Recheck of #325 (M1): new entries only; an existing entry stays exactly as it is.
            fails += [("check_weakened", why) for why in extension_point_problem(rel, base_t, head_t)]
        elif cat == "new-gate" and not added and not deleted and not _doc_or_test(rel) and base_t != head_t:
            fails.append(("check_weakened", f"{rel}: new-gate never changes an existing harness file other than an "
                                            "extension point (" + ", ".join(EXTENSION_POINTS) + "); anything else it "
                                            "adds is a new file"))
        elif cat == "repo-config" and not added and not _doc_or_test(rel):
            # an existing function or statement changed: an existing check's behaviour (FR12-2)
            fails += [("check_weakened", why) for why in add_only_code_problem(rel, base_t, head_t)]
        if cat == "new-gate" and added and harness_repo and not _doc_or_test(rel):
            fails += [("check_weakened", why) for why in new_module_problems(rel, head_t)]
        # 4.0.0-beta.7: the beta folder, for every category
        fails += beta_path_problems(rel, base_t, head_t, existed=not added, created=created, new_checks=new_beta)
        why = run_control_problem(rel, base_t, head_t, all_categories=cat not in new_files_only)
        if why:
            fails.append(("check_weakened", why))
        why = run_hook_problem(rel, base_t, head_t, harness_repo)
        if why:
            fails.append(("check_weakened", why))
        for why in requirements_problem(rel, base_t, head_t, cat):
            fails.append(("outside_category", why))
        fails += yaml_problem(rel, base_t, head_t, add_only=(
            not added and not deleted and not _doc_or_test(rel) and cat == "repo-config"))
    for w in weaken.detect(Path(base_root), Path(head_root), list(changed)):
        fails.append(("check_weakened", str(w)))
    if harness_repo:
        # 4.0.0-beta.7 (PR D): the D14 route is retired. A new check or rule in core is refused; it is a beta check.
        fails += core_addition_problems(changed, base_root, head_root)
    return fails


def _created(value: str):
    """The date of an ISO time (the pull request's created_at), or None."""
    from datetime import datetime
    try:
        return datetime.fromisoformat(str(value or "").replace("Z", "+00:00")).date() if value else None
    except ValueError:
        return None


def _doc_or_test(rel: str) -> bool:
    p = agentpaths.norm(rel) or ""
    return agentpaths.is_test_path(rel) or p.startswith("harness/docs/") or p.endswith((".md", ".txt"))


def _verdict(fails: list) -> Verdict:
    from .selfimprove import model
    if not fails:
        return Verdict(True, "", [])
    order = {r: i for i, r in enumerate(model.BOTPR_REASONS)}
    fails = sorted(fails, key=lambda f: order[f[0]])
    details = [f"{r}: {d}" for r, d in fails]
    if len(details) > MAX_DETAILS:
        details = details[:MAX_DETAILS] + [f"... and {len(details) - MAX_DETAILS} more"]
    return Verdict(False, fails[0][0], details)


def judge(facts: PrFacts, base_root, head_root, harness_repo: bool, editable_workflow_kinds: tuple = ()) -> Verdict:
    """The verdict for an agent pull request. base_root and head_root hold at least the changed files
    as they are at the base commit and at the head (a file missing from a root was added or deleted)."""
    category = facts.category if facts.task_issue is not None else ""
    fails = _core(facts.changed_files, base_root, head_root, category, harness_repo, bool(facts.go_ahead),
                  editable_workflow_kinds, facts.allowed_paths, created=_created(facts.created_at))
    if facts.task_issue is None:
        fails.append(("no_task", "no harness task issue matches this pull request"))
    elif not (facts.go_ahead or facts.started_by_policy):
        fails.append(("no_go_ahead", f"issue #{facts.task_issue}: not started by the start policy and no valid go-ahead"))
    return _verdict(fails)


# ---------------------------------------------------------------- the patch guard (engine runner)

def _git_env(ceiling: Path) -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_CEILING_DIRECTORIES"] = str(ceiling)
    return env


def _patch_modes(raw: bytes) -> list:
    """Problems with file modes in a patch: symlinks, submodules and mode changes are refused."""
    out = []
    for line in raw.splitlines():
        m = re.match(rb"^(new file mode|deleted file mode|new mode|old mode) (\d+)", line)
        if m:
            kind, mode = m.group(1).decode(), m.group(2).decode()
            if kind in ("new mode", "old mode"):
                out.append(f"a mode change ({mode})")
            elif mode not in ("100644", "100755"):
                out.append(f"a file of mode {mode} (symlink or submodule)")
        m = re.match(rb"^index [0-9a-f]+\.\.[0-9a-f]+ (\d+)$", line)
        if m and m.group(1) not in (b"100644", b"100755"):
            out.append(f"a file of mode {m.group(1).decode()} (symlink or submodule)")
    return sorted(set(out))


def guard_patch(repo_root, patch_path, category: str, harness_repo: bool, go_ahead: bool,
                editable_workflow_kinds: tuple = (), plan_paths=(), task_added=(), ref_root=None) -> Verdict:
    """The same rules on a patch before it is pushed (engine runner, group A2). The patch is applied
    to a copy of the changed files, never to repo_root. A patch that cannot be read or applied is
    refused (reason protected_path, detail "patch not applied: ..."): nothing about it can be proven.
    task_added: the files this task's own earlier attempts added on its branch since the default branch
    commit the task started from (SI-10). They are judged as new files, as HX-BOTPR judges them against
    the pull request's base: attempt 2 may edit the test file attempt 1 added. A file a person's or any
    other commit on the branch touched is never in it (the push job leaves it out).
    ref_root: a tree holding .github/workflows of the default branch commit the task started from (the
    pins and workflow names an added workflow step may use, SEC5-2). Without it the checkout is used,
    which is only right for a first attempt (the checkout is then that commit): with task_added set (a
    later attempt, whose checkout is the task branch) a patch that changes a workflow is refused."""
    repo_root = Path(repo_root)
    own = {str(x) for x in (task_added or ())}
    try:
        raw = Path(patch_path).read_bytes()
    except OSError as exc:
        return Verdict(False, "protected_path", [f"protected_path: patch not applied: {type(exc).__name__}"])
    if not raw.strip():
        return Verdict(False, "protected_path", ["protected_path: patch not applied: the patch is empty"])
    work = Path(tempfile.mkdtemp(prefix="botpr-"))
    try:
        env = _git_env(work)
        p = subprocess.run(["git", "apply", "--numstat", "-z", str(Path(patch_path).resolve())], cwd=str(work),
                           capture_output=True, env=env, check=False)
        if p.returncode != 0:
            return Verdict(False, "protected_path", [f"protected_path: patch not applied: {p.stderr.decode(errors='replace')[:200]}"])
        changed = []
        fields = p.stdout.split(b"\0")
        i = 0
        while i < len(fields):
            f = fields[i]
            if not f:
                i += 1
                continue
            parts = f.split(b"\t", 2)
            if len(parts) == 3 and parts[2] == b"":          # a rename or copy: the two paths follow
                changed += [fields[i + 1].decode("utf-8", "replace"), fields[i + 2].decode("utf-8", "replace")]
                i += 3
                continue
            if len(parts) == 3:
                changed.append(parts[2].decode("utf-8", "replace"))
            i += 1
        modes = _patch_modes(raw)
        if modes:
            return Verdict(False, "protected_path", [f"protected_path: {m}" for m in modes])
        if not changed:
            return Verdict(False, "protected_path", ["protected_path: patch not applied: it changes no file"])
        if ref_root is None and own and any(agentpaths.is_workflow(c) for c in changed):
            return Verdict(False, "protected_path", ["protected_path: a later attempt changes a workflow, and the "
                                                     "default branch commit's workflows were not given to the guard"])
        base, head = work / "base", work / "head"
        base.mkdir()
        head.mkdir()
        bad = []
        for rel in changed:
            if agentpaths.norm(rel) is None:
                bad.append(f"protected_path: {rel}: not a plain repo path")
                continue
            src = repo_root / rel
            if src.is_symlink() or (src.exists() and not src.is_file()):
                bad.append(f"protected_path: {rel}: a symlink, submodule or folder in the checkout")
                continue
            if src.is_file():
                for d in ((head,) if rel in own else (base, head)):     # an own file is new at the base (SI-10)
                    (d / rel).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(src, d / rel)
        if bad:
            return Verdict(False, "protected_path", bad)
        a = subprocess.run(["git", "apply", "--whitespace=nowarn", str(Path(patch_path).resolve())], cwd=str(head),
                           capture_output=True, env=env, check=False)
        if a.returncode != 0:
            return Verdict(False, "protected_path", [f"protected_path: patch not applied: {a.stderr.decode(errors='replace')[:200]}"])
        # The beta checks an earlier attempt of this task added (own files are never in the guard's base tree).
        own_beta = new_beta_checks([r for r in sorted(own) if r not in changed], base, repo_root)
        return _verdict(_core(changed, base, head, category, harness_repo, go_ahead, editable_workflow_kinds, plan_paths,
                              tree_root=repo_root, ref_root=Path(ref_root) if ref_root is not None else None,
                              own_beta=own_beta))
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------- facts from GitHub (main)


class FactsError(Exception):
    """The facts could not be read: HX-BOTPR ends ERROR, never PASS."""


PATHS_SECTION = "## Category and risk"


def plan_paths_from_body(body: str) -> list:
    """The globs a task issue's "May change:" line names, in backticks: only the line in the
    harness-written section "Category and risk" (the detector's paths, or a person's edit of that
    line) counts. A "May change:" line anywhere else, such as in the AI plan's proposal or in quoted
    evidence, never widens what a task may touch (the plan cannot write its own scope). The section
    is known by structure, not by its heading text (FX-R1a, SI-3): the heading must be followed by
    the harness's scope marker (names.MARK_SCOPE), an HTML comment that AI text can never hold (its
    HTML is defused when it is published). Headings in AI text are flattened too, and a fenced block
    is skipped."""
    from .selfimprove import names
    if (body or "").count(names.MARK_SCOPE) != 1:
        return []          # no marked section, or more than one: no scope at all (fail closed)
    out: list = []
    inside, pending, fence = False, False, ""
    for line in (body or "").split("\n"):
        m = re.match(r"^[ \t]*(`{3,}|~{3,})", line)      # the fence rule of issues.ai_text (SIGATE2-7)
        if m:
            if not fence:
                fence = m.group(1)[0] * 3
            elif line.strip().startswith(fence):
                fence = ""
            continue
        if fence:
            continue
        if line.startswith("## "):
            inside, pending = False, line.strip() == PATHS_SECTION
            continue
        if pending:
            if not line.strip():
                continue
            inside, pending = line.strip() == names.MARK_SCOPE, False
            continue
        if line.strip() == "---":
            inside = False
            continue
        p = _PLAN_PATHS.match(line) if inside else None
        if p:
            out += re.findall(r"`([^`\s]+)`", p.group(1))
    return out


def _on_default_branch(gh, repo: str, default: str, base_ref: str, sha: str) -> bool:
    """True only when the API proves the commit is reachable from the default branch (and the pull
    request does not target it). Unknown counts as not (the commit is then counted: fail closed)."""
    if not default or base_ref == default or not re.fullmatch(r"[0-9a-f]{40}", sha):
        return False
    try:
        cmp_ = gh.request("GET", f"/repos/{repo}/compare/{default}...{sha}") or {}
    except Exception:  # noqa: BLE001 - not readable: counted
        return False
    return str(cmp_.get("status") or "") in ("behind", "identical")


def task_from_pr(head_ref: str, body: str) -> tuple:
    """(issue number or None, note). From the reserved branch harness-si/<n>-... or the body
    (ghfacts.pr_task_claim: the marker on the first line, or on a copilot/ branch one closing keyword,
    which is what the cloud agent writes; SI-7); both present and different: None. gather then checks
    who wrote it and, for copilot/, that the issue is assigned to the author."""
    from .selfimprove import ghfacts
    b = _TASK_BRANCH.match(str(head_ref or ""))
    nb, nm = (int(b.group(1)) if b else None), ghfacts.pr_task_claim(head_ref, body)
    if nb is not None and nm is not None and nb != nm:
        return None, f"the branch names issue #{nb} and the body names #{nm}"
    n = nb if nb is not None else nm
    return n, ("" if n is not None else "the branch and the body name no task issue")


def gather(gh, repo: str, event: dict, changed: list, settings, agent_logins=()) -> PrFacts:
    """PrFacts from the pull_request event payload and the API (read only)."""
    from .selfimprove import gh as ghmod
    from .selfimprove import goahead, model, names
    pr = event.get("pull_request") if isinstance(event, dict) else None
    if not isinstance(pr, dict) or not isinstance(pr.get("number"), int):
        raise FactsError("the event has no pull_request")
    user = pr.get("user") or {}
    facts = PrFacts(repo=repo, pr_number=pr["number"], author_login=str(user.get("login") or ""),
                    author_type=str(user.get("type") or ""), head_ref=str((pr.get("head") or {}).get("ref") or ""),
                    changed_files=list(changed), created_at=str(pr.get("created_at") or ""))
    if not facts.author_login or facts.author_type not in ("Bot", "User", "Organization"):
        raise FactsError("the event names no pull request author")
    from . import prclass as agentpr
    facts.agent_class, why = agentpr.classify(event, gh, list(agent_logins))
    unread = [w for w in why if w.startswith(agentpr.UNREAD_REASON)]
    if unread and not str(facts.head_ref).lower().startswith(tuple(p.lower() for p in names.RESERVED_BRANCH_PREFIXES)):
        # Not known to be an agent's, only not readable: a clear ERROR, never a verdict on part of the
        # commit list (SI-off G3, GATE-9). classify's own callers still treat it as an agent's.
        raise FactsError(unread[0][:600])
    facts.notes.append(f"judged as {'an' if facts.agent_class == 'agent' else 'a'} {facts.agent_class}'s pull request: "
                       + "; ".join(why[:3]))
    if applies(facts, list(agent_logins)):
        commits = []          # judged anyway: an agent's commit authors change nothing (GATE-9)
    else:
        # Every commit, past GitHub's 250-commit cap of pulls/{n}/commits (the paginated compare API);
        # a list that stays short is an error, never a judgement on part of it (SI-off G3, GATE-9).
        from .ghread import ApiError
        try:
            commits = agentpr.commits(gh, repo, facts.pr_number, event)
        except ApiError as exc:
            raise FactsError(f"the pull request's commits could not be read in full ({exc})") from None
    agents = _logins(agent_logins) | set(KNOWN_AGENT_LOGINS)
    default = str((event.get("repository") or {}).get("default_branch") or "")
    base_ref = str((pr.get("base") or {}).get("ref") or "")
    if commits and not default:
        try:
            default = str((gh.request("GET", f"/repos/{repo}") or {}).get("default_branch") or "")
        except Exception:  # noqa: BLE001 - not known: every commit counts
            default = ""
    for c in commits:
        logins = [str(((c or {}).get(who) or {}).get("login")) for who in ("author", "committer")
                  if ((c or {}).get(who) or {}).get("login")]
        if _logins(logins) & agents and _on_default_branch(gh, repo, default, base_ref, str((c or {}).get("sha") or "")):
            # Already on the default branch: reviewed and merged there (a branch that merges the default
            # branch in carries it). Not this pull request's agent work.
            facts.notes.append(f"commit {str(c.get('sha'))[:12]} by {', '.join(logins)} is already on {default}: not counted")
            continue
        facts.commit_authors += logins
    n, note = task_from_pr(facts.head_ref, str(pr.get("body") or ""))
    if n is None:
        facts.notes.append(note)
        return facts
    head_repo = ((pr.get("head") or {}).get("repo") or {}).get("full_name")
    if str(head_repo or "").lower() != repo.lower():
        facts.notes.append(f"the head branch is in {head_repo or 'an unknown repository'}, not in {repo}: not a task's pull request")
        return facts
    try:
        issue = gh.request("GET", f"/repos/{repo}/issues/{n}") or {}
    except ghmod.GitHubError as exc:
        if exc.status == 404:
            facts.notes.append(f"issue #{n} does not exist")
            return facts
        raise FactsError(f"issue #{n} could not be read ({exc.status})") from None
    labels = [str((x or {}).get("name") if isinstance(x, dict) else x) for x in issue.get("labels") or []]
    iuser = issue.get("user") or {}
    problems = []
    if names.LABEL_TASK not in labels:
        problems.append(f"issue #{n} has no {names.LABEL_TASK} label")
    if not names.fingerprint_from_body(str(issue.get("body") or "")):
        problems.append(f"issue #{n} is not a harness task issue (no marker)")
    from .selfimprove import ghfacts
    if (str(iuser.get("type")) != "Bot" or str(iuser.get("login") or "") not in ghfacts.writer_logins()
            or str(iuser.get("login") or "").lower() == facts.author_login.lower()):
        problems.append(f"issue #{n} was not opened by the harness")       # a writer login only (GATE-13)
    if issue.get("pull_request"):
        problems.append(f"#{n} is a pull request, not an issue")
    # A task is an agent's: a person's pull request (on a reserved branch, or naming a task in its body)
    # never borrows a task's category or go-ahead.
    probe = PrFacts(repo, facts.pr_number, facts.author_login, facts.author_type, head_ref="", commit_authors=[])
    if not applies(probe, list(agent_logins)):
        problems.append(f"the author {facts.author_login} is not an agent, so issue #{n} is not this pull request's task")
    if facts.head_ref.startswith(names.COPILOT_BRANCH_PREFIX):
        assignees = _logins(a.get("login") for a in issue.get("assignees") or [] if isinstance(a, dict))
        if facts.author_login.lower() not in assignees:
            problems.append(f"issue #{n} is not assigned to {facts.author_login}")
    if problems:
        facts.notes += problems
        return facts
    fill_task(gh, repo, n, issue, settings, facts)
    return facts


def fill_task(gh, repo: str, n: int, issue: dict, settings, facts: PrFacts) -> PrFacts:
    """The task's facts on PrFacts once the pull request is proven to be the task's: the category,
    the scope a harness-fix may change, the go-ahead and "started by the start policy". One function
    for HX-BOTPR and the cloud agent's run approval (SI-7), so the two never judge differently."""
    from .selfimprove import ghfacts, goahead, model, names
    labels = [str((x or {}).get("name") if isinstance(x, dict) else x) for x in issue.get("labels") or []]
    facts.task_issue = n
    writers = ghfacts.writer_logins()
    # The category counts only when the harness put the label on (SI-13): a person who swaps it
    # gets the strictest set, as in the controller and the push guard (ghfacts.harness_category).
    cat, harness_set = ghfacts.harness_category(ghfacts.label_events(gh, repo, n), labels, writers)
    facts.category = cat if harness_set else ""
    if not harness_set:
        facts.notes.append(f"issue #{n}: no single category label put on by the harness, so the strictest set applies")
    facts.allowed_paths = plan_paths_from_body(str(issue.get("body") or ""))
    ga = goahead.check(gh, repo, n, settings)          # NotImplementedError or an API error: ERROR, never PASS
    facts.go_ahead = bool(ga.valid)
    if facts.category:
        low = model.RISK[model.Category(facts.category)] == model.Risk.LOW
        enabled = (settings.categories.get(facts.category) or {}).get("enabled", True)
        policy_ok = settings.start == "always" or (settings.start == "low-risk" and low)
        # Started by the policy only when the harness recorded that start (SI-13), not derived from labels.
        recorded = any(r.kind == "start" and r.fields.get("by") == "policy" and not r.edited
                       for r in ghfacts.records(gh, repo, n, writers))
        # The settings must have self-improvement enabled too (GATE-13). The master switch is not read
        # here: the start record exists only because the controller ran with it on.
        facts.started_by_policy = bool(settings.enabled and enabled and policy_ok and recorded
                                       and names.LABEL_WAITING not in labels)
    return facts


def _patch_id(repo: Path, a: str, b: str) -> str:
    """git patch-id --stable of the diff a..b ("" when it cannot be computed or the diff is empty)."""
    d = subprocess.run(["git", "-C", str(repo), "diff", "--no-ext-diff", "--no-renames", "--binary", "--full-index", a, b],
                       capture_output=True, check=False)
    if d.returncode != 0 or not d.stdout.strip():
        return ""
    p = subprocess.run(["git", "-C", str(repo), "patch-id", "--stable"], input=d.stdout, capture_output=True, check=False)
    return p.stdout.decode("ascii", "replace").split(" ", 1)[0].strip() if p.returncode == 0 else ""


def rollback_of(gh, repo: str, event: dict, repo_root: Path, base: str) -> tuple:
    """((merged agent pull request n, task issue m) or None, why). A pull request is a harness rollback
    only when every fact agrees; the body marker alone (text anyone can write) proves nothing:
      - the author is a harness writer identity (ghfacts.writer_logins: the workflow token or the
        harness App) and the body's first line is outcomes.REVERT_MARK for n and m;
      - the head branch is GitHub's revert branch for n (revert-<n>-...);
      - the task issue m carries the harness's own rollback record for n naming this pull request
        (outcomes.cmd_rollback writes it after checking the label came from a person allowed to roll back);
      - pull request n is merged, and this pull request's change is exactly the inverse of n's merge
        commit (same git patch-id as the diff from the merge commit back to its first parent)."""
    from .selfimprove import gh as ghmod, ghfacts, outcomes
    pr = (event or {}).get("pull_request") or {}
    m = _REVERT_MARK.fullmatch(str(pr.get("body") or "").split("\n", 1)[0].strip())
    if not m:
        return None, ""
    n, issue = int(m.group(1)), int(m.group(2))
    user = pr.get("user") or {}
    writers = ghfacts.writer_logins()
    if str(user.get("type")) != "Bot" or str(user.get("login") or "") not in writers:
        return None, f"the revert marker is on a pull request not opened by the harness ({user.get('login', '')})"
    b = _REVERT_BRANCH.match(str((pr.get("head") or {}).get("ref") or ""))
    if not b or int(b.group(1)) != n:
        return None, f"the head branch is not GitHub's revert branch for #{n}"
    try:
        recs = outcomes.records(gh, repo, issue, writers)
        merged = gh.request("GET", f"/repos/{repo}/pulls/{n}") or {}
    except ghmod.GitHubError as exc:
        raise FactsError(f"the rollback of #{n} could not be checked ({exc.status})") from None
    if not any(k == "rollback" and f.get("pr") == str(n) and f.get("revert") == str(pr.get("number")) for k, f in recs):
        return None, f"task #{issue} has no harness rollback record for #{n} naming this pull request"
    sha = str(merged.get("merge_commit_sha") or "")
    if not merged.get("merged") or not re.fullmatch(r"[0-9a-f]{40}", sha):
        return None, f"#{n} is not a merged pull request"
    head_sha = str(((event.get("pull_request") or {}).get("head") or {}).get("sha") or "")
    mine, inverse = _patch_id(repo_root, _diff_base(repo_root, base, head_sha), "HEAD"), _patch_id(repo_root, sha, f"{sha}^1")
    if not mine or mine != inverse:
        return None, f"the change is not exactly the revert of #{n}"
    return (n, issue), ""


def _merge_first_parent(repo: Path, head_sha: str) -> str:
    """The first parent of HEAD when HEAD is GitHub's merge commit for this head ('' otherwise)."""
    p = subprocess.run(["git", "-C", str(repo), "rev-list", "--parents", "-n", "1", "HEAD"],
                       capture_output=True, text=True, check=False)
    ids = p.stdout.split()
    if p.returncode == 0 and len(ids) > 3:
        raise FactsError("HEAD is a merge of more than two commits: not a pull request merge commit")
    if (p.returncode == 0 and len(ids) == 3 and all(re.fullmatch(r"[0-9a-f]{40}", x) for x in ids)
            and re.fullmatch(r"[0-9a-f]{40}", head_sha or "") and ids[2] == head_sha):
        return ids[1]
    return ""


def _diff_base(repo: Path, base: str, head_sha: str = "") -> str:
    """The commit the pull request's change is measured from (FX-R1a, GATE-3). In a pull_request run
    HEAD is GitHub's merge commit, built on the base branch as it is now; the event's base.sha is not
    refreshed when the base branch moves, so diffing against it would count every later commit on
    the base branch as the agent's. The merge commit's first parent is the base branch's current tip.
    The first parent is trusted only when the second is the pull request's head (head_sha, from the
    event): a head that is itself a merge commit, checked out directly, is not mistaken for GitHub's.
    Otherwise, and for HEAD with one parent: the merge base of the event base and HEAD.
    No head_sha: never the first parent (SIGATE2-5: a head that is itself a merge would hide the
    agent's own side). The settings are read from the same first parent when it is used (SIGATE2-4)."""
    fp = _merge_first_parent(repo, head_sha)
    if fp:
        return fp
    mb = subprocess.run(["git", "-C", str(repo), "merge-base", base, "HEAD"], capture_output=True, text=True, check=False)
    found = mb.stdout.strip()
    if mb.returncode != 0 or not re.fullmatch(r"[0-9a-f]{40}", found):
        raise FactsError("the base of the change could not be found (the checkout needs fetch-depth: 0)")
    return found


def _diff_raw(repo: Path, base: str) -> list:
    """[(new mode, path)] from git diff --raw base..HEAD, renames as a delete and an add."""
    p = subprocess.run(["git", "-C", str(repo), "diff", "--raw", "-z", "--no-renames", "--no-ext-diff", base, "HEAD"],
                       capture_output=True, check=False)
    if p.returncode != 0:
        raise FactsError("the changed files could not be listed (the checkout needs fetch-depth: 0)")
    out, fields = [], p.stdout.split(b"\0")
    i = 0
    while i < len(fields) - 1:
        meta = fields[i].decode("ascii", "replace")
        if not meta.startswith(":"):
            i += 1
            continue
        parts = meta[1:].split()
        out.append((parts[1], fields[i + 1].decode("utf-8", "replace")))
        i += 2
    return out


def _base_workflows(repo: Path, base: str) -> list:
    """The workflow files at the base commit (the additive rule reads their pins and names)."""
    ls = subprocess.run(["git", "-C", str(repo), "ls-tree", "-z", "--name-only", base, "--", ".github/workflows/"],
                        capture_output=True, check=False)
    names = [x.decode("utf-8", "replace") for x in ls.stdout.split(b"\0") if x]
    return [n for n in names if n.count("/") == 2 and n.endswith((".yml", ".yaml"))]


def _base_tree(repo: Path, base: str, changed: list, dest: Path) -> None:
    """The changed files as they are at the base commit (only those)."""
    for rel in changed:
        if agentpaths.norm(rel) is None:
            continue
        ls = subprocess.run(["git", "-C", str(repo), "ls-tree", "-z", base, "--", rel], capture_output=True, check=False)
        entry = ls.stdout.split(b"\0")[0].decode("utf-8", "replace")
        if not entry:
            continue
        mode, kind = entry.split()[0], entry.split()[1]
        if kind != "blob" or mode == "120000":
            (dest / rel).parent.mkdir(parents=True, exist_ok=True)
            (dest / rel).mkdir(exist_ok=True)   # not a plain file at the base: never read as one
            continue
        show = subprocess.run(["git", "-C", str(repo), "show", f"{base}:{rel}"], capture_output=True, check=False)
        if show.returncode != 0:
            raise FactsError(f"{rel} could not be read at the base commit")
        (dest / rel).parent.mkdir(parents=True, exist_ok=True)
        (dest / rel).write_bytes(show.stdout)


def add_args(command: str, parser) -> None:
    parser.add_argument("--event-path", default="", help="the pull_request event (default: GITHUB_EVENT_PATH)")


def main(a) -> int:
    """`python -m harnesslib botpr --base-ref REF`: writes the HX-BOTPR result."""
    from . import paths, policy, result
    from .selfimprove import config, gh as ghmod, names
    results = Path(os.environ.get("HARNESS_RESULTS_DIR", "harness-out/results"))
    result.start(results, CHECK_ID)
    try:
        repo_root = paths.repo()
        base = str(a.base_ref or "").strip()
        if not re.fullmatch(r"[0-9a-f]{40}", base):
            raise policy.PolicyError(f"--base-ref {base[:60]!r} is not a commit id")
        event_path = (getattr(a, "event_path", "") or os.environ.get("GITHUB_EVENT_PATH", "")).strip()
        if not event_path:
            raise FactsError("no pull request event (GITHUB_EVENT_PATH)")
        try:
            event = json.loads(Path(event_path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise FactsError(f"the event could not be read ({type(exc).__name__})") from None
        repo = str(os.environ.get("GITHUB_REPOSITORY") or ((event.get("repository") or {}).get("full_name")) or "")
        if not repo:
            raise FactsError("the repository is not known (GITHUB_REPOSITORY)")
        head_sha = str(((event.get("pull_request") or {}).get("head") or {}).get("sha") or "")
        if not re.fullmatch(r"[0-9a-f]{40}", head_sha):
            raise FactsError("the event names no head commit (pull_request.head.sha)")      # SIGATE2-5
        since = _diff_base(repo_root, base, head_sha)   # the merge commit's first parent, not the stale base.sha
        # The settings from the base branch as it is now when that is known (SIGATE2-4): a team that
        # tightened .harness/self-improve.yml after the pull request was opened is obeyed.
        settings_at = _merge_first_parent(repo_root, head_sha) or base
        raw = _diff_raw(repo_root, since)
        changed = [p for _, p in raw]
        agent_logins = parse_agent_logins(os.environ.get(names.VAR_AGENT_LOGINS, ""))
        gh = ghmod.client(read_only=True)
        # The repo's settings from the base commit (the pull request cannot change how it is judged).
        with tempfile.TemporaryDirectory(prefix="botpr-") as d:
            d = Path(d)
            settings_rel = os.path.relpath(config.repo_settings_file(), repo_root)
            _base_tree(repo_root, settings_at, [settings_rel] if agentpaths.norm(settings_rel) else [], d / "settings")
            settings = config.load(d / "settings" / settings_rel,
                                   allow_fake=bool(os.environ.get(ghmod.FAKE_ENV)))
            facts = gather(gh, repo, event, changed, settings, agent_logins)
            if not applies(facts, agent_logins):
                r = result.finish(results, CHECK_ID, "PASS", "", passed=1, total=1,
                                  detail=f"not an agent pull request (author {facts.author_login}): not judged")
                print(f"{CHECK_ID}: {r.status} {r.detail}")
                return 0
            rolled, why = rollback_of(gh, repo, event, repo_root, base)
            if rolled:
                # Not an agent's change: a person asked for it (si-rollback, checked by the harness), and
                # it only restores what a person reviewed before. Not judged as an agent change; like any
                # pull request it needs a person's review and merge (the ruleset), never the harness's.
                r = result.finish(results, CHECK_ID, "PASS", "", passed=1, total=1,
                                  detail=f"rollback of agent pull request #{rolled[0]} (task #{rolled[1]}), asked for by a "
                                         "person: exactly the revert of its merge commit; a person reviews and merges it")
                print(f"{CHECK_ID}: {r.status} {r.detail}")
                return 0
            if why:
                facts.notes.append(why)
            _base_tree(repo_root, since, sorted(set(changed) | set(_base_workflows(repo_root, since))), d / "base")
            v = judge(facts, d / "base", repo_root, paths.is_central(), settings.agent_editable_workflows)
        if v.ok:
            r = result.finish(results, CHECK_ID, "PASS", "", passed=1, total=1,
                              detail=f"agent pull request for task #{facts.task_issue} ({facts.category}): within its limits")
        else:
            detail = "; ".join(v.details + facts.notes)
            r = result.finish(results, CHECK_ID, "FAIL", v.reason, passed=0, total=1, new_findings=1, detail=detail[:900])
        print(f"{CHECK_ID}: {r.status} {r.reason} {r.detail[:300]}")
        return 0
    except NotImplementedError as exc:
        result.finish(results, CHECK_ID, "ERROR", "harness_error", detail=f"not built yet: {exc}"[:300])
        raise
    except policy.PolicyError:
        result.finish(results, CHECK_ID, "ERROR", "harness_error", detail="configuration error")
        raise
    except Exception as exc:  # anything unexpected: ERROR, never PASS
        r = result.finish(results, CHECK_ID, "ERROR", "harness_error", detail=f"{type(exc).__name__}: {exc}"[:300])
        print(f"{CHECK_ID}: {r.status} {r.detail}")
        return 0
