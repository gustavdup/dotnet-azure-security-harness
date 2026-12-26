"""Detector coverage: coverage.find_gaps() turned into signals (plan 3.4, 3.5).

Category, by where the fix lands, decided here in code and never by an AI:
- critical paths and untested entry points: missing-test (the product repo's own tests);
- a missing Dependabot entry, a build scope gap, or a gap a setting in the repo fixes (a tool it
  already runs, or a scan pointed at the wrong folder): repo-config;
- in a product repo, a gap no setting of its own can close: new-gate, in the harness repo;
- in the harness repo: harness-fix when a known tool can cover it, new-gate when none can.
Pipeline gaps are workflow hardening: a locked class, an issue only. Snooze, dismiss and
accepted_gaps are applied later (the controller), never here.

Where the fix lands, also decided here: a Dependabot gap names dependabot.yml AND the update settings
file the drift check compares it with (updates.config_drift), or the task could never pass the gate.
A repo-config or harness-fix gap whose fix lives only where no agent task may write (a workflow outside
the code scanning exception, a repository setting) is an issue a person acts on (issue_only): no AI
role and no go-ahead request, since no plan or agent pull request could ever close it.
"""
from __future__ import annotations

import os
from pathlib import Path

from .. import coverage
from .model import Category, Evidence, LockedClass, Signal, SignalKind

class IncompleteInventory(RuntimeError):
    """A workflow the repo calls (its own or the harness's) could not be read."""


_TEST_PATHS = ["**/test/**", "**/tests/**", "**/*Tests/**", "**/*.Tests/**"]


def category(gap: coverage.Gap, is_harness_repo: bool) -> str:
    if gap.area in ("critical-path", "entry-point"):
        return Category.MISSING_TEST.value
    if gap.area == "build-scope" or gap.needs == "dependabot":
        return Category.REPO_CONFIG.value
    if is_harness_repo:
        return (Category.HARNESS_FIX if gap.tools else Category.NEW_GATE).value
    return (Category.REPO_CONFIG if gap.in_repo else Category.NEW_GATE).value


def _title(gap: coverage.Gap) -> str:
    n, item = gap.count, gap.item
    if gap.area == "language":
        return f"Coverage: {n} {item} files have no code scanning"
    if gap.area == "files":
        folder, _, lang = item.partition(":")
        return f"Coverage: {lang} files in {folder} have only the secrets scan"
    if gap.area == "ecosystem" and gap.needs == "dependabot":
        return f"Coverage: {item} packages in {n} folders have no Dependabot entry"
    if gap.area == "ecosystem":
        return f"Coverage: no gate checks {item} packages for known vulnerabilities"
    if gap.area == "infrastructure":
        return f"Coverage: {n} {item} files are not scanned"
    if gap.area == "pipeline":
        return f"Coverage: {n} {item} files are not checked by a pipeline scan"
    if gap.area == "build-scope":
        return f"Coverage: {item} is outside the build or the test run"
    if gap.area == "critical-path":
        return f"Coverage: critical path {item} has no test marked for it"
    if gap.area == "entry-point":
        return f"Coverage: {n} entry points in {item} have no test that names them"
    return f"Coverage: {gap.area} {item} needs {gap.needs}"


def _summary(gap: coverage.Gap, cat: str) -> str:
    parts = [gap.detail.rstrip(".") + "."]
    if gap.tools:
        parts.append(f"Tools that can cover it: {', '.join(gap.tools)}.")
    if gap.where:
        parts.append(f"Configured in: {', '.join(gap.where)}.")
    if cat == Category.NEW_GATE.value:
        parts.append("No setting in this repo closes it: the harness needs a gate for it.")
    elif cat == Category.REPO_CONFIG.value:
        parts.append("A setting in this repo closes it.")
    return " ".join(parts)


def updates_file(repo_root, is_harness_repo: bool) -> str:
    """The update settings file (repo path) the gate compares dependabot.yml with: the repo's own
    <settings dir>/updates.yml, else in the harness repo harness/config/updates.yml (the file the gate
    falls back to there); a product repo without one creates its own."""
    sd = str(os.environ.get("HARNESS_SETTINGS_DIR") or "").strip().strip("/")
    if not sd or Path(sd).is_absolute() or ".." in Path(sd).parts or "\\" in sd:
        sd = ".harness"
    own = f"{sd}/updates.yml"
    root = Path(repo_root) if repo_root is not None else None
    if root is not None and (root / own).is_file():
        return own
    if is_harness_repo and (root is None or (root / HARNESS_UPDATES).is_file()):
        return HARNESS_UPDATES
    return own


HARNESS_UPDATES = "harness/config/updates.yml"


def _allowed_paths(gap: coverage.Gap, cat: str, updates: str = "") -> list[str]:
    if gap.needs == "dependabot":
        dep = next((w for w in gap.where if w.lower().startswith(".github/dependabot.")), ".github/dependabot.yml")
        return [dep] + ([updates] if updates else [])
    if cat == Category.MISSING_TEST.value:
        return list(_TEST_PATHS)
    if gap.area == "build-scope":
        return [".harness/app.yml", "**/*.sln", "**/*.slnx"]
    if gap.area == "infrastructure" and gap.in_repo and not gap.where:
        return [".harness/app.yml"]
    if cat == Category.HARNESS_FIX.value:
        return sorted(gap.where)
    return []


def agent_blocked(path: str, cat: str, repo_root, is_harness_repo: bool, editable_kinds=()) -> str:
    """Why no agent task of this category may ever change this file as it is now ('' when one may,
    possibly after a person's go-ahead). Uses the same rules HX-BOTPR and the push guard apply."""
    from .. import agentpaths, botpr
    rel = str(path or "")
    p = Path(repo_root) / rel if repo_root is not None and agentpaths.norm(rel) is not None else None
    if p is None or not p.is_file():
        return "a repository setting, not a file in the repo"
    if agentpaths.is_workflow(rel):
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return "the workflow cannot be read"
        # As if the detector named it on the May change line (it does, for harness-fix): the rules then
        # judge the file by what it holds.
        why = botpr.workflow_edit_problems(text, text, rel, True, is_harness_repo, tuple(editable_kinds or ()), cat,
                                           plan_paths=(rel,), ref_root=repo_root)
        return "; ".join(why[:2])
    lock = agentpaths.locked_by(rel)
    if lock:
        return f"agent-locked ({lock})"
    if cat == Category.HARNESS_FIX.value:
        return "" if is_harness_repo else "harness-fix changes the harness repo only"
    return "" if agentpaths.allowed(cat, rel, harness_repo=is_harness_repo) else f"a {cat} task may not change it"


# Other ways an agent can close a gap without touching the places in gap.where (the hook point for a
# new workflow or a rule folder). Each is fn(gap, cat, repo_root, is_harness_repo, editable_kinds) -> the
# paths the task may change, or [] when it does not apply. The first that answers wins: the signal is then
# a normal task (May change: those paths) and is never marked as a person's.
def _scan_workflow_route(gap, cat, repo_root, is_harness_repo, editable_kinds=()):
    """A code scanning gap in the harness repo that a listed, pinned action can read: the agent adds or
    extends agentworkflows.SCAN_WORKFLOW under the additive rule (kind additive, D13)."""
    from .. import agentworkflows
    return agentworkflows.scan_route(gap, cat, repo_root, is_harness_repo, editable_kinds)


AGENT_FIX_ROUTES: list = [_scan_workflow_route]


def agent_fix_paths(gap: coverage.Gap, cat: str, repo_root, is_harness_repo: bool, editable_kinds=()) -> list[str]:
    for route in AGENT_FIX_ROUTES:
        paths = list(route(gap, cat, repo_root, is_harness_repo, tuple(editable_kinds or ())) or [])
        if paths:
            return paths
    return []


def person_only(gap: coverage.Gap, cat: str, repo_root, is_harness_repo: bool, editable_kinds=()) -> list[str]:
    """["<file>: <why>"] when every place the fix lives (gap.where) is closed to agent tasks of this
    category, so only a person can make the change; [] when an agent could (or the place is not known)."""
    if cat not in (Category.REPO_CONFIG.value, Category.HARNESS_FIX.value) or gap.needs == "dependabot" \
            or gap.area == "build-scope" or not gap.where or repo_root is None:
        return []
    out = []
    for w in gap.where:
        why = agent_blocked(w, cat, repo_root, is_harness_repo, editable_kinds)
        if not why:
            return []
        out.append(f"{w}: {why}")
    return out


def to_signal(gap: coverage.Gap, repo: str, is_harness_repo: bool, harness_repo: str = "", repo_root=None,
              editable_kinds=(), updates: str = "") -> Signal:
    """repo_root (the checkout) lets the detector see whether an agent may change the files the fix
    needs; editable_kinds: settings.agent_editable_workflows; updates: updates_file()."""
    cat = category(gap, is_harness_repo)
    target = harness_repo if cat in (Category.NEW_GATE.value, Category.HARNESS_FIX.value) and harness_repo \
        and harness_repo.lower() != repo.lower() else ""
    locked = LockedClass.WORKFLOW_HARDENING.value if gap.area == "pipeline" else ""
    if gap.needs == "dependabot" and not updates:
        updates = updates_file(repo_root, is_harness_repo)
    allowed = _allowed_paths(gap, cat, updates)
    routed = agent_fix_paths(gap, cat, repo_root, is_harness_repo, editable_kinds)
    if routed:
        allowed = routed
    person = [] if routed else person_only(gap, cat, repo_root, is_harness_repo, editable_kinds)
    summary = _summary(gap, cat)
    if gap.needs == "dependabot":
        summary += (f" The gate compares {allowed[0]} with {allowed[-1]} (WF-02, HX-VERSIONS): add a new entry to "
                    f"the first and a new job with the same ecosystem and folders to the second; existing entries "
                    f"and jobs stay as they are.")
    if routed and any(p.startswith(".github/workflows/") for p in routed):
        from .. import agentworkflows
        summary += (f" An agent task may close it by adding a workflow, or adding to it, at {routed[0]}: additions only, "
                    f"each added step uses a pinned action the harness lists, no run: step, no secrets "
                    f"(SELF-IMPROVEMENT.md, \"Workflows an agent may add to\"). The guide lists its triggers as "
                    f"pull_request, push and schedule with cron `{agentworkflows.SCAN_CRON}`; keep to those.")
    if person:
        allowed = sorted(gap.where)
        summary += (" No agent task may make this change, so a person makes it (no AI plan, no go-ahead): "
                    + "; ".join(person[:5]) + ".")
    evidence = [Evidence(code=f"{coverage.CHECK_ID}:{gap.area}", file=p, message=f"{gap.identity}") for p in gap.paths[:10]]
    data = {"area": gap.area, "item": gap.item, "needs": gap.needs, "count": gap.count, "tools": list(gap.tools),
            "in_repo": gap.in_repo, "where": list(gap.where)}
    if person:
        data["person_only"] = person[:10]
    return Signal(
        kind=SignalKind.COVERAGE.value, category=cat, repo=repo, identity=gap.identity, title=_title(gap)[:200],
        summary=summary, evidence=evidence, affected=list(gap.paths[:coverage.MAX_PATHS]),
        target_repo=target, locked_class=locked, issue_only=bool(locked) or bool(person), allowed_paths=allowed,
        data=data,
    ).validate()


def _app_of(repo_root: Path):
    """The repo's app.yml, or None when it does not resolve (a repo with no .NET solution, or a
    broken file the gate reports itself): the inventory then runs without the app scope keys."""
    return _app_and_problem(repo_root)[0]


def _settings_dir(repo_root: Path) -> Path:
    """The repo's settings folder, as updates_file reads it: HARNESS_SETTINGS_DIR (repo-relative), else .harness."""
    sd = str(os.environ.get("HARNESS_SETTINGS_DIR") or "").strip().strip("/")
    if not sd or Path(sd).is_absolute() or ".." in Path(sd).parts or "\\" in sd:
        sd = ".harness"
    return repo_root / sd


def _has_solution(repo_root: Path) -> bool:
    """A .sln or .slnx anywhere in the tracked files (ASP.NET Zero keeps it in a subfolder)."""
    from .. import coverage
    files, _from_git = coverage._files(repo_root)  # noqa: SLF001 - same package
    return any(f.lower().endswith((".sln", ".slnx")) for f in files)


def _app_and_problem(repo_root: Path):
    """(app or None, why the app areas were not compared: '' when they were, or when they do not apply).
    No app.yml and no solution anywhere: the app areas do not apply. An app.yml that does not load, or a
    solution with no app.yml that loads: build scope, critical paths and entry points were skipped, so the
    run is partial (4.0.0-beta.6) and closes no issue."""
    from .. import app as app_mod
    from ..policy import PolicyError
    own = _settings_dir(repo_root)
    dirs = list(dict.fromkeys([own, repo_root / ".harness", repo_root / "harness" / "config"]))
    found = [d for d in dirs if (d / "app.yml").is_file()]
    try:
        return app_mod.load(repo_root, config_dir=(found or [own])[0]), ""
    except PolicyError as exc:
        if found or _has_solution(repo_root):
            return None, f"app.yml did not load, so build scope, critical paths and entry points were not compared: {str(exc)[:200]}"
        return None, ""


def default_setup_languages(gh, repo: str):
    """The code scanning default setup's languages when it is configured; None when not read."""
    if gh is None or not repo:
        return None
    try:
        data = gh.request("GET", f"/repos/{repo}/code-scanning/default-setup")
    except Exception:  # noqa: BLE001 - not readable (no access, no Code Security): not counted
        return None
    if isinstance(data, dict) and data.get("state") == "configured":
        return [str(x) for x in data.get("languages") or []]
    return None


def detect(ctx) -> list:
    """detect.DetectContext -> list[model.Signal] of kind coverage."""
    repo_root = Path(ctx.repo_root)
    app, app_problem = _app_and_problem(repo_root)
    if app_problem:
        # A partial run: its signals still go out, but the detector is not "ran cleanly", so triage closes
        # no coverage issue on it (a gap of a skipped area would read as gone).
        ctx.notes.append(app_problem)
    rep = coverage.inventory(repo_root, Path(ctx.harness_home), app,
                             default_setup=default_setup_languages(ctx.gh, ctx.repo),
                             harness_repo=ctx.repo if ctx.is_harness_repo else ctx.harness_repo,
                             central=bool(ctx.is_harness_repo))
    if rep.coverage is not None and rep.coverage.incomplete:
        # What the called workflows run is not known: no signal rather than a partial list (the
        # detect step lists this detector as failed; HX-COVERAGE reports ERROR inventory_incomplete).
        raise IncompleteInventory("; ".join(rep.coverage.incomplete)[:300])
    if rep.holdings is not None and rep.holdings.truncated:
        ctx.notes.append(f"the checkout has {coverage.MAX_FILES} files or more; the inventory was cut off there")
    kinds = tuple(getattr(ctx.settings, "agent_editable_workflows", ()) or ())
    updates = updates_file(repo_root, ctx.is_harness_repo)
    return [to_signal(g, ctx.repo, ctx.is_harness_repo, ctx.harness_repo, repo_root, kinds, updates) for g in rep.gaps]
