"""Detector coverage: coverage.find_gaps() turned into signals (plan 3.4, 3.5).

Category, by where the fix lands, decided here in code and never by an AI:
- critical paths and untested entry points: missing-test (the product repo's own tests);
- a missing Dependabot entry, a build scope gap, or a gap a setting in the repo fixes (a tool it
  already runs, or a scan pointed at the wrong folder): repo-config;
- in a product repo, a gap no setting of its own can close: new-gate, in the harness repo;
- in the harness repo: harness-fix when a known tool can cover it, new-gate when none can.
Pipeline gaps are workflow hardening: a locked class, an issue only. Snooze, dismiss and
accepted_gaps are applied later (the controller), never here.
"""
from __future__ import annotations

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


def _allowed_paths(gap: coverage.Gap, cat: str) -> list[str]:
    if gap.needs == "dependabot":
        return [".github/dependabot.yml"]
    if cat == Category.MISSING_TEST.value:
        return list(_TEST_PATHS)
    if gap.area == "build-scope":
        return [".harness/app.yml", "**/*.sln", "**/*.slnx"]
    if gap.area == "infrastructure" and gap.in_repo and not gap.where:
        return [".harness/app.yml"]
    if cat == Category.HARNESS_FIX.value:
        return sorted(gap.where)
    return []


def to_signal(gap: coverage.Gap, repo: str, is_harness_repo: bool, harness_repo: str = "") -> Signal:
    cat = category(gap, is_harness_repo)
    target = harness_repo if cat in (Category.NEW_GATE.value, Category.HARNESS_FIX.value) and harness_repo \
        and harness_repo.lower() != repo.lower() else ""
    locked = LockedClass.WORKFLOW_HARDENING.value if gap.area == "pipeline" else ""
    evidence = [Evidence(code=f"{coverage.CHECK_ID}:{gap.area}", file=p, message=f"{gap.identity}") for p in gap.paths[:10]]
    return Signal(
        kind=SignalKind.COVERAGE.value, category=cat, repo=repo, identity=gap.identity, title=_title(gap)[:200],
        summary=_summary(gap, cat), evidence=evidence, affected=list(gap.paths[:coverage.MAX_PATHS]),
        target_repo=target, locked_class=locked, issue_only=bool(locked), allowed_paths=_allowed_paths(gap, cat),
        data={"area": gap.area, "item": gap.item, "needs": gap.needs, "count": gap.count, "tools": list(gap.tools),
              "in_repo": gap.in_repo, "where": list(gap.where)},
    ).validate()


def _app_of(repo_root: Path):
    """The repo's app.yml, or None when it does not resolve (a repo with no .NET solution, or a
    broken file the gate reports itself): the inventory then runs without the app scope keys."""
    from .. import app as app_mod
    from ..policy import PolicyError
    found = [d for d in (repo_root / ".harness", repo_root / "harness" / "config") if (d / "app.yml").is_file()]
    try:
        return app_mod.load(repo_root, config_dir=(found or [repo_root / ".harness"])[0])
    except PolicyError:
        return None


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
    app = _app_of(repo_root)
    rep = coverage.inventory(repo_root, Path(ctx.harness_home), app,
                             default_setup=default_setup_languages(ctx.gh, ctx.repo),
                             harness_repo=ctx.repo if ctx.is_harness_repo else ctx.harness_repo)
    if rep.coverage is not None and rep.coverage.incomplete:
        # What the called workflows run is not known: no signal rather than a partial list (the
        # detect step lists this detector as failed; HX-COVERAGE reports ERROR inventory_incomplete).
        raise IncompleteInventory("; ".join(rep.coverage.incomplete)[:300])
    return [to_signal(g, ctx.repo, ctx.is_harness_repo, ctx.harness_repo) for g in rep.gaps]
