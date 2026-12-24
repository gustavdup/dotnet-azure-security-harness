"""The light integrity job (beta.5, PR A): `python -P -m harnesslib integrity light ...`.

It runs, from base code (harness repo: the base worktree; product repo: the pinned image), the checks
of integrity.yml that this job owns:
  - draft pull request (mode light): runs_in all, mode light;
  - ready pull request (mode full): runs_in all, mode light and full;
  - in the harness repo also runs_in harness with mode light (none in v1).
The sentinel (runs_in harness, mode full) has its own job.

Mode: light when pull_request.draft is true, else full. The class comes from agentpr.classify.
A missing module is NOT_BUILT; an exception is ERROR; both fail. binds is applied here (see
integrity/__init__.py).
"""
from __future__ import annotations

import argparse
import importlib
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

from . import Context, agentpr, config, result, trees
from .result import ERROR, FAIL, NOT_BUILT, PASS, WARN, Row

BOOTSTRAP_ID = "base_predates_integrity"
BOOTSTRAP_TEXT = "the base branch has no integrity code; this PR is judged by people (bootstrap)"
INTEGRITY_DIR = "harness/lib/harnesslib/integrity"


def mode_of(event: dict) -> str:
    return "light" if ((event or {}).get("pull_request") or {}).get("draft") is True else "full"


def checks_for_job(cfg: config.Config, mode: str, central: bool) -> list:
    return [c for c in cfg.for_run(mode, central) if c.runs_in == "all" or c.mode == "light"]


def _bind(check: config.Check, rows: list, cls: str) -> list:
    if check.binds == "everyone" or cls == agentpr.AGENT:
        return rows
    out = []
    for r in rows:
        if r.status in (NOT_BUILT, ERROR):
            out.append(r)
        elif check.binds == "agent":
            out.append(Row(r.id, PASS, f"not binding ({cls} pull request): {r.detail}".rstrip(": "), r.items)
                       if r.status in (FAIL, WARN) else r)
        elif check.binds == "agent_block_person_warn":
            out.append(Row(r.id, WARN, r.detail, r.items) if r.status == FAIL else r)
        elif check.binds == "agent_block_person_notice":
            out.append(Row(r.id, PASS, f"notice: {r.detail}", r.items) if r.status in (FAIL, WARN) else r)
        else:
            out.append(r)
    return out


def run_check(check: config.Check, ctx: Context) -> list:
    """One check's rows, binds applied."""
    name = f"{__package__}.{check.module}"
    try:
        mod = importlib.import_module(name)
    except ModuleNotFoundError as exc:
        if exc.name == name:
            return [Row(check.id, NOT_BUILT, f"{INTEGRITY_DIR}/{check.module}.py is not in this harness release")]
        return [Row(check.id, ERROR, f"could not load: {type(exc).__name__}: {exc}"[:300])]
    except Exception as exc:  # noqa: BLE001
        return [Row(check.id, ERROR, f"could not load: {type(exc).__name__}: {exc}"[:300])]
    fn = getattr(mod, "run", None)
    if not callable(fn):
        return [Row(check.id, NOT_BUILT, f"{check.module}.py has no run(ctx)")]
    try:
        rows = fn(ctx)
    except Exception as exc:  # noqa: BLE001 - a crash is an ERROR row, never a pass
        return [Row(check.id, ERROR, f"{type(exc).__name__}: {exc}"[:300])]
    if not isinstance(rows, list) or not rows or not all(isinstance(r, Row) for r in rows):
        return [Row(check.id, ERROR, "returned no rows")]
    return _bind(check, rows, ctx.cls)


def run_checks(ctx: Context, checks: list) -> list:
    rows: list = []
    for c in checks:
        rows += run_check(c, ctx)
    return rows


def bootstrap(mode: str = "light", cls: str = "person") -> result.Result:
    return result.Result(mode, cls, [Row(BOOTSTRAP_ID, FAIL, BOOTSTRAP_TEXT)])


def write_outputs(res: result.Result, gh_output: str | None, title: str = "Integrity checks") -> None:
    """result, table, mode, class into $GITHUB_OUTPUT (multi-line safe)."""
    if not gh_output:
        return
    delim = "EOF_" + os.urandom(12).hex()
    with open(gh_output, "a", encoding="utf-8") as f:
        f.write(f"result={res.result}\nmode={res.mode}\nclass={res.cls}\n")
        f.write(f"table<<{delim}\n{result.table(res, title)}\n{delim}\n")


def build(repo: Path, event: dict, *, central: bool, settings_dir: str, cfg: config.Config, gh, work: Path,
          base_rev: str = trees.BASE_REV, head_rev: str = trees.HEAD_REV) -> result.Result:
    """The light result for the merge commit checkout `repo`."""
    mode = mode_of(event)
    cls, reasons = agentpr.classify(event, gh)
    try:
        base_tree, head_tree = work / "base", work / "head"
        findings = trees.export(repo, base_rev, base_tree) + trees.export(repo, head_rev, head_tree)
        changed = trees.changed_paths(repo, base_rev, head_rev)
    except trees.TreeError as exc:
        return result.Result(mode, cls, [Row("INT-TREES", ERROR, str(exc))], [f"class: {cls} ({'; '.join(reasons)})"])
    if central and not (base_tree / INTEGRITY_DIR).is_dir():
        return bootstrap(mode, cls)
    ctx = Context(repo=repo, base_tree=base_tree, head_tree=head_tree, changed=changed, event=event, cls=cls,
                  cls_reasons=reasons, central=central, mode=mode, settings_dir=settings_dir, config=cfg, gh=gh,
                  tree_findings=findings)
    rows = []
    if findings:
        rows.append(Row("INT-TREES", FAIL, "symlinks out of the tree, submodules or unsafe paths",
                        [f"{f.path}: {f.kind} {f.detail}".strip() for f in findings]))
    rows += run_checks(ctx, checks_for_job(cfg, mode, central))
    return result.Result(mode, cls, rows, [f"class: {cls} ({'; '.join(reasons)})"])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="harnesslib integrity light")
    ap.add_argument("--repo", required=True, help="the merge commit checkout")
    ap.add_argument("--base-ref", default=trees.BASE_REV)
    ap.add_argument("--head-ref", default=trees.HEAD_REV)
    ap.add_argument("--event", required=True, help="the pull_request event payload ($GITHUB_EVENT_PATH)")
    ap.add_argument("--settings-dir", default=".harness")
    ap.add_argument("--central", choices=("0", "1"), default=os.environ.get("HARNESS_INTEGRITY_CENTRAL", "0"),
                    help="1 in the harness repo itself")
    ap.add_argument("--config", default=None, help="integrity.yml (default: this harness's)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--github-output", default=os.environ.get("GITHUB_OUTPUT"))
    a = ap.parse_args(argv)
    started = time.monotonic()
    try:
        event = json.loads(Path(a.event).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        res = result.Result("light", "agent", [Row("INT-EVENT", ERROR, f"the event cannot be read: {exc}")])
    else:
        try:
            cfg = config.load(a.config)
        except config.ConfigError as exc:
            res = result.Result(mode_of(event), "agent", [Row("INT-CONFIG", ERROR, str(exc))])
        else:
            from ..selfimprove import gh as ghmod
            try:
                gh = ghmod.client(token_env="GH_TOKEN", read_only=True)
            except ghmod.GitHubError:
                gh = None          # every read then fails closed (class agent, acceptance refused)
            work = Path(tempfile.mkdtemp(prefix="int-light-", dir=os.environ.get("RUNNER_TEMP")))
            try:
                res = build(Path(a.repo), event, central=a.central == "1", settings_dir=a.settings_dir, cfg=cfg,
                            gh=gh, work=work, base_rev=a.base_ref, head_rev=a.head_ref)
            finally:
                shutil.rmtree(work, ignore_errors=True)
            budget = cfg.budget_s.get("light_all")
            took = time.monotonic() - started
            if budget and took > budget:
                res.notes.append(f"took {took:.0f} s, over the {budget} s budget (a notice, not a failure)")
    result.write(res, a.out)
    write_outputs(res, a.github_output)
    print(result.table(res))
    return 0 if res.result == "pass" else 1
