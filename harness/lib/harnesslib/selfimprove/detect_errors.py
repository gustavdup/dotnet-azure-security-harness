"""Detector check-error: a check that reported ERROR in two scheduled runs in a row, or on a
main push. Reason codes only, never the raw message.

Group D2 (4.0.0, plan 3.4). Input: the run history files the workflows keep between runs
(`harness-state/history/<workflow>.json`, written by `python -m harnesslib history`: a list of
records with workflow, event, run_id, timestamp and the outcome and reason of every check). The
detect step finds them under ctx.results_dir (any `history/*.json`) or in HARNESS_HISTORY_DIR.

One signal per (check, reason), identity `check-error:<check id>:<reason>`:
- category repo-config, in the repo, when the reason says the repo's own setup is missing or wrong
  (REPO_CONFIG_REASONS: a missing credential, an export not set, a file the repo must provide);
- category harness-fix otherwise, for the harness repo (the check itself does not work).
A check of a locked class (secrets, workflow hardening, the build) carries that class, so its issue
can be snoozed but never dismissed. The DETAIL text of a result is never read.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

# Reasons that mean "this repo's setup", not "the harness check is broken".
REPO_CONFIG_REASONS = frozenset({
    "credentials_missing", "log_exports_not_set", "export_missing", "export_wrong_workspace", "export_category_off",
    "token_cannot_read", "configuration_error", "manifest_unreadable", "no_components_in_scope", "tfm_unresolved",
    "not_configured_on_required_check", "azure_unreadable", "test_project_missing", "no_trx_files",
    "settings_invalid", "policy_error", "repos_not_listed",
})
# checks.yml card -> locked class (Addendum A1: snooze only, never dismiss).
CARD_LOCKED = {"secret-found": "secrets", "gate-drift": "workflow-hardening"}
BUILD_CHECKS = frozenset({"PR-01", "PR-01-CA"})
SCHEDULED_EVENTS = ("schedule",)
PUSH_EVENTS = ("push",)
_REASON = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,79}$")
_CHECK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_RUN = re.compile(r"^[0-9]{1,20}$")


def history_files(ctx) -> list:
    out: list = []
    env = os.environ.get("HARNESS_HISTORY_DIR", "")
    roots = [Path(env)] if env else []
    if ctx.results_dir:
        roots.append(Path(ctx.results_dir))
    for root in roots:
        if root.is_dir():
            out += [p for p in sorted(root.rglob("*.json")) if p.parent.name == "history"]
    return out


def load_records(path) -> list:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return []
    return [r for r in data if isinstance(r, dict) and isinstance(r.get("checks"), list)] if isinstance(data, list) else []


# ERRORs that follow a build break in the same run (the tests and the analysers had nothing to run).
AFTER_A_BREAK = frozenset({"no_trx_files", "analysers_did_not_run", "build_failed_before_analysis", "check_started"})


def _errors(rec: dict) -> dict:
    """check id -> reason of every check that reported ERROR in a record (well-formed ids only).

    A build break is the app's code, not a broken check: the build step reports a compile error as
    ERROR build_failed (detect_dependabot.is_break), and the test and analyser checks then ERROR too.
    Those are left out, so a red default branch never becomes a harness-fix issue."""
    from .detect_dependabot import is_break
    rows = [c for c in rec.get("checks") or [] if isinstance(c, dict)]
    broken = any(is_break(c) for c in rows)
    out = {}
    for c in rows:
        if is_break(c) or (broken and str(c.get("reason") or "") in AFTER_A_BREAK):
            continue
        cid, reason = str(c.get("check_id") or ""), str(c.get("reason") or "error").lower()
        if c.get("outcome") == "ERROR" and _CHECK.match(cid):
            out[cid] = reason if _REASON.match(reason) else "error"
    return out


def find_errors(records: list) -> list:
    """[(check_id, reason, why, [records])]: ERROR in the last two scheduled runs of a workflow, or in
    its latest push run."""
    found: dict = {}
    by_wf: dict = {}
    for r in records:
        by_wf.setdefault(str(r.get("workflow") or ""), []).append(r)
    for wf, recs in sorted(by_wf.items()):
        recs = sorted(recs, key=lambda r: str(r.get("timestamp") or ""))
        sched = [r for r in recs if r.get("event") in SCHEDULED_EVENTS][-2:]
        if len(sched) == 2:
            a, b = _errors(sched[0]), _errors(sched[1])
            for cid in sorted(set(a) & set(b)):
                found.setdefault((cid, b[cid]), ("scheduled_twice", sched))
        push = [r for r in recs if r.get("event") in PUSH_EVENTS][-1:]
        if push:
            for cid, reason in sorted(_errors(push[0]).items()):
                found.setdefault((cid, reason), ("main_push", push))
    return [(cid, reason, why, recs) for (cid, reason), (why, recs) in sorted(found.items())]


def _cards(harness_home) -> dict:
    try:
        import yaml
        data = yaml.safe_load((Path(harness_home) / "config" / "checks.yml").read_text(encoding="utf-8"))
        return {c["id"]: c.get("card", "") for w in (data.get("workflows") or {}).values() for c in (w.get("checks") or [])}
    except Exception:  # noqa: BLE001 - no card: no locked class from the card (the build list still applies)
        return {}


def locked_class(check_id: str, cards: dict) -> str:
    if check_id in BUILD_CHECKS:
        return "build"
    return CARD_LOCKED.get(cards.get(check_id, ""), "")


def signal_for(ctx, check_id: str, reason: str, why: str, recs: list, cards: dict):
    from .model import Category, Evidence, Signal, SignalKind
    repo_cfg = reason in REPO_CONFIG_REASONS
    if repo_cfg or ctx.is_harness_repo or not ctx.harness_repo:
        target = ""
    else:
        target = ctx.harness_repo
    category = Category.REPO_CONFIG.value if repo_cfg else Category.HARNESS_FIX.value
    when = "in the last two scheduled runs" if why == "scheduled_twice" else "on the latest push to the default branch"
    what = (f"Check {check_id} could not run ({reason}) {when}. ERROR is never a pass: whatever the check "
            "protects is not being checked. "
            + ("The reason points at this repo's own setup." if repo_cfg else "The check itself needs a fix in the harness."))
    ev = []
    links = []
    for r in recs:
        run = str(r.get("run_id") or "")
        ev.append(Evidence(code=f"{check_id}:{reason}",
                           message=f"{str(r.get('workflow') or '')[:40]} run {run if _RUN.match(run) else '?'} "
                                   f"({r.get('event')}) at {str(r.get('timestamp') or '')[:25]}"))
        server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
        if _RUN.match(run):
            links.append(f"{server}/{ctx.repo}/actions/runs/{run}")
    return Signal(kind=SignalKind.CHECK_ERROR.value, category=category, repo=ctx.repo,
                  identity=f"check-error:{check_id.lower()}:{reason}", title=f"Check {check_id} reports ERROR ({reason})",
                  summary=what, evidence=ev, affected=[check_id], links=links, target_repo=target,
                  locked_class=locked_class(check_id, cards), issue_only=False,
                  data={"check_id": check_id, "reason": reason, "why": why,
                        "runs": [str(r.get("run_id") or "") for r in recs],
                        "workflow": str(recs[-1].get("workflow") or "") if recs else ""})


def detect(ctx) -> list:
    from .detect import NoInput
    files = history_files(ctx)
    if not files:
        raise NoInput("no gate or nightly history file (history/*.json under HARNESS_HISTORY_DIR or the results)")
    records: list = []
    for p in files:
        records += load_records(p)
    if not records:
        return []
    cards = _cards(ctx.harness_home)
    return [signal_for(ctx, cid, reason, why, recs, cards) for cid, reason, why, recs in find_errors(records)]
