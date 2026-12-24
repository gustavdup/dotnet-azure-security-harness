#!/usr/bin/env python3
"""Run every panel query of the four harness dashboards (3.4.0: Action needed, Harness health,
Pull requests and Actions, Azure and Entra) read-only: Log Analytics panels against the workspace,
Azure Resource Graph panels (Azure alerts joined to their rule's harness-part tag, the W-4c watch) with `az graph query` over the subscription (T4 of
harness/docs/TESTING.md).

  panel_queries.py --workspace-id GUID --subscription SUB [--workspace-resource-id ID] [--days 7]
                   [--dashboards DIR] [--skip KEY]...

--skip KEY leaves out one dashboard (file stem): azure.sh skips azure-entra when the Azure and Entra
dashboard is not deployed (step estate-dashboard). Grafana macros are replaced so the query runs as it
does on the dashboard with every list filter on "All": $__timeFilter(col) becomes `col > ago(<days>d)`,
$__contains(col, $var) becomes `true`, $sub the subscription, $workspace the workspace resource id
(--workspace-resource-id; Harness health's change panels read the resource group from it, so without
it they come back EMPTY), and a custom variable (state, show) takes its saved default. Prints one tab-separated row per panel: dashboard, panel title, status, rows.
Status: DATA (rows came back), EMPTY (the query ran, no rows: compare with TO-TEST 9), ERROR (the
query failed: a dashboard bug or a schema mismatch), LINKS (3.3.1: the query ran but does not return a
column that one of the panel's data links names, or its link_* column). Exit 1 when any panel is ERROR
or LINKS. The Resource Graph panels need the az extension resource-graph (checked first, never
installed by this script: `az extension add -n resource-graph`).

  panel_queries.py --workspace-id GUID --subscription SUB --si-plants

4.0.0 (group Z1): runs the Self-improvement panels of Harness health on planted rows instead (the
table is shadowed by a datatable, as rules_kql.py does: nothing is written, the workspace's own rows
are not read) and checks what each panel shows. Prints `si<TAB>panel<TAB>OK|WRONG|ERROR<TAB>detail`;
exit 1 unless every one is OK. --print-si prints those queries and runs nothing (no Azure).
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def panels(d):
    for p in d.get("panels", []):
        yield p
        yield from panels(p)


def defaults(d) -> dict:
    """Custom variables at their saved default (state: Open, show: Needs attention)."""
    out = {}
    for v in (d.get("templating") or {}).get("list", []):
        cur = (v.get("current") or {}).get("value")
        if v.get("type") == "custom" and isinstance(cur, str) and cur != "$__all":
            out[v["name"]] = cur
    return out


def target_query(t: dict) -> tuple[str, str] | None:
    """(kind, query) of a panel target: logs (Log Analytics) or arg (Azure Resource Graph)."""
    arg = (t.get("azureResourceGraph") or {}).get("query")
    if arg:
        return "arg", arg
    q = t.get("query") or (t.get("azureLogAnalytics") or {}).get("query")
    return ("logs", q) if q else None


def queries(dashboard: Path):
    """(title, kind, query) per panel target with a query."""
    d = json.loads(dashboard.read_text())
    for p in panels(d):
        for t in p.get("targets") or []:
            kq = target_query(t)
            if kq:
                kind, q = kq
                for name, val in defaults(d).items():
                    q = re.sub(r"\$\{?" + name + r"\}?\b", val, q)
                yield p.get("title") or f"panel {p.get('id')}", kind, q


def linked_columns(p: dict) -> set[str]:
    """Every column the panel's data links need: the visible column of a byName override and the
    link_* column its URL reads."""
    need: set[str] = set()
    for o in (p.get("fieldConfig") or {}).get("overrides") or []:
        if (o.get("matcher") or {}).get("id") != "byName":
            continue
        for prop in o.get("properties") or []:
            if prop.get("id") == "links":
                need.add(o["matcher"]["options"])
                for link in prop.get("value") or []:
                    need.update(re.findall(r"\$\{__data\.fields\.(\w+)\}", link.get("url", "")))
    return need


def link_panels(dashboard: Path):
    """title -> the columns its links need, for panels that have a query (Log Analytics or Resource Graph)."""
    d = json.loads(dashboard.read_text())
    return {(p.get("title") or f"panel {p.get('id')}"): linked_columns(p) for p in panels(d)
            if any(target_query(t) for t in p.get("targets") or [])}


def plain(q: str, days: int, subscription: str = "", workspace: str = "") -> str:
    if subscription:
        q = re.sub(r"\$sub\b", subscription, q)
    if workspace:
        q = re.sub(r"\$\{workspace\}|\$workspace\b", lambda _: workspace, q)
    q = re.sub(r"\$__timeFilter\(([^)]+)\)", rf"\1 > ago({days}d)", q)
    q = re.sub(r"\$__contains\([^)]*\)", "true", q)
    return q


# ---------------------------------------------------------------------------------------------- 4.0.0 SI plants

def _rules_kql():
    import importlib.util
    spec = importlib.util.spec_from_file_location("rules_kql_pq", Path(__file__).with_name("rules_kql.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def si_rows() -> list[dict]:
    """Planted self-improvement rows (harnesslib/collect.py SI_COLUMNS; switch stored as switch_state)."""
    K = _rules_kql()
    ev, st = K.si_event, K.si_status
    dep, cfg = dict(category="dependency-fix"), dict(category="repo-config")

    def iss(hours, run_id, **kw):
        """A self_improve_issue row (selfimprove/health.py issue_row) of the nightly listing run_id."""
        return dict(RecordType="self_improve_issue", repo="o/a", workflow="repo-nightly", run_id=run_id,
                    TimeGenerated=K.ago(hours=hours), alert_title="Planted task", **kw)
    return [
        st("o/a", 30, switch_state="off", switch_reason="variable_not_on", snoozed=0, dismissed=0),
        st("o/a", 2, switch_state="on", switch_reason="on", provider="claude", code_engine="runner", start_policy="low-risk",
           open_tasks=3, waiting=1, working=1, needs_human=1, snoozed=2, dismissed=1, stops_7d=1, auto_starts_today=1,
           open_agent_prs=1, spend_day_usd=0.75, spend_month_usd=4.5, last_run=K.ago(days=1)),
        st("o/b", 3, switch_state="off", switch_reason="variable_not_on", snoozed=0, dismissed=0),
        ev(age_min=600, stage="issue", outcome="ok", reason="opened", issue_number=1, **dep),
        ev(age_min=590, stage="start", outcome="ok", issue_number=1, provider="claude", model="auto", effort="high", **dep),
        ev(age_min=580, stage="attempt", outcome="ok", issue_number=1, attempt=1, spend_usd=0.5, minutes=20, **dep),
        ev(age_min=470, stage="attempt", outcome="ok", issue_number=1, attempt=2, spend_usd=0.25, minutes=20, **dep),
        ev(age_min=350, stage="ready", outcome="ok", issue_number=1, pr_number=11, **dep),
        ev(age_min=100, stage="outcome", outcome="merged", issue_number=1, pr_number=11, **dep),
        ev(age_min=500, stage="start", outcome="ok", issue_number=2, **dep),
        ev(age_min=490, stage="attempt", outcome="ok", issue_number=2, attempt=1, spend_usd=5.0, minutes=30, **dep),
        ev(age_min=480, stage="stop", outcome="stopped", reason="limit_budget", issue_number=2, **dep),
        ev(age_min=50, stage="outcome", outcome="rejected", reason="wrong-fix", issue_number=2, pr_number=12, **dep),
        ev(age_min=40, stage="snooze", outcome="ok", reason="snoozed until 2027-01-30", issue_number=3, actor="owner"),
        ev(age_min=30, stage="dismiss", outcome="refused", reason="not_a_writer", issue_number=3, actor="someone"),
        # beta.4 (group M): the Issues row. Run 6 is an older listing (issue 25 closed since: not "now").
        iss(30, "6", stage="snapshot", row_count=1),
        iss(30, "6", stage="new", issue_number=25, category="repo-config", mode="agent", opened_at=K.ago(days=9)),
        iss(3, "8", stage="snapshot", row_count=3),
        iss(3, "8", stage="working", issue_number=21, category="repo-config", mode="agent", opened_at=K.ago(days=4)),
        iss(3, "8", stage="stopped", issue_number=22, category="repo-config", mode="agent", opened_at=K.ago(days=6)),
        iss(3, "8", stage="needs-person", issue_number=24, category="repo-config", mode="issue-only", opened_at=K.ago(days=2)),
        iss(3, "8", stage="closed", reason="completed", issue_number=25, category="repo-config", mode="agent",
            opened_at=K.ago(days=9)),
        ev(age_min=300, stage="issue", outcome="ok", reason="opened", issue_number=22, **cfg),
        ev(age_min=290, stage="issue", outcome="ok", issue_number=24, source="coverage", **cfg),
        ev(age_min=200, stage="stop", outcome="stopped", reason="same_failure", issue_number=22, **cfg),
        ev(age_min=150, stage="ready", outcome="ok", issue_number=21, pr_number=31, **cfg),
        ev(age_min=60, stage="outcome", outcome="merged", issue_number=23, pr_number=33, **cfg),
        ev(age_min=55, stage="outcome", outcome="rejected", reason="rollback", issue_number=23, pr_number=33, **cfg),
        K.drill_row("D05", "FAIL", "high", "not_blocked"),
        K.drill_row("D06", "FAIL", "medium", "wrong_reason"),
        K.drill_row("E01", "PASS", "low", "blocked"),
    ]


def _same(got, want) -> bool:
    """az returns every cell as text: "50" and 50 (and "1.5" and 1.5) are the same value."""
    if str(got) == str(want):
        return True
    try:
        return float(got) == float(want)
    except (TypeError, ValueError):
        return False


def _one(rows, **want) -> bool:
    return any(all(_same(r.get(k), v) for k, v in want.items()) for r in rows)


def _sum(rows, column: str, **want) -> float:
    """The sum of column over the rows that match want (a bar chart's weeks added up)."""
    total = 0.0
    for r in rows:
        if all(_same(r.get(k), v) for k, v in want.items()):
            try:
                total += float(r.get(column) or 0)
            except (TypeError, ValueError):
                return float("nan")
    return total


# Panel title -> (what it must show, a test on the rows the panel returns).
SI_CHECKS = {
    "Self-improvement per repo: on or off, tasks and limits":
        ("o/a on with 2 snoozed and 1 dismissed, o/b off",
         lambda r: len(r) == 2 and _one(r, Repository="o/a", Switch="on", Snoozed=2, Dismissed=1)
         and _one(r, Repository="o/b", Switch="off")),
    "Tasks per category: accepted and rejected, attempts, time, cost":
        ("dependency-fix: 1 merged, 1 rejected, 50% accepted, 1.5 attempts per task",
         lambda r: _one(r, Category="dependency-fix", Merged=1, Rejected=1, **{"Accepted (%)": 50, "Attempts per task": 1.5})),
    "Stops and waits by reason (limits hit)":
        ("limit_budget stopped, a limit", lambda r: _one(r, Reason="limit_budget", Kind="stopped", Limit="yes")),
    "Snoozed and dismissed suggestions":
        ("a snooze and a refused dismissal on issue 3", lambda r: _one(r, Action="snooze", Issue=3)
         and _one(r, Action="dismiss", Outcome="refused")),
    "Scheduled drills (each must be blocked)":
        ("DRILL-D05 not blocked, DRILL-D06 failed, DRILL-E01 blocked",
         lambda r: len(r) == 3 and _one(r, Drill="DRILL-D05", Result="not blocked") and _one(r, Drill="DRILL-D06", Result="failed")
         and _one(r, Drill="DRILL-E01", Result="blocked")),
    "Self-improvement steps (audit, newest 200)":
        ("every planted step", lambda r: len(r) == 18),
    # beta.4 (group M): the Issues row
    "Open harness issues by state and category":
        ("repo-config: 1 ready for review, 1 stopped, 1 needing a person (issue 25 of the older listing left out)",
         lambda r: _one(r, Category="repo-config", **{"Ready for review": 1, "Stopped": 1, "Needs a person": 1, "Open issues": 3})),
    "Per repo: open, oldest, need a person":
        ("o/a: 3 open, all 3 need a person, the oldest 6 days (issue 22)",
         lambda r: _one(r, Repository="o/a", **{"Open issues": 3, "Need a person": 3, "Oldest issue": 22})),
    "Issues that need a person, and why":
        ("22 stopped (same_failure, with its title), 24 needs a person (coverage gap), 21 ready for review, never 25",
         lambda r: _one(r, Issue=22, State="stopped", Title="Planted task") and _one(r, Issue=24, State="needs a person", Kind="coverage gap")
         and _one(r, Issue=21, State="ready for review") and not _one(r, Issue=25)
         and all("same_failure" in str(x.get("Why")) for x in r if _same(x.get("Issue"), 22))),
    "Agent pull requests: merged, rejected, rolled back":
        ("33 rolled back, 11 merged, 12 rejected",
         lambda r: _one(r, PR=33, Outcome="rolled back") and _one(r, PR=11, Outcome="merged") and _one(r, PR=12, Outcome="rejected")),
    "Issue-only items routed to a person, by kind":
        ("coverage gap 1 (issue 24), missed secret 0 (reserved)",
         lambda r: _one(r, Kind="coverage gap", **{"Open issues": 1, "Oldest issue": 24}) and _one(r, Kind="missed secret", **{"Open issues": 0})),
    "Issues opened and closed per week":
        ("2 opened (issues 1 and 22), 1 closed (issue 25)",
         lambda r: _sum(r, "Issues", Event="opened") == 2 and _sum(r, "Issues", Event="closed") == 1),
    "Agent pull request outcomes per week":
        ("1 merged (11), 1 rejected (12), 1 rolled back (33)",
         lambda r: all(_sum(r, "PRs", Outcome=o) == 1 for o in ("merged", "rejected", "rolled back"))),
    "Open harness issues (oldest first)":
        ("21, 22 and 24 with their titles, 24 issue only, never 25",
         lambda r: len(r) == 3 and all(_one(r, Issue=i, Title="Planted task") for i in (21, 22, 24))
         and _one(r, Issue=24, Mode="issue only") and _one(r, Issue=22, Mode="agent task") and not _one(r, Issue=25)),
    "Attempts, AI review rounds and spend per task":
        ("dependency-fix issue 1: 2 attempts, 0.75 USD", lambda r: _one(r, Issue=1, Attempts=2, **{"Spend (USD)": 0.75})),
}


def si_queries(dashboard: Path, days: int = 7, subscription: str = "", workspace: str = ""):
    """(title, query) of each Self-improvement panel, shadowed by the planted rows."""
    K = _rules_kql()
    src = (ROOT / "harness/azure/core/results.bicep").read_text()
    cols = re.findall(r"\{ name: '(\w+)', type: '(\w+)' \}", src.split("var columns = [")[1].split("\n]")[0])
    shim = K.Tree.table_shim("HarnessResults_CL", cols, si_rows())
    for title, kind, q in queries(dashboard):
        if title in SI_CHECKS and kind == "logs":
            yield title, shim + plain(q, days, subscription, workspace)


def si_plants(a) -> int:
    dash = Path(a.dashboards) / "health.json"
    bad, seen = 0, set()
    for title, q in si_queries(dash, max(a.days, 30), a.subscription, a.workspace_resource_id):
        seen.add(title)
        what, ok = SI_CHECKS[title]
        if a.print_si:
            print(f"// {title}: {what}\n{q}\n")
            continue
        p = subprocess.run(["az", "monitor", "log-analytics", "query", "--subscription", a.subscription, "-w", a.workspace_id,
                            "--analytics-query", q, "-o", "json"], capture_output=True, text=True)
        if p.returncode != 0:
            bad += 1
            err = re.sub(r"\s+", " ", p.stderr)[-200:]
            print(f"si\t{title}\tERROR\t{err}")
            continue
        rows = json.loads(p.stdout or "[]")
        good = ok(rows)
        bad += not good
        print(f"si\t{title}\t{'OK' if good else 'WRONG'}\t{what}; rows: {json.dumps(rows)[:300]}")
    for title in sorted(set(SI_CHECKS) - seen):
        bad += 1
        print(f"si\t{title}\tERROR\tpanel not on {dash.name}")
    return 1 if bad else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workspace-id", default="", help="the workspace customerId (GUID)")
    ap.add_argument("--subscription", default="")
    ap.add_argument("--workspace-resource-id", default="",
                    help="the workspace resource id (/subscriptions/.../workspaces/NAME), put in for $workspace")
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--dashboards", default=str(ROOT / "harness/azure/dashboards"))
    ap.add_argument("--skip", action="append", default=[], help="a dashboard key (file stem) to leave out")
    ap.add_argument("--si-plants", action="store_true", help="4.0.0: the Self-improvement panels on planted rows")
    ap.add_argument("--print-si", action="store_true", help="print the --si-plants queries, run nothing")
    a = ap.parse_args()
    if a.print_si:
        return si_plants(a)
    if not (a.workspace_id and a.subscription):
        ap.error("--workspace-id and --subscription are required")
    if a.si_plants:
        return si_plants(a)
    errors = 0
    files = [d for d in sorted(Path(a.dashboards).glob("*.json")) if d.stem not in a.skip]
    has_arg = any(kind == "arg" for d in files for _, kind, _ in queries(d))
    arg_ok = not has_arg or subprocess.run(["az", "extension", "show", "-n", "resource-graph", "-o", "none"],
                                           capture_output=True, text=True).returncode == 0

    def run(q: str):
        return subprocess.run(["az", "monitor", "log-analytics", "query", "--subscription", a.subscription,
                               "-w", a.workspace_id, "--analytics-query", q, "-o", "json"],
                              capture_output=True, text=True)

    def run_arg(q: str):
        p = subprocess.run(["az", "graph", "query", "--subscriptions", a.subscription, "--first", "1000",
                            "-q", q, "-o", "json"], capture_output=True, text=True)
        if p.returncode == 0:
            try:
                p.stdout = json.dumps(json.loads(p.stdout or "{}").get("data") or [])
            except (ValueError, AttributeError):
                p.returncode, p.stderr = 1, "unreadable az graph query output"
        return p

    for dash in files:
        need = link_panels(dash)
        for title, kind, q in queries(dash):
            if kind == "arg" and not arg_ok:
                errors += 1
                print(f"{dash.stem}\t{title}\tERROR\tResource Graph panel not run: the az extension resource-graph is "
                      "missing (az extension add -n resource-graph)")
                continue
            p = (run_arg if kind == "arg" else run)(plain(q, a.days, a.subscription, a.workspace_resource_id))
            if p.returncode != 0:
                errors += 1
                msgs = re.findall(r'"message": "([^"]*)"', p.stderr) or [p.stderr.strip()[:200] or f"exit {p.returncode}"]
                print(f"{dash.stem}\t{title}\tERROR\t{msgs[-1][:200]}")
                continue
            rows = json.loads(p.stdout or "[]")
            if need.get(title) and kind == "arg":
                # Resource Graph has no getschema: the columns are read from the first row
                missing = sorted(need[title] - set(rows[0])) if rows else []
                if missing:
                    errors += 1
                    print(f"{dash.stem}\t{title}\tLINKS\tnot in the query output: {', '.join(missing)}")
                    continue
            elif need.get(title):
                # the columns the query returns, even with no rows: getschema reads them from the query
                gs = run(plain(q, a.days, a.subscription, a.workspace_resource_id) + "\n| getschema")
                got = {r.get("ColumnName") for r in json.loads(gs.stdout or "[]")} if gs.returncode == 0 else set(rows[0]) if rows else set()
                missing = sorted(need[title] - got)
                if got and missing:
                    errors += 1
                    print(f"{dash.stem}\t{title}\tLINKS\tnot in the query output: {', '.join(missing)}")
                    continue
            print(f"{dash.stem}\t{title}\t{'DATA' if rows else 'EMPTY'}\t{len(rows)}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
