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


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workspace-id", required=True, help="the workspace customerId (GUID)")
    ap.add_argument("--subscription", required=True)
    ap.add_argument("--workspace-resource-id", default="",
                    help="the workspace resource id (/subscriptions/.../workspaces/NAME), put in for $workspace")
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--dashboards", default=str(ROOT / "harness/azure/dashboards"))
    ap.add_argument("--skip", action="append", default=[], help="a dashboard key (file stem) to leave out")
    a = ap.parse_args()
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
