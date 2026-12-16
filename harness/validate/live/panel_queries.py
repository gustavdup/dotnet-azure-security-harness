#!/usr/bin/env python3
"""Run every Grafana panel query of the three harness dashboards against a Log Analytics
workspace, read-only (T4 of harness/docs/TESTING.md).

  panel_queries.py --workspace-id GUID --subscription SUB [--days 7] [--dashboards DIR]

Grafana macros are replaced so the query runs in Log Analytics as it does on the dashboard with
every list filter on "All": $__timeFilter(col) becomes `col > ago(<days>d)`, $__contains(col, $var)
becomes `true`, and a custom variable (state, show) takes its saved default. Prints one tab-separated row per panel: dashboard, panel title, status, rows.
Status: DATA (rows came back), EMPTY (the query ran, no rows: compare with TO-TEST 9), ERROR (the
query failed: a dashboard bug or a schema mismatch), LINKS (3.3.1: the query ran but does not return a
column that one of the panel's data links names, or its link_* column). Exit 1 when any panel is ERROR or LINKS.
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


def queries(dashboard: Path):
    d = json.loads(dashboard.read_text())
    for p in panels(d):
        for t in p.get("targets") or []:
            q = t.get("query") or (t.get("azureLogAnalytics") or {}).get("query")
            if q:
                for name, val in defaults(d).items():
                    q = re.sub(r"\$\{?" + name + r"\}?\b", val, q)
                yield p.get("title") or f"panel {p.get('id')}", q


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
    """title -> the columns its links need, for panels that have a Log Analytics query."""
    d = json.loads(dashboard.read_text())
    return {(p.get("title") or f"panel {p.get('id')}"): linked_columns(p) for p in panels(d)
            if any((t.get("azureLogAnalytics") or {}).get("query") for t in p.get("targets") or [])}


def plain(q: str, days: int, subscription: str = "") -> str:
    if subscription:
        q = re.sub(r"\$sub\b", subscription, q)
    q = re.sub(r"\$__timeFilter\(([^)]+)\)", rf"\1 > ago({days}d)", q)
    q = re.sub(r"\$__contains\([^)]*\)", "true", q)
    return q


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workspace-id", required=True, help="the workspace customerId (GUID)")
    ap.add_argument("--subscription", required=True)
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--dashboards", default=str(ROOT / "harness/azure/grafana"))
    a = ap.parse_args()
    errors = 0

    def run(q: str):
        return subprocess.run(["az", "monitor", "log-analytics", "query", "--subscription", a.subscription,
                               "-w", a.workspace_id, "--analytics-query", q, "-o", "json"],
                              capture_output=True, text=True)

    for dash in sorted(Path(a.dashboards).glob("dashboard-*.json")):
        need = link_panels(dash)
        for title, q in queries(dash):
            p = run(plain(q, a.days, a.subscription))
            if p.returncode != 0:
                errors += 1
                msgs = re.findall(r'"message": "([^"]*)"', p.stderr) or [p.stderr.strip()[:200] or f"exit {p.returncode}"]
                print(f"{dash.stem}\t{title}\tERROR\t{msgs[-1][:200]}")
                continue
            rows = json.loads(p.stdout or "[]")
            if need.get(title):
                # the columns the query returns, even with no rows: getschema reads them from the query
                gs = run(plain(q, a.days, a.subscription) + "\n| getschema")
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
