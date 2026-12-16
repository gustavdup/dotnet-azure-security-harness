#!/usr/bin/env python3
"""Run every Grafana panel query of the three harness dashboards against a Log Analytics
workspace, read-only (T4 of harness/docs/TESTING.md).

  panel_queries.py --workspace-id GUID --subscription SUB [--days 7] [--dashboards DIR]

Grafana macros are replaced so the query runs in Log Analytics as it does on the dashboard with
every list filter on "All": $__timeFilter(col) becomes `col > ago(<days>d)`, $__contains(col, $var)
becomes `true`, and a custom variable (state, show) takes its saved default. Prints one tab-separated row per panel: dashboard, panel title, status, rows.
Status: DATA (rows came back), EMPTY (the query ran, no rows: compare with TO-TEST 9), ERROR (the
query failed: a dashboard bug or a schema mismatch). Exit 1 when any panel is ERROR.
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


def plain(q: str, days: int) -> str:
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
    for dash in sorted(Path(a.dashboards).glob("dashboard-*.json")):
        for title, q in queries(dash):
            p = subprocess.run(["az", "monitor", "log-analytics", "query", "--subscription", a.subscription,
                                "-w", a.workspace_id, "--analytics-query", plain(q, a.days), "-o", "json"],
                               capture_output=True, text=True)
            if p.returncode != 0:
                errors += 1
                msgs = re.findall(r'"message": "([^"]*)"', p.stderr) or [p.stderr.strip()[:200] or f"exit {p.returncode}"]
                print(f"{dash.stem}\t{title}\tERROR\t{msgs[-1][:200]}")
                continue
            rows = json.loads(p.stdout or "[]")
            print(f"{dash.stem}\t{title}\t{'DATA' if rows else 'EMPTY'}\t{len(rows)}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
