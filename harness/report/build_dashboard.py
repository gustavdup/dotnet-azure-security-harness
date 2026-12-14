#!/usr/bin/env python3
"""Build ONE self-contained dashboard.html from result files and the rolling run history.

The no-Azure dashboard. Inline CSS and a few lines of inline JS, no CDN, no external requests,
no fonts or images fetched. It is uploaded as a workflow artefact by the nightly and the
advisory watch, and linked from the job summary. It is never published with GitHub Pages:
on the Team plan, Pages from a private repo is public, which would expose security results.

Data contract: reads only
  --results DIR    *.result files of the current run (harness result-file contract), and
  --history FILE   one or more history JSON files (lists of run records written by
                   `python -m harnesslib aggregate --history ...`; 30 days are kept).

usage: build_dashboard.py --results out/results --history hist/*.json --out out/dashboard.html
"""
from __future__ import annotations

import argparse
import glob
import html
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harnesslib.result import read_dir  # noqa: E402

E = html.escape
WATCH_LIMIT_HOURS = 10  # the advisory watch runs every 4 hours (cron 17 */4 * * *)
COLOUR = {"PASS": "ok", "WARN": "warn", "BLOCK": "err", "FAIL": "err", "INFRA": "err", "NOT_CONFIGURED": "unknown",
          "NOT_RUN": "unknown", "SKIPPED": "err", "MISSING": "err", "CONFIG_ERROR": "err"}


def _ts(s: str) -> datetime | None:
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None


def load_history(paths: list[str]) -> list[dict]:
    out = []
    for pattern in paths:
        for p in sorted(glob.glob(pattern)):
            try:
                data = json.loads(Path(p).read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(data, list):
                out += [r for r in data if isinstance(r, dict) and _ts(r.get("timestamp", ""))]
    seen, uniq = set(), []
    for r in sorted(out, key=lambda r: r["timestamp"]):
        key = (r.get("workflow"), r.get("run_id"), r.get("timestamp"))
        if key not in seen:
            seen.add(key)
            uniq.append(r)
    return uniq


def pill(status: str) -> str:
    s = str(status or "?")
    return f'<span class="pill {COLOUR.get(s, "unknown")}">{E(s)}</span>'


def tile_latest(history: list[dict], results: dict) -> str:
    latest: dict[str, dict] = {}
    for rec in history:
        for c in rec.get("checks") or []:
            latest[c["check_id"]] = {**c, "workflow": rec.get("workflow"), "timestamp": rec.get("timestamp")}
    for cid, r in results.items():  # the current run wins
        shown = "NOT_CONFIGURED" if r.not_configured else r.status
        latest[cid] = {"check_id": cid, "outcome": shown, "reason": r.reason, "workflow": "this run",
                       "timestamp": "now", "new": r.new_findings, "backlog": r.backlog_findings, "owner": ""}
    rows = "".join(
        f"<tr><td>{E(c['check_id'])}</td><td>{pill(c.get('outcome'))}</td><td>{E(str(c.get('workflow', '')))}</td>"
        f"<td>{E(str(c.get('reason', '')))[:160]}</td><td class=num>{E(str(c.get('new', '')))}</td>"
        f"<td class=num>{E(str(c.get('backlog', '')))}</td><td>{E(str(c.get('owner', '')))}</td>"
        f"<td>{E(str(c.get('timestamp', ''))[:16])}</td></tr>"
        for c in sorted(latest.values(), key=lambda c: c["check_id"])
    )
    return ("<table><thead><tr><th>Check</th><th>Status</th><th>Workflow</th><th>Reason</th><th>New</th><th>Backlog</th>"
            f"<th>Owner</th><th>When (UTC)</th></tr></thead><tbody>{rows or '<tr><td colspan=8>No data yet</td></tr>'}</tbody></table>")


def tile_over_time(history: list[dict], now: datetime) -> str:
    days = [(now - timedelta(days=i)).date() for i in range(29, -1, -1)]
    worst_rank = {"PASS": 0, "NOT_CONFIGURED": 0, "WARN": 1, "INFRA": 2, "FAIL": 3, "CONFIG_ERROR": 3}
    by: dict[str, dict] = defaultdict(dict)
    for rec in history:
        d = _ts(rec["timestamp"]).date()
        o = rec.get("overall", "?")
        cur = by[rec.get("workflow", "?")].get(d)
        if cur is None or worst_rank.get(o, 3) > worst_rank.get(cur, 3):
            by[rec.get("workflow", "?")][d] = o
    head = "".join(f"<th class=day title='{d}'>{d.day}</th>" for d in days)
    rows = ""
    for wf in sorted(by):
        cells = "".join(
            f"<td class='cell {COLOUR.get(by[wf].get(d, ''), 'none')}' title='{E(wf)} {d}: {E(by[wf].get(d, 'no run'))}'></td>"
            for d in days)
        rows += f"<tr><td>{E(wf)}</td>{cells}</tr>"
    return (f"<table class=heat><thead><tr><th>Workflow (worst result per day)</th>{head}</tr></thead>"
            f"<tbody>{rows or '<tr><td>No data yet</td></tr>'}</tbody></table>")


def _alerts(history: list[dict]) -> list[dict]:
    out = []
    for rec in history:
        for a in rec.get("alerts") or []:
            out.append({**a, "workflow": rec.get("workflow"), "timestamp": a.get("timestamp") or rec.get("timestamp")})
    return out


def tile_matches(history: list[dict]) -> str:
    matches = [a for a in _alerts(history) if a.get("advisory_id") and a.get("status") == "FAIL"]
    sev_order = ["critical", "high", "medium", "low", "info"]
    comps = sorted({a.get("component_id") or "-" for a in matches})
    grid = Counter((a.get("component_id") or "-", a.get("severity")) for a in matches)
    head = "".join(f"<th>{s}</th>" for s in sev_order)
    rows = "".join(
        f"<tr><td>{E(c)}</td>" + "".join(f"<td class='num {('sev-' + s) if grid[(c, s)] else ''}'>{grid[(c, s)] or ''}</td>" for s in sev_order) + "</tr>"
        for c in comps)
    return (f"<p class=desc>{len(matches)} new advisory matches in the last 30 days.</p>"
            f"<table><thead><tr><th>Component</th>{head}</tr></thead><tbody>{rows or '<tr><td colspan=6>None</td></tr>'}</tbody></table>")


def tile_alerts(history: list[dict]) -> str:
    alerts = [a for a in _alerts(history) if a.get("status") != "PASS" or a.get("state") == "Resolved"]
    deliveries = defaultdict(list)
    for rec in history:
        for d in rec.get("deliveries") or []:
            deliveries[d.get("dedup_key")].append(f"{d.get('channel')}: {d.get('outcome')}"
                                                  + (f" ({d.get('http_status')})" if d.get("http_status") else ""))
    rows = "".join(
        f"<tr data-state='{E(a.get('state') or 'Open')}'><td>{E(str(a.get('timestamp', ''))[:16])}</td>"
        f"<td>{E(a.get('state') or 'Open')}</td><td>{E(a.get('route', ''))}</td><td>{pill(a.get('status'))}</td>"
        f"<td>{E(a.get('severity', ''))}</td><td>{E(a.get('title', ''))[:140]}</td>"
        f"<td>{E('; '.join(deliveries.get(a.get('dedup_key'), [])) or '-')}</td></tr>"
        for a in sorted(alerts, key=lambda a: str(a.get("timestamp")), reverse=True)[:200])
    pages = [a for a in alerts if a.get("route") == "page"]
    return (f"<p class=desc>{len(pages)} pages in the last 30 days. Without Azure, a page is a Teams post only: "
            "no SMS, no voice, no escalation.</p>"
            "<div class=params>State: <label><input type=checkbox class=stf value=Open checked> Open</label> "
            "<label><input type=checkbox class=stf value=Acknowledged checked> Acknowledged</label> "
            "<label><input type=checkbox class=stf value=Resolved> Resolved</label></div>"
            "<table id=alerts><thead><tr><th>When (UTC)</th><th>State</th><th>Route</th><th>Status</th><th>Severity</th>"
            f"<th>Alert</th><th>Delivered</th></tr></thead><tbody>{rows or '<tr><td colspan=7>None</td></tr>'}</tbody></table>")


def tile_heartbeat(history: list[dict], now: datetime) -> str:
    last_any: dict[str, str] = {}
    last_ok: dict[str, str] = {}
    beats: dict[str, str] = {}
    for rec in history:
        wf = rec.get("workflow", "?")
        last_any[wf] = rec["timestamp"]
        if rec.get("overall") in ("PASS", "FAIL"):  # the run completed (FAIL is findings, not a broken run)
            last_ok[wf] = rec["timestamp"]
        for d in rec.get("deliveries") or []:
            if d.get("channel") == "heartbeat":
                beats[wf] = f"{d.get('outcome')} {str(d.get('timestamp', ''))[:16]}"
    rows = ""
    for wf in sorted(last_any):
        ok = _ts(last_ok.get(wf, ""))
        hours = (now - ok).total_seconds() / 3600 if ok else None
        limit = WATCH_LIMIT_HOURS if wf == "advisory-watch" else 26
        late = hours is None or hours > limit
        rows += (f"<tr><td>{E(wf)}</td><td>{E(last_any[wf][:16])}</td><td>{E(last_ok.get(wf, 'never')[:16])}</td>"
                 f"<td>{pill('FAIL' if late else 'PASS')} {'' if hours is None else f'{hours:.1f} h ago'} (limit {limit} h)</td>"
                 f"<td>{E(beats.get(wf, 'not sent (no HEARTBEAT_URL)'))}</td></tr>")
    return ("<table><thead><tr><th>Workflow</th><th>Last run</th><th>Last completed run</th><th>Freshness</th>"
            f"<th>Heartbeat ping</th></tr></thead><tbody>{rows or '<tr><td colspan=5>No data yet</td></tr>'}</tbody></table>")


def _latest_with(history: list[dict], key: str) -> list[dict]:
    """The list from the newest run record that carries the key (the policy view is global)."""
    for rec in reversed(history):
        if key in rec:
            return rec.get(key) or []
    return []


def tile_expiring(history: list[dict]) -> str:
    items = _latest_with(history, "expiring_soon")
    rows = "".join(f"<tr><td>{E(s['id'])}</td><td>{E(s['check'])}</td><td>{E(s['finding'])}</td><td>{E(s['expires'])}</td>"
                   f"<td class=num>{s['days_left']}</td><td>{E(s['owner'])}</td></tr>" for s in items)
    return ("<table><thead><tr><th>Id</th><th>Check</th><th>Finding</th><th>Expires</th><th>Days left</th><th>Owner</th></tr></thead>"
            f"<tbody>{rows or '<tr><td colspan=6>None expiring in the next 14 days</td></tr>'}</tbody></table>")


def tile_warn(history: list[dict]) -> str:
    items = _latest_with(history, "warn_gates")
    rows = "".join(f"<tr><td>{E(g['check_id'])}</td><td>{E(g['mode'])}</td><td>{E(g['flip_date'])}</td>"
                   f"<td class=num>{g['days_left']}</td><td>{E(g['owner'])}</td></tr>" for g in items)
    return ("<table><thead><tr><th>Gate</th><th>Mode</th><th>Blocks from (SAST)</th><th>Days left</th><th>Triage owner</th></tr></thead>"
            f"<tbody>{rows or '<tr><td colspan=5>No gate in warn mode</td></tr>'}</tbody></table>")


CSS = """
:root{--bar:#1b1a19;--page:#fff;--step:#fff;--text:#323130;--line:#edebe9;--accent:#0078d4;--ok:#107c10;--err:#d13438;
--warn:#c19c00;--unknown:#8a8886;--none:#f3f2f1}
@media (prefers-color-scheme:dark){:root{--bar:#0f0f0f;--page:#1b1a19;--step:#252423;--text:#f3f2f1;--line:#3b3a39;
--accent:#2899f5;--ok:#54b054;--err:#f1707b;--warn:#fce100;--none:#323130}}
body{margin:0;background:var(--page);color:var(--text);font:13px "Segoe UI",system-ui,-apple-system,sans-serif}
.topbar{background:var(--bar);color:#fff;padding:8px 16px;font-weight:600}
main{padding:12px 16px;display:grid;grid-template-columns:repeat(auto-fit,minmax(520px,1fr));gap:12px}
section{background:var(--step);border:1px solid var(--line);padding:10px 12px;overflow-x:auto}
section.wide{grid-column:1/-1}h2{font-size:15px;margin:0 0 8px}.desc{margin:0 0 6px;opacity:.8}
table{border-collapse:collapse;width:100%}th,td{border-bottom:1px solid var(--line);padding:3px 6px;text-align:left;vertical-align:top}
.num{text-align:right}.pill{display:inline-block;padding:0 6px;border-radius:8px;color:#fff;font-weight:600;font-size:11px}
.pill.ok{background:var(--ok)}.pill.err{background:var(--err)}.pill.warn{background:var(--warn);color:#000}.pill.unknown{background:var(--unknown)}
.heat td.cell{width:14px;height:14px;padding:0;border:1px solid var(--page)}.cell.ok{background:var(--ok)}.cell.err{background:var(--err)}
.cell.warn{background:var(--warn)}.cell.unknown{background:var(--unknown)}.cell.none{background:var(--none)}.day{font-weight:400;font-size:10px;padding:0 1px}
.sev-critical,.sev-high{color:var(--err);font-weight:600}.sev-medium{color:var(--warn)}.params{margin:4px 0}
footer{padding:8px 16px;opacity:.7;font-size:12px}
"""

JS = """document.querySelectorAll('.stf').forEach(function(c){c.addEventListener('change',f)});
function f(){var on=[].slice.call(document.querySelectorAll('.stf:checked')).map(function(c){return c.value});
document.querySelectorAll('#alerts tbody tr[data-state]').forEach(function(r){r.style.display=on.indexOf(r.dataset.state)<0?'none':''})}f();"""


def build(results_dir: Path | None, history_paths: list[str], now: datetime | None = None, title: str = "Security harness") -> str:
    now = now or datetime.now(timezone.utc)
    history = [r for r in load_history(history_paths) if _ts(r["timestamp"]) >= now - timedelta(days=30)]
    results, _errors = read_dir(results_dir) if results_dir and Path(results_dir).exists() else ({}, [])
    sections = [
        ("wide", "Latest status per check", tile_latest(history, results)),
        ("wide", "Status over time (30 days)", tile_over_time(history, now)),
        ("", "New advisory matches by severity and component", tile_matches(history)),
        ("", "Heartbeat and last completed run per workflow", tile_heartbeat(history, now)),
        ("wide", "Alerts, pages and delivery records", tile_alerts(history)),
        ("", "Suppressions expiring in the next 14 days", tile_expiring(history)),
        ("", "Gates in warn mode", tile_warn(history)),
    ]
    body = "".join(f"<section class='{c}'><h2>{E(t)}</h2>{h}</section>" for c, t, h in sections)
    return (f"<!DOCTYPE html><html lang=en-GB><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<meta http-equiv=Content-Security-Policy content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'\">"
            f"<title>{E(title)}</title><style>{CSS}</style></head><body><div class=topbar>{E(title)} dashboard</div>"
            f"<main>{body}</main><footer>Generated {now:%Y-%m-%d %H:%M} UTC from {len(history)} run records and "
            f"{len(results)} result files. Self-contained: no external requests. Do not publish with GitHub Pages.</footer>"
            f"<script>{JS}</script></body></html>")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--results", type=Path)
    ap.add_argument("--history", action="append", default=[])
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--title", default="Security harness")
    a = ap.parse_args(argv)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(build(a.results, a.history, title=a.title), encoding="utf-8")
    print(f"dashboard written to {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
