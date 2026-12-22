#!/usr/bin/env python3
"""Build ONE self-contained dashboard.html from result files and the rolling run history.

The no-Azure dashboard. Inline CSS and a few lines of inline JS, no CDN, no external requests,
no fonts or images fetched. It is uploaded as a workflow artefact by the nightly and the
advisory watch, and linked from the job summary. It is never published with GitHub Pages:
on the Team plan, Pages from a private repo is public, which would expose security results.

Data contract: reads only
  --results DIR    *.result files of the current run (harness result-file contract), and
  --history FILE   one or more history JSON files (lists of run records written by
                   `python -m harnesslib history ...`; 30 days are kept).

In a workflow run (GITHUB_RUN_ID set) the status of each check comes from the run records only:
those are the verdict's outcomes. The raw result files of the run are shown only for a local run
with no record of it (3.3.0 final, R3-10): a result file says PASS where the verdict said BLOCK
(result_tampered), WARN (warn mode) or refused a BASELINE.

usage: build_dashboard.py --results out/results --history hist/*.json --out out/dashboard.html
"""
from __future__ import annotations

import argparse
import glob
import html
import json
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))

from harnesslib import harness_version, paths  # noqa: E402
from harnesslib.result import read_dir  # noqa: E402

E = html.escape
WATCH_LIMIT_HOURS = 10  # the advisory watch runs every 4 hours (cron 17 */4 * * *)
CENTRAL_WATCH_LIMIT_HOURS = 30  # the harness repo runs its own watch once a day (estate.CENTRAL_WATCH_MAX_HOURS)
COMPLETED = ("PASS", "FAIL", "BASELINE")  # a run that completed (FAIL is findings; BASELINE a first run, R3-14)
COLOUR = {"PASS": "ok", "WARN": "warn", "BLOCK": "err", "FAIL": "err", "ERROR": "err", "NOT_CONFIGURED": "unknown",
          "NOT_RUN": "unknown", "SKIPPED": "err", "MISSING": "err", "CONFIG_ERROR": "err", "BEHIND": "info",
          "NOT_TRACKED": "unknown", "BASELINE": "info"}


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


def tile_latest(history: list[dict], results: dict, run_id: str | None = None) -> str:
    """run_id: this workflow run (GITHUB_RUN_ID). Set, the run records are the only source: the
    verdict's outcome, never the raw result file. Not set (a local run), the result files of this
    run are shown over the history."""
    latest: dict[str, dict] = {}
    for rec in history:
        for c in rec.get("checks") or []:
            latest[c["check_id"]] = {**c, "workflow": rec.get("workflow"), "timestamp": rec.get("timestamp")}
    for cid, r in ({} if run_id else results).items():  # a local run: its result files win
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
    worst_rank = {"PASS": 0, "NOT_CONFIGURED": 0, "BASELINE": 1, "WARN": 1, "ERROR": 2, "FAIL": 3, "CONFIG_ERROR": 3}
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


def workflow_limit_hours(wf: str, central: bool) -> int:
    """Hours since the last completed run before a workflow counts as late. The repo watch runs every
    4 hours (once a day in the harness repo); the estate watch every 4 hours in the harness repo
    (3.4.0); every nightly (repo-nightly, estate-github, estate-azure) once a day."""
    if wf == "repo-watch":
        return CENTRAL_WATCH_LIMIT_HOURS if central else WATCH_LIMIT_HOURS
    if wf == "estate-watch":
        return WATCH_LIMIT_HOURS
    return 26


def tile_heartbeat(history: list[dict], now: datetime) -> str:
    last_any: dict[str, str] = {}
    last_ok: dict[str, str] = {}
    beats: dict[str, str] = {}
    for rec in history:
        wf = rec.get("workflow", "?")
        last_any[wf] = rec["timestamp"]
        if rec.get("overall") in COMPLETED:  # the run completed (FAIL is findings, not a broken run)
            last_ok[wf] = rec["timestamp"]
        for d in rec.get("deliveries") or []:
            if d.get("channel") == "heartbeat":
                beats[wf] = f"{d.get('outcome')} {str(d.get('timestamp', ''))[:16]}"
    rows = ""
    for wf in sorted(last_any):
        ok = _ts(last_ok.get(wf, ""))
        hours = (now - ok).total_seconds() / 3600 if ok else None
        limit = workflow_limit_hours(wf, paths.is_central())
        late = hours is None or hours > limit
        rows += (f"<tr><td>{E(wf)}</td><td>{E(last_any[wf][:16])}</td><td>{E(last_ok.get(wf, 'never')[:16])}</td>"
                 f"<td>{pill('FAIL' if late else 'PASS')} {'' if hours is None else f'{hours:.1f} h ago'} (limit {limit} h)</td>"
                 f"<td>{E(beats.get(wf, 'not recorded here (sent after this page is built; see UptimeRobot)'))}</td></tr>")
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
                   f"<td class=num>{E(str(s['days_left']))}</td><td>{E(s['owner'])}</td></tr>" for s in items)
    return ("<table><thead><tr><th>Id</th><th>Check</th><th>Finding</th><th>Expires</th><th>Days left</th><th>Owner</th></tr></thead>"
            f"<tbody>{rows or '<tr><td colspan=6>None expiring in the next 14 days</td></tr>'}</tbody></table>")


def tile_warn(history: list[dict]) -> str:
    items = _latest_with(history, "warn_gates")
    rows = "".join(f"<tr><td>{E(g['check_id'])}</td><td>{E(g['mode'])}</td><td>{E(g['flip_date'])}</td>"
                   f"<td class=num>{E(str(g['days_left']))}</td><td>{E(g['owner'])}</td></tr>" for g in items)
    return ("<table><thead><tr><th>Gate</th><th>Mode</th><th>Blocks from (local time)</th><th>Days left</th><th>Triage owner</th></tr></thead>"
            f"<tbody>{rows or '<tr><td colspan=5>No gate in warn mode</td></tr>'}</tbody></table>")


def _num(v) -> str:
    return "-" if v is None or v == "" else E(str(v))


def tile_versions(history: list[dict]) -> str:
    """Versions and updates (HX-VERSIONS): tiles, update jobs and pinned components."""
    ver = None
    for rec in reversed(history):
        if isinstance(rec.get("versions"), dict):
            ver, when = rec["versions"], rec.get("timestamp", "")
            break
    installed = harness_version()
    if ver is None:
        return (f"<div class=tiles><div class='tile info'><div class=t-title>Harness version</div><div class=t-big>v{E(installed)}</div>"
                "<div class=t-sub>CHANGELOG.md</div></div></div>"
                "<p class=desc>No HX-VERSIONS data yet: it is written by the repo-nightly run.</p>")
    sm = ver.get("summary") or {}
    comps, jobs, tokens = ver.get("components") or [], ver.get("jobs") or [], ver.get("tokens") or []
    sec = [c for c in comps if c.get("state") == "FAIL"]
    jobs_ok = sum(1 for j in jobs if j.get("state") in ("PASS", "WARN"))
    tiles = [
        ("info", "Harness version", f"v{installed}", f"HX-VERSIONS ran on v{ver.get('harness_version', '?')}, {str(when)[:16]} UTC"),
        ("warn" if sm.get("behind") else "ok", "Components behind", str(sm.get("behind", 0)), f"of {sm.get('tracked', 0)} tracked components"),
        ("err" if sec else "ok", "Security update waiting", str(len(sec)), sec[0]["name"] if sec else "none"),
        ("ok" if jobs and jobs_ok == len(jobs) else "err", "Update jobs ran", f"{jobs_ok} of {len(jobs)}", "a successful run in the last 8 days"),
    ]
    tiles_html = "<div class=tiles>" + "".join(
        f"<div class='tile {c}'><div class=t-title>{E(t)}</div><div class=t-big>{E(b)}</div><div class=t-sub>{E(sub)}</div></div>"
        for c, t, b, sub in tiles) + "</div>"
    jrows = "".join(
        f"<tr><td>{E(j.get('name', ''))}</td><td>{E(j.get('covers', ''))}</td><td>{E(j.get('schedule', ''))}</td>"
        f"<td>{E(j.get('last_success') or 'never')}</td><td class=num>{_num(j.get('open_prs'))}</td><td>{E(j.get('auto_merge', ''))}</td>"
        f"<td>{pill(j.get('state'))} {E(j.get('note', ''))}</td></tr>" for j in jobs)
    crows = "".join(
        f"<tr data-state='{E(c.get('state', ''))}'><td>{E(c.get('name', ''))}"
        + (f"<div class=desc>{E(c.get('note'))}</div>" if c.get("note") else "")
        + f"</td><td>{E(c.get('type', ''))}</td><td><code>{E(c.get('pinned', ''))}</code></td><td><code>{E(c.get('latest') or '-')}</code></td>"
        f"<td class=num>{_num(c.get('days_behind'))}</td><td>{E(c.get('updated_by', ''))}</td><td>{E(c.get('pending_pr') or '-')}</td>"
        f"<td>{pill(c.get('state'))}</td></tr>" for c in comps)
    trows = "".join(f"<tr><td>{E(t.get('name', ''))}</td><td>{E(t.get('expires') or '-')}</td><td class=num>{_num(t.get('days_left'))}</td>"
                    f"<td>{pill(t.get('state'))} {E(t.get('note', ''))}</td></tr>" for t in tokens)
    inv = "".join(f"<li>{E(p)}</li>" for p in ver.get("inventory") or [])
    return (tiles_html
            + "<h3>Update jobs</h3><p class=desc>Dependabot must run every week: a missed run is a failure, not silence. "
              "Auto-merge is a choice per update job in harness/config/updates.yml (off unless switched on).</p>"
            + "<table><thead><tr><th>Update job</th><th>Covers</th><th>Schedule</th><th>Last successful run (UTC)</th><th>Open PRs</th>"
              f"<th>Auto-merge</th><th>State</th></tr></thead><tbody>{jrows or '<tr><td colspan=7>No update jobs</td></tr>'}</tbody></table>"
            + "<h3>Pinned components</h3><p class=desc>Everything the harness runs, from harness/versions.yml. "
              "BEHIND: a newer release exists. NOT_TRACKED: no lookup source (the note says why).</p>"
            + "<div class=params>Show: <select id=verSel><option value=attention selected>Needs attention</option>"
              "<option value=all>All</option></select></div>"
            + "<table id=verGrid><thead><tr><th>Component</th><th>Type</th><th>Pinned</th><th>Latest</th><th>Days behind</th>"
              f"<th>Updated by</th><th>Pending PR</th><th>State</th></tr></thead><tbody>{crows or '<tr><td colspan=8>None</td></tr>'}</tbody></table>"
            + (f"<h3>Reader tokens</h3><table><thead><tr><th>Secret</th><th>Expires</th><th>Days left</th><th>State</th></tr></thead>"
               f"<tbody>{trows}</tbody></table>" if tokens else "")
            + (f"<h3>Inventory drift</h3><ul>{inv}</ul>" if inv else ""))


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
.cell.warn{background:var(--warn)}.cell.unknown{background:var(--unknown)}.cell.info{background:var(--accent)}.cell.none{background:var(--none)}.day{font-weight:400;font-size:10px;padding:0 1px}
.sev-critical,.sev-high{color:var(--err);font-weight:600}.sev-medium{color:var(--warn)}.params{margin:4px 0}
footer{padding:8px 16px;opacity:.7;font-size:12px}h3{font-size:13px;margin:12px 0 4px}
.pill.info{background:var(--accent)}.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:8px;margin-bottom:8px}
.tile{border:1px solid var(--line);border-left:4px solid var(--unknown);padding:6px 10px}.tile.ok{border-left-color:var(--ok)}
.tile.err{border-left-color:var(--err)}.tile.warn{border-left-color:var(--warn)}.tile.info{border-left-color:var(--accent)}
.t-title{font-size:12px;opacity:.8}.t-big{font-size:22px;font-weight:600}.t-sub{font-size:11px;opacity:.8}
"""

JS = """document.querySelectorAll('.stf').forEach(function(c){c.addEventListener('change',f)});
function f(){var on=[].slice.call(document.querySelectorAll('.stf:checked')).map(function(c){return c.value});
document.querySelectorAll('#alerts tbody tr[data-state]').forEach(function(r){r.style.display=on.indexOf(r.dataset.state)<0?'none':''})}f();
var vs=document.getElementById('verSel');function v(){var all=vs&&vs.value==='all';
document.querySelectorAll('#verGrid tbody tr[data-state]').forEach(function(r){var ok=['PASS','BEHIND','NOT_TRACKED'].indexOf(r.dataset.state)>=0;
r.style.display=(all||!ok)?'':'none'})}if(vs){vs.addEventListener('change',v);v();}"""


def build(results_dir: Path | None, history_paths: list[str], now: datetime | None = None, title: str = "Security harness",
          run_id: str | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    run_id = run_id if run_id is not None else (os.environ.get("GITHUB_RUN_ID") or None)
    history = [r for r in load_history(history_paths) if _ts(r["timestamp"]) >= now - timedelta(days=30)]
    results, _errors = read_dir(results_dir) if results_dir and Path(results_dir).exists() else ({}, [])
    sections = [
        ("wide", "Latest status per check", tile_latest(history, results, run_id)),
        ("wide", "Status over time (30 days)", tile_over_time(history, now)),
        ("", "New advisory matches by severity and component", tile_matches(history)),
        ("", "Heartbeat and last completed run per workflow", tile_heartbeat(history, now)),
        ("wide", "Alerts, pages and delivery records", tile_alerts(history)),
        ("", "Suppressions expiring in the next 14 days", tile_expiring(history)),
        ("", "Gates in warn mode", tile_warn(history)),
        ("wide", "Versions and updates", tile_versions(history)),
    ]
    body = "".join(f"<section class='{c}'><h2>{E(t)}</h2>{h}</section>" for c, t, h in sections)
    return (f"<!DOCTYPE html><html lang=en-GB><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<meta http-equiv=Content-Security-Policy content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'\">"
            f"<title>{E(title)}</title><style>{CSS}</style></head><body><div class=topbar>{E(title)} dashboard, harness v{E(harness_version())}</div>"
            f"<main>{body}</main><footer>Generated {now:%Y-%m-%d %H:%M} UTC from {len(history)} run records and "
            f"{len(results)} result files. Harness v{E(harness_version())}. Self-contained: no external requests. Do not publish with GitHub Pages.</footer>"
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
