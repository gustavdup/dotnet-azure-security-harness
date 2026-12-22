#!/usr/bin/env python3
"""Drift of harness-owned resources (3.4.0, plan 2.8, decision D9), used by lib/drift.sh.

After a successful apply, setup reads the deployed resources back and keeps a canonical form of each
(the "baseline") in a deployment record, harness-<step>-drift: an ARM deployment of an empty template
whose output holds the baseline. Group V: no Tags API write (it pages W-4); a deployment record with
no resources writes only Microsoft.Resources/deployments/write, which nothing watches. The next plan
reads the resources again: a canonical form that differs from the baseline was changed outside setup.
Hashing what Azure returns both times (not what the template asks for) keeps Azure's own normalising
out of it. A convenience, not a security control (W-4 is the control).

  drift.py canon KIND RAW.json NAME...     canonical forms of the named resources, as JSON (stdout)
  drift.py compare BASELINE.json NOW.json  the findings, as JSON (stdout)
  drift.py table FINDINGS.json             the plan's text table
  drift.py html FINDINGS.json OUT STEP INSTALL VERSION   a self-contained local HTML report (mode 600)

KIND: rule (az monitor scheduled-query list -o json), dashboard ({name: az resource show of its
dashboardDefinitions/default}), actiongroup (az monitor action-group list -o json). An action group's
receivers are hashed and never printed. Standard library only; reads no setup.env.

Input that is not JSON (az printed a question or a warning into the file) ends in one line on stderr and
exit 2, never a traceback; drift.sh then refuses or warns with the cause (3.4.0 round 4 B1).

Changing a canonical form (3.4.0 round 4 N3): the baseline in a record is the form made by the release
that deployed it (the record keeps "version"). A release that changes a canon_* function must compare a
record written by an older version in the old form (keep the old function and pick it by the record's
version), or ship with "run once with --overwrite-drift" under "Upgrading from" in the CHANGELOG;
otherwise every install reports drift at its first plan of upgrade.
"""
from __future__ import annotations

import difflib
import hashlib
import html
import json
import os
import sys
from datetime import datetime, timezone

SCALARS = ("displayName", "enabled", "severity", "evaluationFrequency", "windowSize", "autoMitigate")
FIELD_LABEL = {"displayName": "display name", "enabled": "enabled", "severity": "severity",
               "evaluationFrequency": "runs every", "windowSize": "looks back", "autoMitigate": "resolves by itself",
               "query": "query", "condition": "condition", "actionGroups": "action groups", "scopes": "scope",
               "receivers": "receivers", "shortName": "short name", "title": "title", "settings": "dashboard settings",
               "panels": "panels"}


def sha(value) -> str:
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def props(obj: dict) -> dict:
    """az returns rules and action groups flattened; ARM GETs nest them under properties."""
    p = dict(obj.get("properties") or {})
    for k, v in obj.items():
        if k != "properties":
            p.setdefault(k, v)
    return p


def last(path: str) -> str:
    return str(path).rstrip("/").rsplit("/", 1)[-1].lower()


def canon_rule(obj: dict) -> dict:
    p = props(obj)
    crit = (p.get("criteria") or {}).get("allOf") or []
    queries = "\n".join(str(c.get("query") or "").replace("\r\n", "\n").strip() for c in crit)
    cond = [{k: c.get(k) for k in ("operator", "threshold", "timeAggregation", "dimensions", "failingPeriods")} for c in crit]
    fields = {k: p.get(k) for k in SCALARS}
    fields["query"] = queries
    fields["condition"] = json.dumps(cond, sort_keys=True, separators=(",", ":"))
    fields["actionGroups"] = sorted(last(a) for a in ((p.get("actions") or {}).get("actionGroups") or []))
    fields["scopes"] = sorted(last(s) for s in (p.get("scopes") or []))
    return {"kind": "rule", "fields": fields}


def canon_actiongroup(obj: dict) -> dict:
    p = props(obj)
    # A receiver's status (NotSpecified, Enabled, Disabled) changes when its owner confirms an e-mail
    # address or unsubscribes, not when someone edits the group: it is left out of the hash.
    receivers = {k: [{f: v for f, v in r.items() if f != "status"} if isinstance(r, dict) else r for r in p.get(k) or []]
                 for k in sorted(p) if k.endswith("Receivers")}
    return {"kind": "action group",
            "fields": {"shortName": p.get("groupShortName") or p.get("shortName"), "enabled": p.get("enabled"),
                       "receivers": sha(receivers)}}


def _panels(panels, out: dict) -> None:
    for panel in panels or []:
        title = str(panel.get("title") or f"panel {panel.get('id', '?')}")
        key, n = title, 2
        while key in out:
            key, n = f"{title} #{n}", n + 1
        inner = {k: v for k, v in panel.items() if k != "panels"}
        out[key] = sha(inner)
        _panels(panel.get("panels"), out)


def canon_dashboard(obj: dict) -> dict:
    p = props(obj)
    data = p.get("serializedData")
    if isinstance(data, str):
        data = json.loads(data) if data.strip() else {}
    data = dict(data or {})
    for volatile in ("version", "id", "iteration"):
        data.pop(volatile, None)
    panels: dict = {}
    _panels(data.get("panels"), panels)
    settings = {k: v for k, v in data.items() if k != "panels"}
    return {"kind": "dashboard", "fields": {"title": data.get("title"), "settings": sha(settings), "panels": panels}}


def canon(kind: str, raw, names: list[str]) -> dict:
    """{name: canonical} for every named resource found in raw (a missing one is left out)."""
    want = {n.lower(): n for n in names}
    out = {}
    if kind == "dashboard":
        for name, obj in (raw or {}).items():
            if name.lower() in want and obj:
                out[want[name.lower()]] = canon_dashboard(obj)
        return out
    fn = {"rule": canon_rule, "actiongroup": canon_actiongroup}[kind]
    for obj in raw or []:
        name = str(obj.get("name", ""))
        if name.lower() in want:
            out[want[name.lower()]] = fn(obj)
    return out


def compare(baseline: dict, now: dict) -> list[dict]:
    """Every resource of the baseline: changed (with the fields) or missing. A resource only in now is not drift."""
    findings = []
    for name in sorted(baseline):
        before = baseline[name]
        kind = before.get("kind", "?")
        if name not in now:
            findings.append({"name": name, "kind": kind, "state": "missing", "changes": []})
            continue
        b, a = before.get("fields", {}), now[name].get("fields", {})
        changes = []
        for field in sorted(set(b) | set(a), key=lambda f: list(FIELD_LABEL).index(f) if f in FIELD_LABEL else 99):
            if field == "panels":
                bp, ap = b.get(field) or {}, a.get(field) or {}
                changed = sorted(k for k in bp if k in ap and bp[k] != ap[k])
                added, removed = sorted(set(ap) - set(bp)), sorted(set(bp) - set(ap))
                for label, titles in (("panels changed", changed), ("panels added", added), ("panels removed", removed)):
                    if titles:
                        changes.append({"field": label, "before": "", "now": ", ".join(titles)})
                continue
            if b.get(field) == a.get(field):
                continue
            if field in ("receivers", "settings"):
                changes.append({"field": FIELD_LABEL[field], "before": "", "now": "changed"})
            else:
                changes.append({"field": FIELD_LABEL.get(field, field), "before": b.get(field), "now": a.get(field)})
        if changes:
            findings.append({"name": name, "kind": kind, "state": "changed", "changes": changes})
    return findings


def short(v, width: int = 40) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, list):
        v = ", ".join(map(str, v)) or "(none)"
    v = "(empty)" if v is None or v == "" else str(v)
    v = " ".join(v.split())
    return v if len(v) <= width else v[: width - 3] + "..."


def summary(c: dict) -> str:
    f = c["field"]
    if f == "query":
        n = sum(1 for l in difflib.ndiff(str(c["before"]).splitlines(), str(c["now"]).splitlines()) if l[:1] in "+-")
        return f"query changed ({n} line{'s' if n != 1 else ''} added or removed)"
    if f == "condition":
        return "condition changed (threshold, dimensions or periods)"
    if f.startswith("panels") or c["now"] == "changed":
        return f"{f}: {c['now']}"
    return f"{f}: {short(c['before'], 24)} -> {short(c['now'], 24)}"


def table(findings: list[dict]) -> str:
    rows = []
    for f in findings:
        what = "deleted outside setup (this run creates it again)" if f["state"] == "missing" else "; ".join(map(summary, f["changes"]))
        rows.append((f["name"], f["kind"], what))
    w1 = max([len("resource")] + [len(r[0]) for r in rows])
    w2 = max([len("kind")] + [len(r[1]) for r in rows])
    out = [f"   {'resource'.ljust(w1)}  {'kind'.ljust(w2)}  what changed"]
    out += [f"   {a.ljust(w1)}  {b.ljust(w2)}  {c}" for a, b, c in rows]
    return "\n".join(out)


CSS = """body{font:14px/1.45 system-ui,sans-serif;margin:2rem;color:#1b1f24;background:#fff}
h1{font-size:1.3rem}table{border-collapse:collapse;width:100%;margin:1rem 0}
th,td{border:1px solid #d0d7de;padding:.4rem .6rem;text-align:left;vertical-align:top}
th{background:#f6f8fa}.changed{color:#9a6700;font-weight:600}.missing{color:#cf222e;font-weight:600}
pre{background:#f6f8fa;padding:.6rem;overflow:auto;font-size:12px}.add{color:#1a7f37}.del{color:#cf222e}
.note{background:#fff8c5;border:1px solid #d4a72c;padding:.6rem;border-radius:4px}"""


def diff_html(before: str, now: str) -> str:
    lines = []
    for l in difflib.unified_diff(str(before).splitlines(), str(now).splitlines(), "deployed by setup", "now", lineterm="", n=2):
        cls = "add" if l.startswith("+") and not l.startswith("+++") else "del" if l.startswith("-") and not l.startswith("---") else ""
        lines.append(f'<span class="{cls}">{html.escape(l)}</span>' if cls else html.escape(l))
    return "<pre>" + "\n".join(lines) + "</pre>"


def html_report(findings: list[dict], step: str, install: str, version: str) -> str:
    e = html.escape
    when = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    rows = []
    for f in findings:
        if f["state"] == "missing":
            rows.append(f'<tr><td>{e(f["name"])}</td><td>{e(f["kind"])}</td><td class="missing">deleted</td>'
                        f'<td colspan="3">deleted outside setup; this run creates it again</td></tr>')
            continue
        for i, c in enumerate(f["changes"]):
            head = (f'<td rowspan="{len(f["changes"])}">{e(f["name"])}</td><td rowspan="{len(f["changes"])}">{e(f["kind"])}</td>'
                    f'<td rowspan="{len(f["changes"])}" class="changed">changed</td>') if i == 0 else ""
            if c["field"] == "query":
                cell = f'<td colspan="2">{diff_html(c["before"], c["now"])}</td>'
            else:
                cell = f'<td>{e(short(c["before"], 200))}</td><td>{e(short(c["now"], 400))}</td>'
            rows.append(f"<tr>{head}<td>{e(c['field'])}</td>{cell}</tr>")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Harness drift: {e(install)} {e(step)}</title><style>{CSS}</style></head><body>
<h1>Harness-owned resources changed outside setup</h1>
<p>Install <b>{e(install)}</b>, step <b>{e(step)}</b>, harness {e(version)}, read {e(when)}.
Each row is a change made in the portal (or by another tool) since setup last deployed the resource.</p>
<table><tr><th>resource</th><th>kind</th><th>state</th><th>field</th><th>deployed by setup</th><th>now</th></tr>
{''.join(rows)}</table>
<p class="note">The next <code>harness/azure/setup.sh {e(step)}</code> or <code>upgrade</code> would set these back, so it stops
until you choose: keep a change as your own rule or dashboard (harness/azure/estate/README.md, the team's part, which
upgrade never touches), then run again with <code>--overwrite-drift</code>; or just run with <code>--overwrite-drift</code>
to set them back. Action group receivers are never shown (setup.env holds them).</p>
</body></html>
"""


def main(argv: list[str]) -> int:
    try:
        return _main(argv)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        print(f"drift.py: not JSON ({exc.msg if isinstance(exc, json.JSONDecodeError) else exc.reason}): "
              "az printed something else (a question or a warning?) into the file", file=sys.stderr)
        return 2


def _main(argv: list[str]) -> int:
    mode = argv[1] if len(argv) > 1 else ""
    if mode == "canon":
        raw_text = open(argv[3], encoding="utf-8").read().strip()
        raw = json.loads(raw_text) if raw_text else ([] if argv[2] != "dashboard" else {})
        print(json.dumps(canon(argv[2], raw, argv[4:]), sort_keys=True))
    elif mode == "compare":
        baseline = json.load(open(argv[2], encoding="utf-8"))
        now = json.load(open(argv[3], encoding="utf-8"))
        print(json.dumps(compare(baseline.get("resources", baseline) if isinstance(baseline, dict) else {}, now)))
    elif mode == "table":
        print(table(json.load(open(argv[2], encoding="utf-8"))))
    elif mode == "html":
        findings = json.load(open(argv[2], encoding="utf-8"))
        out = argv[3]
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(html_report(findings, argv[4], argv[5], argv[6]))
        os.chmod(out, 0o600)
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
