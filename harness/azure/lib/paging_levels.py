#!/usr/bin/env python3
"""Paging levels (3.4.0): which alert-routes.yml items page by call, by text, or only notify.

harness/config/alert-routes.yml is the one place: each wake_up item has `level: call` (voice, SMS and
e-mail, action group ag-<stem>-page) or `level: text` (SMS and e-mail, ag-<stem>-page-text); every
not_wake_up item is notify (Teams and e-mail, ag-<stem>-notify). The Azure rule templates name their
item and take the map this script prints, so no template says on its own whether it pages.

  paging_levels.py [--routes FILE] --check              problems, one per line; exit 1 on any
  paging_levels.py [--routes FILE] --json [--no-sms]    {"W-1": "call", ...}: the wake_up items, effective
  paging_levels.py [--routes FILE] --table [--no-sms]   ITEM<TAB>LEVEL<TAB>EFFECTIVE per wake_up item
  paging_levels.py [--routes FILE] --has LEVEL          exit 0 when any wake_up item has that level
  paging_levels.py [--routes FILE] --deployed RULES.json STEM call=AG text=AG notify=AG [--no-sms]
                                                        per deployed paging rule: NAME<TAB>ITEM<TAB>WANT<TAB>HAS<TAB>ok|MISMATCH
                                                        (RULES.json: az monitor scheduled-query list plus activity-log
                                                        alert list plus metrics alert list, one JSON array)

--no-sms: the install has no on-call SMS number, so the text group is not created and every text item
pages as call (EFFECTIVE). Standard library only (setup machines have no PyYAML): the reader below
understands the two list forms alert-routes.yml uses (block entries and one-line { ... } entries); a
test keeps it equal to a YAML parser on the shipped files.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
ROUTES = ROOT / "harness" / "config" / "alert-routes.yml"
PAGE_LEVELS = ("call", "text")
LEVELS = PAGE_LEVELS + ("notify",)
LISTS = ("wake_up", "not_wake_up")

_FLOW_PAIR = re.compile(r"""\s*([A-Za-z_][\w-]*)\s*:\s*("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^,}]*?)\s*(?:,|$)""")


# Every rule that follows an alert-routes.yml item, by rule suffix (alert-<stem>-<suffix>; a suffix
# ending in "-" is a prefix), and that item. A test keeps it equal to the item each Bicep rule names.
# The first block pages by default; the second notifies by default and pages once the team moves its
# item to wake_up (status and the live check then compare it too).
RULE_ITEMS = {
    "w1-privileged-role-added": "W-1",
    "w2-app-credential-added": "W-2",
    "w3-app-changed-outside-pipeline": "W-3",
    "w4-monitoring-changed": "W-4",
    "w4c-activity-export-changed": "W-4c",
    "w5-site-down-": "W-5",          # prefix: one web test alert per production URL
    "w6-exploited-vulnerability": "W-6",
    "exploited-vulnerability-overdue": "W-6",
    "v3b-vpn-success-after-failures": "V-3b",
    "v6b-firewall-admin-login-outside-countries": "V-6b",
    # notify by default
    "n3-exposed-": "N-3",            # prefix: one web test alert per exposure URL
    "n4-user-or-guest-added": "N-4",
    "n5-role-assigned": "N-5",
    "n6-key-vault-access-changed": "N-6",
    "n8-app-or-consent-added": "N-8",
    "w4b-entra-audit-log-silent": "W-4b",
    "w4c-activity-log-silent": "W-4c-silent",
    "v0-vpn-source-silent": "V-0",
    "v1-vpn-country-not-allowed": "V-1",
    "v2-vpn-impossible-travel": "V-2",
    "v3-vpn-repeated-failures": "V-3",
    "v4-vpn-outside-work-hours": "V-4",
    "v5-vpn-unmanaged-device": "V-5",
    "v6-vpn-admin-user-signin": "V-6",
    # 4.0.0 self-improvement (github/alerts.bicep)
    "si1-guard-violation": "SI-1",
    "si2-misuse": "SI-2",
    "si3-cap-reached": "SI-3",
    "si3-stops-this-week": "SI-3",
    "si4-weekly-run-missed": "SI-4",
    "si5-drill-not-blocked": "SI-5",
}
# The items some rule follows: only these can be moved to wake_up (any other id there would print as
# paging and change nothing).
FOLLOWED = frozenset(RULE_ITEMS.values())
# The items the paging rules of a default install follow: each must be listed in alert-routes.yml
# (wake_up or not_wake_up), so a typo or a removed entry never turns its rule into notify unnoticed.
REQUIRED = frozenset({"W-1", "W-2", "W-3", "W-4", "W-4c", "W-5", "W-6", "V-3b", "V-6b"})


def rule_item(name: str, stem: str) -> str | None:
    pre = f"alert-{stem}-".lower()
    n = name.lower()
    if not n.startswith(pre):
        return None
    suffix = n[len(pre):]
    for s, item in RULE_ITEMS.items():
        if suffix == s or (s.endswith("-") and suffix.startswith(s)):
            return item
    return None


def _groups_of(rule: dict) -> list[str]:
    """Action group names of a scheduled query rule, Activity Log alert or metric alert (az list output)."""
    p = rule.get("properties") if isinstance(rule.get("properties"), dict) else rule
    acts = p.get("actions") or {}
    ids = []
    if isinstance(acts, dict):
        ids += list(acts.get("actionGroups") or [])
        ids += [a.get("actionGroupId") for a in acts.get("actionGroups") or [] if isinstance(a, dict)]
    elif isinstance(acts, list):
        ids += [a.get("actionGroupId") for a in acts if isinstance(a, dict)]
    return sorted({str(i).rstrip("/").split("/")[-1].lower() for i in ids if isinstance(i, str) and i})


def deployed(rules: list[dict], stem: str, groups: dict[str, str], lv: dict[str, str]) -> list[tuple]:
    """(name, item, wanted level, deployed level, ok) per deployed rule that follows a wake_up item."""
    by_group = {v.lower(): k for k, v in groups.items() if v}
    if groups.get("text", "").lower() == groups.get("call", "").lower():
        by_group[groups["call"].lower()] = "call"
    out = []
    for r in rules:
        name = r.get("name") or ""
        item = rule_item(name, stem)
        if not item:
            continue
        want = lv.get(item, "notify")
        has = [by_group.get(g, g) for g in _groups_of(r)]
        got = ",".join(has) or "none"
        if want == got == "notify" and item not in REQUIRED:
            continue                     # a notify rule at notify: nothing to show
        out.append((name, item, want, got, got == want))
    return sorted(out)


def _scalar(v: str) -> str:
    v = v.strip()
    q = re.match(r"""^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*')""", v)
    if q:
        v = q.group(1)   # a quoted value; anything after it is a comment
    if v[:1] == '"' and v[-1:] == '"' and len(v) >= 2:
        return bytes(v[1:-1], "utf-8").decode("unicode_escape")
    if v[:1] == "'" and v[-1:] == "'" and len(v) >= 2:
        return v[1:-1].replace("''", "'")
    return re.sub(r"\s+#.*$", "", v).strip()


def _flow(body: str) -> dict:
    """The pairs of a one-line { k: v, ... } entry."""
    body = body.strip()
    if body.startswith("{"):
        body = body[1:]
    if body.endswith("}"):
        body = body[:-1]
    out, pos = {}, 0
    while pos < len(body):
        m = _FLOW_PAIR.match(body, pos)
        if not m or m.end() == pos:
            break
        out[m.group(1)] = _scalar(m.group(2))
        pos = m.end()
    return out


def parse(text: str) -> dict[str, list[dict]]:
    """{"wake_up": [{"id": ..., "level": ...}, ...], "not_wake_up": [...]}; a list that is absent is missing."""
    lists: dict[str, list[dict]] = {}
    cur: list[dict] | None = None
    entry: dict | None = None
    col = -1   # the column of the entry's own keys; a deeper key is nested, never the entry's (round 2 N24)
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        top = re.match(r"^([A-Za-z_][\w-]*)\s*:", line)
        if top:
            cur = lists.setdefault(top.group(1), []) if top.group(1) in LISTS else None
            entry = None
            continue
        if cur is None:
            continue
        item = re.match(r"^\s*-\s+(.*)$", line)
        if item:
            rest = item.group(1).strip()
            col = len(line) - len(line.lstrip()) + 2 + (len(item.group(1)) - len(item.group(1).lstrip()))
            if rest.startswith("{"):
                entry = _flow(re.sub(r"\}\s*(#.*)?$", "}", rest))
            else:
                entry = {}
                kv = re.match(r"^([A-Za-z_][\w-]*)\s*:\s*(.*)$", rest)
                if kv:
                    entry[kv.group(1)] = _scalar(kv.group(2))
            cur.append(entry)
            continue
        kv = re.match(r"^\s+([A-Za-z_][\w-]*)\s*:\s*(.*)$", line)
        if kv and entry is not None and len(line) - len(line.lstrip()) == col:
            entry[kv.group(1)] = _scalar(kv.group(2))
    return {k: [{"id": e.get("id"), "level": e.get("level")} for e in v] for k, v in lists.items()}


def problems(doc: dict[str, list[dict]]) -> list[str]:
    out: list[str] = []
    if not doc.get("wake_up"):
        out.append("alert-routes.yml: no wake_up list (the items that page)")
    seen: dict[str, str] = {}
    for name in LISTS:
        for e in doc.get(name) or []:
            i, lvl = e.get("id"), e.get("level")
            if not i:
                out.append(f"alert-routes.yml {name}: an entry without an id")
                continue
            if i in seen:
                out.append(f"alert-routes.yml: {i} is listed twice ({seen[i]} and {name})")
            seen[i] = name
            if name == "wake_up":
                if lvl in (None, ""):
                    out.append(f"alert-routes.yml wake_up {i}: no level. Write level: call (voice, SMS and e-mail) or level: text (SMS and e-mail)")
                elif lvl not in PAGE_LEVELS:
                    out.append(f"alert-routes.yml wake_up {i}: level {lvl!r} is not call or text")
            elif lvl not in (None, "", "notify"):
                out.append(f"alert-routes.yml not_wake_up {i}: level {lvl!r}; a not_wake_up item is notify. To page, move it to wake_up with level call or text")
    for e in doc.get("wake_up") or []:
        if e.get("id") and e["id"] not in FOLLOWED:
            out.append(f"alert-routes.yml wake_up {e['id']}: no Azure rule follows this item, so it would page nobody. "
                       f"Items a rule follows: {', '.join(sorted(FOLLOWED))}")
    for i in sorted(REQUIRED - set(seen)):
        out.append(f"alert-routes.yml: {i} is missing (its Azure rule would quietly notify). Add it to wake_up (level call or text) or to not_wake_up")
    return out


def load(path: Path = ROUTES) -> dict[str, list[dict]]:
    return parse(Path(path).read_text(encoding="utf-8"))


def levels(doc: dict[str, list[dict]], sms: bool = True) -> dict[str, str]:
    """The wake_up items and their effective level; without SMS numbers text pages as call."""
    return {e["id"]: ("call" if (e["level"] == "text" and not sms) else e["level"]) for e in doc.get("wake_up") or []}


def main(argv: list[str]) -> int:
    path, sms, mode, has = ROUTES, True, None, None
    it = iter(argv)
    for a in it:
        if a == "--routes":
            path = Path(next(it, ""))
        elif a == "--no-sms":
            sms = False
        elif a in ("--check", "--json", "--table"):
            mode = a
        elif a == "--has":
            mode, has = a, next(it, "")
        elif a == "--deployed":
            mode = a
            rules_file, stem = next(it, ""), next(it, "")
            groups = {}
            for _ in range(3):
                k, _, v = next(it, "").partition("=")
                groups[k] = v
        else:
            print(__doc__, file=sys.stderr)
            return 2
    try:
        doc = load(path)
    except OSError as e:
        print(f"cannot read {path}: {e}", file=sys.stderr)
        return 1
    bad = problems(doc)
    if bad:
        print("\n".join(bad), file=sys.stderr if mode != "--check" else sys.stdout)
        return 1
    if mode == "--check":
        return 0
    lv = levels(doc, sms)
    if mode == "--json":
        print(json.dumps(lv, sort_keys=True))
    elif mode == "--table":
        raw = levels(doc, True)
        for i in lv:
            print(f"{i}\t{raw[i]}\t{lv[i]}")
    elif mode == "--has":
        return 0 if has in levels(doc, True).values() else 1
    elif mode == "--deployed":
        try:
            rules = json.loads(Path(rules_file).read_text(encoding="utf-8") or "[]")
        except (OSError, ValueError) as e:
            print(f"cannot read {rules_file}: {e}", file=sys.stderr)
            return 1
        rows = deployed(rules if isinstance(rules, list) else [], stem, groups, lv)
        for name, item, want, got, ok in rows:
            print(f"{name}\t{item}\t{want}\t{got}\t{'ok' if ok else 'MISMATCH'}")
        return 0 if all(r[4] for r in rows) else 3
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
