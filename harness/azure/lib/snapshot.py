"""Read-only helpers of setup.sh status, doctor, access and teardown (3.4.0), and install snapshots.

    snapshot.py build DIR OUT     assemble the raw az/gh answers that steps/status.sh wrote to DIR into OUT
    snapshot.py doctor            (stdin role<TAB>scope; env DOC SUBID RGN ESC) per-step rights of setup.sh doctor
    snapshot.py access-save F ME  (stdin role<TAB>scope) the snapshot of setup.sh access snapshot
    snapshot.py access-diff F ME  (stdin role<TAB>scope) roles added and removed since that snapshot
    snapshot.py teardown-select   (stdin resource rows; env TD_*) the teardown selection of steps/teardown.sh
    snapshot.py compare A B       what changed between two snapshots; exit 1 when an id, a creation time,
                                  the DCR immutable id or endpoint, an identity's client id, a federated
                                  credential, an export, an action group's receivers or a GitHub variable
                                  changed (for example before and after a redeploy by hand)

A snapshot holds no contact: action group receivers and GitHub variable values are kept only as hashes.
Read only; the file is written with mode 600. Standard library only."""
from __future__ import annotations

import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path


def _h(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16]


def _load(path: Path, default):
    try:
        text = path.read_text().strip()
        return json.loads(text) if text else default
    except (OSError, ValueError):
        return default


def _lines(path: Path) -> list[list[str]]:
    try:
        return [l.split("\t") for l in path.read_text().splitlines() if l.strip()]
    except OSError:
        return []


RULE_FIELDS = ("enabled", "severity", "evaluationFrequency", "windowSize", "criteria", "actions", "scopes", "autoMitigate",
               "muteActionsDuration", "displayName", "description")
AG_RECEIVERS = ("emailReceivers", "smsReceivers", "voiceReceivers", "logicAppReceivers", "webhookReceivers",
                "azureAppPushReceivers", "armRoleReceivers")


RECEIVER_KEYS = ("emailAddress", "countryCode", "phoneNumber", "resourceId", "serviceUri", "callbackUrl", "roleId")


def _receivers(group: dict) -> dict:
    """Who an action group reaches, without the read-only fields (status, useCommonAlertSchema) a redeploy may change."""
    out = {}
    for kind in AG_RECEIVERS:
        rows = []
        for r in group.get(kind) or []:
            rows.append("|".join(str(r.get(k) or "").lower() for k in RECEIVER_KEYS))
        out[kind] = sorted(rows)
    return out


def build(d: Path, out: Path) -> None:
    meta = _load(d / "meta.json", {})
    resources = {}
    for r in _load(d / "resources.json", {}).get("value", []):
        rid = str(r.get("id", "")).lower()
        created = r.get("createdTime") or (r.get("systemData") or {}).get("createdAt") or ""
        resources[rid] = {"name": r.get("name", ""), "type": r.get("type", ""), "tags": r.get("tags") or {}, "createdAt": created}
    rules = {}
    for r in _load(d / "rules.json", []):
        rules[str(r.get("name", ""))] = _h({k: r.get(k) for k in RULE_FIELDS})
    groups = {}
    for g in _load(d / "actiongroups.json", []):
        groups[str(g.get("name", ""))] = {"id": str(g.get("id", "")).lower(), "receivers": _h(_receivers(g)),
                                          "enabled": g.get("enabled")}
    identities = {}
    for f in sorted(d.glob("identity-*.json")):
        i = _load(f, {})
        if i:
            name = f.stem[len("identity-"):]
            identities[name] = {"id": str(i.get("id", "")).lower(), "clientId": i.get("clientId", ""), "principalId": i.get("principalId", ""),
                                "credentials": sorted("%s|%s" % (c[0], c[1]) for c in _lines(d / f"fics-{name}.tsv") if len(c) >= 2)}
    dcr = _load(d / "dcr.json", {})
    exports = {"subscription": sorted("|".join(x[:2]) for x in _lines(d / "sub-exports.tsv")),
               "entra": sorted("|".join(x[:2]) for x in _lines(d / "entra-exports.tsv"))}
    variables = {}
    for row in _lines(d / "vars.tsv"):
        if len(row) >= 3:
            variables["%s %s" % (row[0], row[1])] = "unset" if row[2] == "\x00unset" else hashlib.sha256(row[2].encode()).hexdigest()[:16]
    snap = {"snapshot": 1, "taken": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), **meta,
            "resources": resources, "rules": rules, "actionGroups": groups, "identities": identities,
            "dcr": {"id": str(dcr.get("id") or "").lower(), "immutableId": dcr.get("immutableId") or "",
                    "endpoint": dcr.get("endpoint") or ""},
            "exports": exports, "variables": variables}
    old = os.umask(0o077)
    try:
        out.write_text(json.dumps(snap, indent=1, sort_keys=True) + "\n")
    finally:
        os.umask(old)
    out.chmod(0o600)


def compare(a: dict, b: dict) -> tuple[list[str], list[str]]:
    """(changed, info): changed lines are ids, contacts or variables that changed; info lines are expected changes."""
    changed, info = [], []
    ra, rb = a.get("resources", {}), b.get("resources", {})
    for rid in sorted(set(ra) - set(rb)):
        changed.append(f"GONE      {ra[rid]['name']} ({ra[rid]['type']})")
    for rid in sorted(set(rb) - set(ra)):
        info.append(f"NEW       {rb[rid]['name']} ({rb[rid]['type']})")
    for rid in sorted(set(ra) & set(rb)):
        x, y = ra[rid], rb[rid]
        if x["createdAt"] and y["createdAt"] and x["createdAt"] != y["createdAt"]:
            changed.append(f"RECREATED {x['name']}: created {x['createdAt']}, now {y['createdAt']}")
        if x["tags"] != y["tags"]:
            added = {k: v for k, v in y["tags"].items() if x["tags"].get(k) != v}
            removed = sorted(set(x["tags"]) - set(y["tags"]))
            info.append(f"TAGS      {x['name']}: " + ", ".join([f"{k}={v}" for k, v in sorted(added.items())] + [f"-{k}" for k in removed]))
    for key, label in (("immutableId", "DCR immutable id"), ("endpoint", "DCR endpoint"), ("id", "DCR id")):
        if a.get("dcr", {}).get(key) != b.get("dcr", {}).get(key):
            changed.append(f"CHANGED   {label}: {a.get('dcr', {}).get(key)} -> {b.get('dcr', {}).get(key)}")
    ia, ib = a.get("identities", {}), b.get("identities", {})
    for n in sorted(set(ia) | set(ib)):
        x, y = ia.get(n), ib.get(n)
        if x is None:
            info.append(f"NEW       identity {n}")
            continue
        if y is None:
            changed.append(f"GONE      identity {n}")
            continue
        for key in ("id", "clientId", "principalId"):
            if x[key] != y[key]:
                changed.append(f"CHANGED   identity {n} {key}")
        if x["credentials"] != y["credentials"]:
            changed.append(f"CHANGED   federated credentials of {n}")
    ga, gb = a.get("actionGroups", {}), b.get("actionGroups", {})
    for n in sorted(set(ga) | set(gb)):
        x, y = ga.get(n), gb.get(n)
        if x is None or y is None:
            (changed if y is None else info).append(f"{'GONE' if y is None else 'NEW':<9} action group {n}")
            continue
        if x["id"] != y["id"]:
            changed.append(f"CHANGED   action group {n} id")
        if x["receivers"] != y["receivers"]:
            changed.append(f"CHANGED   action group {n} receivers (not printed)")
    for kind in ("subscription", "entra"):
        if a.get("exports", {}).get(kind) != b.get("exports", {}).get(kind):
            changed.append(f"CHANGED   {kind} exports: {a.get('exports', {}).get(kind)} -> {b.get('exports', {}).get(kind)}")
    va, vb = a.get("variables", {}), b.get("variables", {})
    for k in sorted(set(va) | set(vb)):
        if va.get(k) != vb.get(k):
            changed.append(f"CHANGED   GitHub variable {k} (value not printed)")
    qa, qb = a.get("rules", {}), b.get("rules", {})
    for n in sorted(set(qa) & set(qb)):
        if qa[n] != qb[n]:
            info.append(f"RULE      {n}: definition changed (expected where the 3.4.0 template differs)")
    return changed, info


def doctor_verdict(argv: list[str]) -> int:
    import json, os, sys
    E = os.environ
    sub = "/subscriptions/" + E["SUBID"].lower()
    rg = (sub + "/resourcegroups/" + E["RGN"].lower()) if E["RGN"] else None
    held = [l.split("\t") for l in sys.stdin.read().splitlines() if "\t" in l]
    def has(roles, scope):
        for role, s in held:
            s = s.lower().rstrip("/")
            if role in roles and (s in ("", "/") or s == sub or (scope == "rg" and rg and (s == rg))):
                return True
        return False
    owner_sub = has({"Owner"}, "sub")
    owner_rg = owner_sub or has({"Owner"}, "rg")
    contrib_rg = owner_rg or has({"Contributor"}, "rg") or has({"Contributor"}, "sub")
    mon_sub = owner_sub or has({"Contributor", "Monitoring Contributor"}, "sub")
    reader_sub = owner_sub or has({"Contributor", "Reader", "Monitoring Reader", "Monitoring Contributor"}, "sub")
    need = {
        "core": (owner_rg, "Owner on the resource group (role on the DCR); Contributor on the subscription for a new group"),
        "notify": (owner_sub if E["ESC"] == "yes" else contrib_rg, "Owner on the subscription (ESCALATION=yes)" if E["ESC"] == "yes" else "Contributor on the resource group"),
        "estate-logs": (mon_sub, "Monitoring Contributor or Owner on the subscription; Security Administrator in Entra for the Entra export (not checked)"),
        "github-alerts": (contrib_rg, "Contributor on the resource group"),
        "github-dashboards": (contrib_rg, "Contributor on the resource group (Microsoft.Dashboard registered)"),
        "estate-alerts": (contrib_rg and reader_sub, "Contributor on the resource group and Reader on the subscription"),
        "estate-dashboard": (contrib_rg, "Contributor on the resource group"),
        "estate-vpn": (contrib_rg, "Contributor on the resource group"),
        "core-reader": (owner_sub, "Owner on the subscription (role assignments); a Global Administrator once for the Entra read"),
    }
    doc = json.load(open(E["DOC"]))
    for s in doc["steps"]:
        if s["kind"] != "step":
            continue
        ok, text = need.get(s["id"], (None, "; ".join(r if isinstance(r, str) else r.get("role", "") for r in s.get("roles", []))))
        verdict = "OK" if ok else ("CHECK" if ok is None else "MISSING")
        print("   %-18s %-8s needs: %s" % (s["id"], verdict, text))
    return 0


def access_save(argv: list[str]) -> int:
    import json, os, sys
    from datetime import datetime, timezone
    rows = sorted({tuple(l.split("\t")[:2]) for l in sys.stdin.read().splitlines() if "\t" in l})
    os.umask(0o077)
    json.dump({"taken": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "assignee": argv[1],
               "assignments": [list(r) for r in rows]}, open(argv[0], "w"), indent=1)
    return 0


def access_diff(argv: list[str]) -> int:
    import json, sys
    snap = json.load(open(argv[0]))
    me = argv[1]
    before = {tuple(r) for r in snap.get("assignments", [])}
    now = {tuple(l.split("\t")[:2]) for l in sys.stdin.read().splitlines() if "\t" in l}
    added, removed = sorted(now - before), sorted(before - now)
    for role, scope in added:
        print("   ADDED    %-30s %s" % (role, scope))
        print("      temporary? the admin who granted it removes it: az role assignment delete --assignee %s --role \"%s\" --scope \"%s\"" % (me, role, scope))
    for role, scope in removed:
        print("   REMOVED  %-30s %s" % (role, scope))
    if not added and not removed:
        print("   none added or removed since the snapshot of %s: nothing to remove" % snap.get("taken", "?"))
    return 0


def teardown_select(argv: list[str]) -> int:
    """steps/teardown.sh teardown_read: each resource row (stdin) to delete, hold or keep, with its part."""
    import os, sys
    E = os.environ
    stem, parts = E["TD_STEM"], E["TD_PARTS"].split()
    names = {p: set(E["TD_" + p.upper()].split()) for p in ("github", "core", "estate")}
    hold_names = set(E["TD_HOLD"].split())
    rows, out = [], []
    for line in sys.stdin.read().splitlines():
        f = (line.split("\t") + ["", "", "", "", ""])[:5]
        if not f[0]:
            continue
        f = ["" if x == "None" else x for x in f]
        rows.append(f)
    def part_of(r):
        name, typ, rid, inst, part = r
        if inst and inst != stem:
            return "other"                       # another install: never touched
        if inst == stem and part in ("github", "core", "estate"):
            return part
        for p in ("github", "core", "estate"):  # by exact name: an untagged resource, or one of this install without a part
            if name.lower() in names[p]:
                return p
        return "nopart" if inst == stem else "untagged"
    sel = []
    for r in rows:
        p = part_of(r)
        if p == "core" and E["TD_WSMODE"] == "existing" and r[1].lower() == "microsoft.operationalinsights/workspaces":
            p = "existing"                       # a workspace the install did not create
        sel.append([p in parts and "delete" or "keep", p] + r[:3])
    left = [s for s in sel if s[0] == "keep"]
    # TD_EXPORTS=yes: this install's subscription or Entra export sends to the workspace and stays (the
    # estate part is not in this teardown), so the core part that keeps it useful stays too (3.4.0 S6).
    if (left or E.get("TD_EXPORTS") == "yes") and "core" in parts:
        for s in sel:
            if s[0] == "delete" and s[1] == "core" and s[2].lower() in hold_names:
                s[0] = "hold"
    for s in sel:
        print("\t".join(s))
    return 0


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[0] == "build":
        build(Path(argv[1]), Path(argv[2]))
        return 0
    if len(argv) == 3 and argv[0] == "compare":
        a, b = (json.loads(Path(p).read_text()) for p in argv[1:])
        changed, info = compare(a, b)
        for line in info:
            print("   " + line)
        for line in changed:
            print("   " + line)
        print(f"   {len(changed)} change(s) to ids, credentials or contacts, {len(info)} expected change(s).")
        return 1 if changed else 0
    cmds = {"doctor": doctor_verdict, "access-save": access_save, "access-diff": access_diff, "teardown-select": teardown_select}
    if argv and argv[0] in cmds:
        return cmds[argv[0]](argv[1:])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
