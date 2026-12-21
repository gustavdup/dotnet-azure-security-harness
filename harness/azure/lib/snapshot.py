"""Install snapshots for setup.sh status --snapshot and migrate (3.4.0, plan section 3, M1/M4/M7).

    snapshot.py build DIR OUT     assemble the raw az/gh answers that steps/status.sh wrote to DIR into OUT
    snapshot.py compare A B       what changed between two snapshots; exit 1 when an id, a creation time,
                                  the DCR immutable id or endpoint, an identity's client id, a federated
                                  credential, an export, an action group's receivers or a GitHub variable
                                  changed (the migration must keep all of them)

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
    """(changed, info): changed lines break the migration's promise; info lines are expected changes."""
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
        print(f"   {len(changed)} change(s) that a migration must not make, {len(info)} expected change(s).")
        return 1 if changed else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
