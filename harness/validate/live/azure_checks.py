#!/usr/bin/env python3
"""The checks of harness/validate/live/azure.sh (T4), over JSON that azure.sh read with read-only az
calls. Reads no setup.env and calls nothing. Each output line is `PASS<TAB>text`, `FAIL<TAB>text`, or
a note (any other line).

  azure_checks.py CHECK --dir DIR [--repo OWNER/REPO] [--estate-repo OWNER/REPO] [--expect-estate]

CHECK and the files it reads from DIR (azure.sh writes them):
  a1      a1.json (newest completed row per repo and workflow), rules.json, deployments.json
  a2      a2.json (newest collector marker per repo and source), rules.json, deployments.json
  a3      rules.json, metric.json, groups.json, actlog.json, deployments.json, resources.json,
          drift-github-alerts.json (optional: the baseline of harness-github-alerts-drift)
  a8      resources.json, deployments.json
  est08   est08.json (newest EST-08 row per repo), rules.json, deployments.json

Per part (3.4.0): the rule lists come from harness/azure/setup-questions.json (`rules`), the
deployments are harness-<step>, the parts are the harness-part tag (core, github, estate).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
AZ = ROOT / "harness" / "azure"

# Workflow keys (3.4.0) and the hours after which the newest completed run is late. repo-watch in a
# repo of the daily-watch list (the harness repo) runs once a day: 30 hours.
REPO_JOBS = (("repo-nightly", 26), ("repo-watch", 10))
ESTATE_JOBS = (("estate-github", 26), ("estate-azure", 26), ("estate-watch", 10))
DAILY_WATCH_HOURS = 30

# Steps whose deployment must exist when their part is installed, and the dashboards per part (D1).
CORE_STEPS = ("core", "notify")
GITHUB_STEPS = ("github-alerts", "github-dashboards")
ESTATE_STEPS = ("estate-alerts", "estate-dashboard")
GITHUB_DASHBOARDS = ("action-needed", "health", "prs-actions")
ESTATE_DASHBOARDS = ("azure-entra",)
OLD_DASHBOARDS = ("action", "activity")          # 3.3.1 names, removed by D1
RETIRED_RECORDS = ("harness-results", "harness-monitoring", "harness-dashboard")
PARTS = ("core", "github", "estate")
DASHBOARD_TYPE = "microsoft.dashboard/dashboards"


def load(d: Path, name: str):
    try:
        v = json.loads((d / name).read_text() or "null")
    except (OSError, ValueError):
        return None
    return v


def items(d: Path, name: str) -> list:
    v = load(d, name)
    return v if isinstance(v, list) else []


def questions() -> dict:
    return json.loads((AZ / "setup-questions.json").read_text())


def rule_lists() -> dict:
    return {k: list(v) for k, v in (questions().get("rules") or {}).items()}


def deployments(d: Path) -> dict:
    """name -> {state, params, outputs} from `az deployment group list`."""
    out = {}
    for x in items(d, "deployments.json"):
        p = x.get("properties") or {}
        params = {k: (v or {}).get("value") for k, v in (p.get("parameters") or {}).items() if isinstance(v, dict)}
        outs = {k: (v or {}).get("value") for k, v in (p.get("outputs") or {}).items() if isinstance(v, dict)}
        out[x.get("name")] = {"state": p.get("provisioningState"), "params": params, "outputs": outs}
    return out


def installed(deps: dict, name: str) -> bool:
    return (deps.get(name) or {}).get("state") == "Succeeded"


def rule_query(r: dict) -> str:
    crit = r.get("criteria") or (r.get("properties") or {}).get("criteria") or {}
    return " ".join(str(c.get("query") or "") for c in crit.get("allOf") or [] if isinstance(c, dict))


def find(items_: list, suffix: str):
    """The resource named alert-<stem>-<suffix> (exact suffix after a dash)."""
    return next((r for r in items_ if str(r.get("name", "")).endswith("-" + suffix)), None)


def enabled(r: dict) -> bool:
    v = r.get("enabled", (r.get("properties") or {}).get("enabled"))
    return v is True or str(v).lower() == "true"


def lists_from_rules(rules: list) -> tuple[set, set, str]:
    """(expected repos, daily-watch repos, estate repo) from the deployed missed-run rules."""
    exp, daily, estate = set(), set(), ""
    for r in rules:
        name = str(r.get("name", ""))
        q = rule_query(r)
        if name.endswith(("-repo-watch-missed", "-repo-nightly-missed", "-collector-missed")):
            m = re.search(r"print repo = dynamic\((\[.*?\])\)", q)
            if m:
                try:
                    exp |= {str(x).lower() for x in json.loads(m.group(1)) if x}
                except ValueError:
                    print(f"note: unreadable expected repo list in rule {name}")
            m = re.search(r"repo in~ \(dynamic\((\[.*?\])\)\)", q)
            if m:
                try:
                    daily |= {str(x).lower() for x in json.loads(m.group(1)) if x}
                except ValueError:
                    pass
        if name.endswith("-estate-jobs-missed"):
            m = re.search(r'tolower\(repo\) == "([^"]+)"', q)
            if m:
                estate = m.group(1).lower()
    return exp, daily, estate


def estate_repo_of(a, rules: list, deps: dict) -> str:
    if a.estate_repo:
        return a.estate_repo.lower()
    _, _, est = lists_from_rules(rules)
    return est or str(((deps.get("harness-github-alerts") or {}).get("params") or {}).get("estateRepo") or "").lower()


# ------------------------------------------------------------------------------------------- A1

def a1(a, d: Path) -> None:
    rows, rules, deps = items(d, "a1.json"), items(d, "rules.json"), deployments(d)
    exp, daily, _ = lists_from_rules(rules)
    est = estate_repo_of(a, rules, deps)
    newest = {}
    for r in rows:
        try:
            newest[(str(r.get("repo", "")).lower(), r.get("workflow"))] = float(r.get("age_h"))
        except (TypeError, ValueError):
            continue
    repo_wfs = {w for w, _ in REPO_JOBS}
    repos = exp | {k[0] for k in newest if k[1] in repo_wfs}
    app = (a.repo or "").lower()
    if app:
        repos = {app}
    print(f"note: expected repos from the missed-run rules: {', '.join(sorted(exp)) or 'none'}; daily watch: "
          f"{', '.join(sorted(daily)) or 'none'}; estate repo (ESTATE_REPO): {est or 'none'}")
    if not repos:
        print("FAIL\tA1 no repo to check: no check rows in 2 days and no expected repo list in the missed-run rules")

    def judge(repo, wf, limit):
        age = newest.get((repo, wf))
        if age is None:
            print(f"FAIL\tA1 {repo} {wf}: no check rows in 2 days (limit {limit} h)")
        elif age > limit:
            print(f"FAIL\tA1 {repo} {wf}: newest row {age:.1f} h old (limit {limit} h)")
        else:
            print(f"PASS\tA1 {repo} {wf}: newest row {age:.1f} h old (limit {limit} h)")
    for repo in sorted(repos):
        for wf, limit in REPO_JOBS:
            judge(repo, wf, DAILY_WATCH_HOURS if wf == "repo-watch" and repo in daily else limit)
    if est and (not app or app == est):
        for wf, limit in ESTATE_JOBS:
            judge(est, wf, limit)
    elif not est:
        print("note: A1 estate jobs not checked: no ESTATE_REPO (no estate-jobs-missed rule; --estate-repo names it)")


# ------------------------------------------------------------------------------------------- A2

def a2(a, d: Path) -> None:
    rows, rules = items(d, "a2.json"), items(d, "rules.json")
    exp, _, _ = lists_from_rules(rules)
    seen: dict = {}
    for r in rows:
        seen.setdefault(str(r.get("repo", "")).lower(), []).append(r)
    app = (a.repo or "").lower()
    repos = {app} if app else exp | set(seen)
    if not repos:
        print("FAIL\tA2 no inbox_snapshot markers in 2 days and no expected repos: the nightly collectors did not run")
    for repo in sorted(repos):
        marks = seen.get(repo, [])
        if not marks:
            print(f"FAIL\tA2 {repo}: no collector marker (inbox_snapshot) in 2 days")
        for m in sorted(marks, key=lambda m: str(m.get("source"))):
            if m.get("outcome") == "PASS":
                print(f"PASS\tA2 {repo} collector {m.get('source')}: newest marker PASS")
            else:
                print(f"FAIL\tA2 {repo} collector {m.get('source')}: newest marker {m.get('outcome')} ({str(m.get('reason') or '')[:120]})")


# ------------------------------------------------------------------------------------------- A3

def paging_levels(np_: dict, rules: list, metric: list, actlog: list, groups: list) -> None:
    lib = AZ / "lib" / "paging_levels.py"
    stem, call, text, notify = (np_.get(k) for k in ("installStem", "pageActionGroupName", "pageTextActionGroupName",
                                                       "notifyActionGroupName"))
    if not (lib.exists() and stem and call and notify):
        print("note: A3 paging levels: not checked (the harness-notify parameters cannot be read)")
        return
    sys.path.insert(0, str(lib.parent))
    import paging_levels as PL  # noqa: PLC0415
    doc = PL.load()
    bad = PL.problems(doc)
    if bad:
        print(f"FAIL\tA3 paging levels: harness/config/alert-routes.yml: {bad[0]}")
        return
    names = {str(g.get("name") or "").lower() for g in groups}
    has_text = bool(text) and str(text).lower() in names
    print(f"PASS\tA3 paging levels: page-text group {text} present" if has_text else
          f"note: A3 paging levels: no page-text group {text or ''} (no text SMS number): text items page as call")
    rows = PL.deployed(list(rules) + list(metric) + list(actlog), stem,
                       {"call": call, "text": text if has_text else call, "notify": notify}, PL.levels(doc, has_text))
    for name, item, want, got, ok in rows:
        print(f"PASS\tA3 paging levels: {name} ({item}) at {want}" if ok else
              f"FAIL\tA3 paging levels: {name} ({item}) sends to {got}, alert-routes.yml says {want} (rerun the step of this rule)")


def a3(a, d: Path) -> None:
    rules, metric, groups, actlog = (items(d, n) for n in ("rules.json", "metric.json", "groups.json", "actlog.json"))
    deps = deployments(d)
    lists = rule_lists()

    def state(r, what, part):
        if r is None:
            return f"FAIL\tA3 {part}: {what} not deployed"
        if enabled(r):
            return f"PASS\tA3 {part}: {r.get('name')} enabled"
        return f"FAIL\tA3 {part}: {r.get('name')} deployed but disabled"

    # github part: the harness rules, from the deployment's parameters when it can be read
    gp = (deps.get("harness-github-alerts") or {}).get("params") or {}
    if not installed(deps, "harness-github-alerts"):
        print("FAIL\tA3 github: deployment harness-github-alerts missing or not Succeeded (run setup.sh github-alerts; "
              "an install from before 3.4.0 is not upgraded: install 3.4.0 fresh)")
    conditional = {
        "w4-monitoring-changed": ("activityRulesEnabled", "ACTIVITY_LOG_IN_WORKSPACE is not yes (estate-logs)"),
        "estate-jobs-missed": ("estateRepo", "no ESTATE_REPO"),
        "finding-opened": ("securityRulesEnabled", "security rules off"),
        "item-overdue": ("securityRulesEnabled", "security rules off"),
        "exploited-vulnerability-overdue": ("securityRulesEnabled", "security rules off"),
    }
    missed = {"repo-watch-missed", "repo-nightly-missed", "collector-missed", "main-verdict-missing", "estate-jobs-missed"}
    for suffix in lists.get("github", []):
        r = find(rules, suffix)
        if suffix in conditional and not gp and r is None:
            print(f"note: A3 github: {suffix} not deployed (deployed only when {conditional[suffix][0]} is set; "
                  "the harness-github-alerts parameters cannot be read)")
            continue
        if suffix in conditional and gp:
            key, why = conditional[suffix]
            if not gp.get(key):
                print(f"PASS\tA3 github: {suffix} not deployed, as set ({key} = {gp.get(key)!r}: {why})" if r is None else
                      f"FAIL\tA3 github: {r.get('name')} deployed although {key} = {gp.get(key)!r} (a stale rule: setup.sh github-alerts)")
                continue
        if r is not None and not enabled(r) and suffix in missed and gp.get("missedRunRulesEnabled") is False:
            print(f"note: A3 github: {r.get('name')} disabled on purpose (missedRunRulesEnabled = false)")
            continue
        print(state(r, f"rule {suffix}", "github"))

    # drift: the rules as deployed against the baseline setup recorded after its last apply (D9)
    rec = load(d, "drift-github-alerts.json")
    base = (rec or {}).get("resources") if isinstance(rec, dict) else None
    drift = AZ / "lib" / "drift.py"
    if isinstance(base, dict) and base and drift.exists():
        sys.path.insert(0, str(drift.parent))
        try:
            import drift as D  # noqa: PLC0415
            found = D.compare(base, D.canon("rule", rules, sorted(base)))
        except Exception as e:  # noqa: BLE001 - a broken record is reported, not fatal
            print(f"FAIL\tA3 github: drift baseline unreadable ({type(e).__name__}: {str(e)[:120]})")
        else:
            for f in found:
                what = "deleted outside setup" if f.get("state") == "missing" else \
                    "; ".join(D.summary(c) for c in f.get("changes") or [])[:200]
                print(f"FAIL\tA3 github: drift: {f.get('name')}: {what} (setup.sh plan upgrade shows it)")
            if not found:
                print(f"PASS\tA3 github: no drift on the {len(base)} harness rules (baseline harness-github-alerts-drift, "
                      f"taken {rec.get('taken', '?')})")
    elif installed(deps, "harness-github-alerts"):
        print("note: A3 github: no drift baseline (deployment record harness-github-alerts-drift) to compare with")

    # core part: paging-health alerts (rules.core), the escalation path, the action groups
    np_ = (deps.get("harness-notify") or {}).get("params") or {}
    if not installed(deps, "harness-notify"):
        print("FAIL\tA3 core: deployment harness-notify missing or not Succeeded (run setup.sh notify)")
    for suffix in lists.get("core", []):
        r = find(rules, suffix) or find(metric, suffix)
        if r is None:
            print(f"note: A3 core: {suffix} not deployed ({'escalation' if 'escalat' in suffix or 'acknowledged' in suffix else 'Teams'} not installed)")
        else:
            print(state(r, suffix, "core"))
    esc = find(rules, "page-not-acknowledged")
    if esc is None and np_.get("enableEscalation") is True:
        print("FAIL\tA3 core: escalation is on (enableEscalation) but page-not-acknowledged is not deployed")
    if esc is not None:
        attached = any(lr.get("name") == "escalation-logic-app" for g in groups for lr in g.get("logicAppReceivers") or [])
        print("PASS\tA3 core: escalation Logic App attached to an action group" if attached else
              "FAIL\tA3 core: escalation rule deployed but no action group calls the escalation Logic App")
    if not groups:
        print("FAIL\tA3 core: no action groups in the resource group")
    for g in groups:
        n = sum(len(g.get(k) or []) for k in ("emailReceivers", "smsReceivers", "voiceReceivers", "webhookReceivers",
                                              "logicAppReceivers", "azureAppPushReceivers", "armRoleReceivers"))
        if not g.get("enabled", True):
            print(f"FAIL\tA3 core: action group {g.get('name')} is disabled")
        elif n == 0:
            print(f"FAIL\tA3 core: action group {g.get('name')} has no receivers: its alerts reach nobody")
        else:
            print(f"PASS\tA3 core: action group {g.get('name')}: {n} receivers")

    # 3.4.0 paging levels: every deployed rule that follows a wake_up item sends to the group of its
    # level in harness/config/alert-routes.yml (call: page, text: page-text, else notify)
    paging_levels(np_, rules, metric, actlog, groups)

    # estate part: team-owned, present or absent (FAIL only with --expect-estate)
    def absent(what):
        if a.expect_estate:
            print(f"FAIL\tA3 estate: {what} not deployed (--expect-estate)")
        else:
            print(f"note: A3 estate: {what} not deployed (the Azure and Entra part is the team's; --expect-estate to require it)")
    for suffix in lists.get("estate", []):
        if suffix == "w4c-activity-export-changed":
            r = find(actlog, suffix)
            if r is None:
                absent("W-4c Activity Log alert (activity export changed)")
                continue
            cond = json.dumps(r.get("condition") or (r.get("properties") or {}).get("condition") or {})
            watches = re.search(r"(?i)diagnosticSettings/([A-Za-z0-9._()-]+)", cond)
            if not enabled(r):
                print(f"FAIL\tA3 estate: {r.get('name')} (W-4c) deployed but disabled")
            elif not watches:
                print(f"FAIL\tA3 estate: {r.get('name')} (W-4c) names no subscription export in its condition")
            else:
                print(f"PASS\tA3 estate: {r.get('name')} (W-4c) enabled, watches export {watches.group(1)}")
            continue
        r = find(rules, suffix)
        if r is None:
            absent(f"rule {suffix}")
        else:
            print(state(r, suffix, "estate"))
    for suffix in lists.get("estate_on_request", []):
        r = find(rules, suffix)
        if r is None:
            print(f"note: A3 estate: {suffix} not deployed (on request: setup.sh estate-alerts --rule {suffix})")
        else:
            print(state(r, suffix, "estate"))
    if installed(deps, "harness-estate-vpn"):
        on = (deps["harness-estate-vpn"].get("outputs") or {}).get("enabledRules")
        for suffix in lists.get("vpn", []):
            r = find(rules, suffix)
            if r is None:
                print(f"FAIL\tA3 estate: VPN rule {suffix} not deployed (deployment harness-estate-vpn exists)")
            elif isinstance(on, list) and not any(str(x).endswith(suffix) or x == suffix for x in on):
                print(f"note: A3 estate: {r.get('name')} {'enabled' if enabled(r) else 'off'} (not in enabledRules: off by default or by VPN_LOG_SOURCE)")
            else:
                print(state(r, f"VPN rule {suffix}", "estate"))
    else:
        print("note: A3 estate: VPN kit not installed (no deployment harness-estate-vpn)")


# ------------------------------------------------------------------------------------------- A8

def a8(a, d: Path) -> None:
    res, deps = items(d, "resources.json"), deployments(d)
    tags = [(r, {str(k).lower(): v for k, v in (r.get("tags") or {}).items()}) for r in res]
    ours = [(r, t) for r, t in tags if t.get("workload") == "security-harness" or "harness-install" in t]
    stems = Counter(t.get("harness-install") for _, t in ours if t.get("harness-install"))
    stem = stems.most_common(1)[0][0] if stems else ""
    print(f"note: A8 install {stem or '(no harness-install tag)'}: {len(ours)} resources with harness tags, {len(res)} in the group")
    nopart = [r.get("name") for r, t in ours if t.get("harness-part") not in PARTS]
    if nopart:
        print(f"FAIL\tA8 {len(nopart)} harness resources carry no harness-part tag (core, github or estate): "
              f"{', '.join(sorted(nopart)[:6])}{' ...' if len(nopart) > 6 else ''}. An install from before 3.4.0: "
              "install 3.4.0 fresh and delete these by hand")
    elif ours:
        count = Counter(t.get("harness-part") for _, t in ours)
        print(f"PASS\tA8 every harness resource carries a harness-part tag ({', '.join(f'{p} {count[p]}' for p in PARTS)})")
    else:
        print("FAIL\tA8 no resource in the group carries the harness tags (workload=security-harness)")
    wrong = [r.get("name") for r, t in ours if t.get("harness-part") == "estate" and t.get("managed-by") == "harness-setup"]
    if wrong:
        print(f"FAIL\tA8 estate resources marked managed-by=harness-setup (they are the team's, managed-by=team): {', '.join(sorted(wrong))}")
    elif any(t.get("harness-part") == "estate" for _, t in ours):
        print("PASS\tA8 no estate resource is marked managed-by=harness-setup")
    other = [r.get("name") for r, t in ours if t.get("harness-part") in ("core", "github") and t.get("managed-by") != "harness-setup"]
    if other:
        print(f"FAIL\tA8 core or github resources not marked managed-by=harness-setup: {', '.join(sorted(other))}")

    has_part = {p: any(t.get("harness-part") == p for _, t in ours) for p in PARTS}
    estate = a.expect_estate or has_part["estate"] or any(installed(deps, f"harness-{s}") for s in ESTATE_STEPS)
    for steps, need in ((CORE_STEPS, True), (GITHUB_STEPS, True), (ESTATE_STEPS, estate)):
        for s in steps:
            name = f"harness-{s}"
            if installed(deps, name):
                print(f"PASS\tA8 deployment {name} Succeeded")
            elif need:
                print(f"FAIL\tA8 deployment {name} {'not Succeeded: ' + str(deps[name]['state']) if name in deps else 'missing'} "
                      f"(run setup.sh {s})")
    for name in RETIRED_RECORDS:
        if name in deps:
            print(f"note: A8 retired deployment record {name} still listed (from before 3.4.0: az deployment group delete -n {name})")

    dash = [(r, t) for r, t in ours if str(r.get("type", "")).lower() == DASHBOARD_TYPE]
    dash += [(r, t) for r, t in tags if str(r.get("type", "")).lower() == DASHBOARD_TYPE and (r, t) not in dash]

    def dash_of(key):
        return next(((r, t) for r, t in dash if str(r.get("name", "")).endswith("-" + key)), None)
    for keys, part, need in ((GITHUB_DASHBOARDS, "github", True), (ESTATE_DASHBOARDS, "estate", estate)):
        for key in keys:
            hit = dash_of(key)
            if hit is None:
                if need:
                    print(f"FAIL\tA8 dashboard *-{key} missing (step {'github-dashboards' if part == 'github' else 'estate-dashboard'})")
                else:
                    print(f"note: A8 dashboard *-{key} not deployed (the Azure and Entra part is not installed)")
            elif hit[1].get("harness-part") != part:
                print(f"FAIL\tA8 dashboard {hit[0].get('name')} carries harness-part={hit[1].get('harness-part')!r}, not {part}")
            else:
                print(f"PASS\tA8 dashboard {hit[0].get('name')} ({part})")
    for key in OLD_DASHBOARDS:
        hit = dash_of(key)
        if hit is not None:
            print(f"FAIL\tA8 dashboard {hit[0].get('name')} has a name from before 3.4.0 (D1): delete it by exact name "
                  "(setup.sh plan github-dashboards names it)")


# ------------------------------------------------------------------------------------------- EST-08

def est08(a, d: Path) -> None:
    rows, rules, deps = items(d, "est08.json"), items(d, "rules.json"), deployments(d)
    est = estate_repo_of(a, rules, deps)
    by = {str(r.get("repo", "")).lower(): r for r in rows}
    if not rows:
        if est:
            print(f"FAIL\tEST-08 no row in 2 days from {est} (the estate-azure job did not run, or its Azure read failed)")
        else:
            print("note: EST-08 no row in 2 days and no ESTATE_REPO: the estate jobs are not set up (Part B)")
        return
    for repo, r in sorted(by.items()):
        out = str(r.get("outcome") or "")
        why = str(r.get("reason") or r.get("summary") or "")[:160]
        if out in ("PASS", "BASELINE"):
            print(f"PASS\tEST-08 {repo}: log exports in place ({out})")
        elif out == "NOT_CONFIGURED":
            print(f"note: EST-08 {repo}: NOT_CONFIGURED ({why}). The Entra half needs Reader at /providers/Microsoft.aadiam "
                  "for the estate reader, granted once by a Global Administrator (setup.sh core-reader prints the command)")
        elif out == "WARN":
            print(f"note: EST-08 {repo}: WARN ({why})")
        else:
            print(f"FAIL\tEST-08 {repo}: {out or 'no outcome'} ({why})")
    if est and est not in by:
        print(f"FAIL\tEST-08 no row in 2 days from the estate repo {est}")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("check", choices=("a1", "a2", "a3", "a8", "est08"))
    ap.add_argument("--dir", required=True, type=Path)
    ap.add_argument("--repo", default="")
    ap.add_argument("--estate-repo", default="")
    ap.add_argument("--expect-estate", action="store_true")
    a = ap.parse_args(argv)
    {"a1": a1, "a2": a2, "a3": a3, "a8": a8, "est08": est08}[a.check](a, a.dir)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
