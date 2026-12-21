#!/usr/bin/env bash
# T4 Azure live checks (harness/docs/TESTING.md) on a TEST install: rows arrive, dashboards show
# data, alert rules are deployed and enabled, delivery records exist; then fire drills on a
# throwaway install in its own resource group, torn down at the end.
#
# usage: harness/validate/live/azure.sh --subscription SUB --resource-group RG --workspace NAME
#            [--repo OWNER/TEST-APP] [--drill-config FILE] [--dry-run | --read-only | --execute]
#   --workspace takes the Log Analytics workspace NAME (as in the portal, for example
#   law-harness-...), not its workspace id (customerId GUID) or resource id: the script looks the id up.
#   A1 and A2 check every repo in the deployed missed-run rules' expected list plus every repo that
#   sent rows in 2 days, each against its own limit (nightly 26 h; advisory watch 10 h, or 30 h
#   for a repo in the daily-watch list). --repo checks only that repo (case ignored).
#   --read-only runs A1 to A5 and A7 (az queries and lists only). --execute also runs the A6 fire drills:
#   a throwaway install from --drill-config (a setup.env for a NEW resource group, at least
#   e-mail contacts; never the real install's group), its alerts, then its teardown. The owner
#   confirms each step that creates, changes or deletes anything, and each cost.
# Needs: az (signed in, Reader on RG for A1 to A5; Owner on the subscription for A6), python3.
# Cost: A1 to A5 nothing. A6 about USD 0.25 a day while the throwaway group exists (alert rules,
# ingestion); SMS and voice cost extra, so the drill config should list e-mail only.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
. "$HERE/common.sh"
parse_mode "$@"; set -- "${ARGS[@]+"${ARGS[@]}"}"
SUB=""; RG=""; LAW=""; DRILL=""; APP=""
while [ $# -gt 0 ]; do
  case "$1" in
    --subscription) SUB=$2; shift ;;
    --resource-group) RG=$2; shift ;;
    --workspace) LAW=$2; shift ;;
    --drill-config) DRILL=$2; shift ;;
    --repo) APP=$2; shift ;;
    -h|--help) sed -n '2,21p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
[ -n "$SUB" ] && [ -n "$RG" ] && [ -n "$LAW" ] || { echo "--subscription, --resource-group and --workspace NAME are required" >&2; exit 2; }
[ -z "$APP" ] || [[ "$APP" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] || { echo "--repo takes OWNER/REPO ($APP)" >&2; exit 2; }
case "$LAW" in
  /subscriptions/*|????????-????-????-????-????????????)
    echo "--workspace takes the workspace name, not its id ($LAW): use the name shown in the portal" >&2; exit 2 ;;
esac
need az python3

q() {  # q KQL: run a workspace query, print JSON rows ([] and a FAIL when the query fails)
  local out
  if out=$(az monitor log-analytics query --subscription "$SUB" -w "$WSID" --analytics-query "$1" -o json 2>"$LOG.err"); then
    printf '%s\n' "$out"
  else
    result FAIL "query failed: $(grep -m1 -i message "$LOG.err" | tr -s ' ' | cut -c1-160)"; echo "[]"
  fi
}

section "T4 Azure checks on $RG ($MODE)"
if [ "$MODE" = dry-run ]; then
  log "WOULD RUN (read-only): az monitor log-analytics workspace show -g $RG -n $LAW (its customerId)"
  WSID=WORKSPACE-ID
else
  WSID=$(az monitor log-analytics workspace show --subscription "$SUB" -g "$RG" -n "$LAW" --query customerId -o tsv) \
    || { result FAIL "workspace $LAW not readable"; finish "T4"; exit 1; }
fi

# check FILE...: run the named check in python over saved JSON; each output line is "PASS|FAIL<TAB>text"
check() {
  local kind=$1; shift
  local line
  while IFS= read -r line; do
    case "$line" in
      PASS$'\t'*) result PASS "${line#*$'\t'}" ;;
      FAIL$'\t'*) result FAIL "${line#*$'\t'}" ;;
      *) [ -n "$line" ] && log "$line" ;;
    esac
  done < <(python3 - "$kind" "$APP" "$ROOT/harness/azure" "$@" <<'PY'
import json, re, sys
from pathlib import Path
kind, app, azure, files = sys.argv[1], sys.argv[2].lower(), Path(sys.argv[3]), sys.argv[4:]

def load(p):
    try:
        v = json.loads(Path(p).read_text() or "[]")
    except (OSError, ValueError):
        return []
    return v if isinstance(v, list) else []

def rule_query(r):
    crit = r.get("criteria") or {}
    return " ".join(str(c.get("query") or "") for c in crit.get("allOf") or [] if isinstance(c, dict))

def expected(rules):
    """(expected repos, daily-watch repos) from the deployed advisory-watch-missed and nightly rules."""
    exp, daily = set(), set()
    for r in rules:
        q = rule_query(r)
        m = re.search(r"print repo = dynamic\((\[.*?\])\)", q)
        if m and ("advisory-watch" in q or "nightly-estate" in q):
            try:
                exp |= {str(x).lower() for x in json.loads(m.group(1)) if x}
            except ValueError:
                print(f"note: unreadable expected repo list in rule {r.get('name')}")
        m = re.search(r"repo in~ \(dynamic\((\[.*?\])\)\)", q)
        if m:
            try:
                daily |= {str(x).lower() for x in json.loads(m.group(1)) if x}
            except ValueError:
                pass
    return exp, daily

if kind == "a1":
    rows, rules = load(files[0]), load(files[1])
    exp, daily = expected(rules)
    newest = {}
    for r in rows:
        try:
            newest[(str(r.get("repo", "")).lower(), r.get("workflow"))] = float(r.get("age_h"))
        except (TypeError, ValueError):
            continue
    repos = exp | {k[0] for k in newest}
    if app:
        repos = {app}
    if not repos:
        print("FAIL\tA1 no repo to check: no check rows in 2 days and no expected repo list in the missed-run rules")
    print(f"note: expected repos from the missed-run rules: {', '.join(sorted(exp)) or 'none'}; daily watch: {', '.join(sorted(daily)) or 'none'}")
    for repo in sorted(repos):
        for wf, limit in (("nightly-estate", 26), ("advisory-watch", 30 if repo in daily else 10)):
            age = newest.get((repo, wf))
            if age is None:
                print(f"FAIL\tA1 {repo} {wf}: no check rows in 2 days (limit {limit} h)")
            elif age > limit:
                print(f"FAIL\tA1 {repo} {wf}: newest row {age:.1f} h old (limit {limit} h)")
            else:
                print(f"PASS\tA1 {repo} {wf}: newest row {age:.1f} h old (limit {limit} h)")
elif kind == "a2":
    rows, rules = load(files[0]), load(files[1])
    exp, _ = expected(rules)
    seen = {}
    for r in rows:
        seen.setdefault(str(r.get("repo", "")).lower(), []).append(r)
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
elif kind == "a3":
    rules, metric, groups = load(files[0]), load(files[1]), load(files[2])
    pairs = {}
    for f in ("core/results.bicep", "estate/alerts.bicep"):
        for legacy, suffix in re.findall(r"legacy: '([^']+)'\s*\n\s*suffix: '([^']+)'", (azure / f).read_text()):
            pairs[suffix] = legacy
    def find(items, suffix, legacy):
        return next((r for r in items if r.get("name") == legacy or str(r.get("name", "")).endswith("-" + suffix)), None)
    def state(r, what):
        if r is None:
            return f"FAIL\tA3 {what} not deployed"
        if r.get("enabled") is True or str(r.get("enabled")).lower() == "true":
            return f"PASS\tA3 {r.get('name')} enabled"
        return f"FAIL\tA3 {r.get('name')} deployed but disabled"
    for suffix, legacy in sorted(pairs.items()):
        print(state(find(rules, suffix, legacy), f"rule {suffix} (or {legacy})"))
    esc = find(rules, "page-not-acknowledged", "harness-escalate-to-backup")
    if esc is None:
        print("note: no escalation rule (page-not-acknowledged): escalation is not installed")
    else:
        print(state(esc, "escalation rule"))
        print(state(find(metric, "escalation-run-failed", "harness-escalation-run-failed"), "escalation run-failed metric alert"))
        attached = any(lr.get("name") == "escalation-logic-app" for g in groups for lr in g.get("logicAppReceivers") or [])
        print(("PASS\tA3 escalation Logic App attached to an action group" if attached else
               "FAIL\tA3 escalation rule deployed but no action group calls the escalation Logic App"))
    if not groups:
        print("FAIL\tA3 no action groups in the resource group")
    for g in groups:
        n = sum(len(g.get(k) or []) for k in ("emailReceivers", "smsReceivers", "voiceReceivers", "webhookReceivers",
                                              "logicAppReceivers", "azureAppPushReceivers", "armRoleReceivers"))
        if not g.get("enabled", True):
            print(f"FAIL\tA3 action group {g.get('name')} is disabled")
        elif n == 0:
            print(f"FAIL\tA3 action group {g.get('name')} has no receivers: its alerts reach nobody")
        else:
            print(f"PASS\tA3 action group {g.get('name')}: {n} receivers")
PY
)
}

section "A3 alert rules deployed and enabled, action groups with receivers"
if [ "$MODE" = dry-run ]; then log "WOULD RUN (read-only): az monitor scheduled-query list, metrics alert list, action-group list -g $RG"; else
  az monitor scheduled-query list --subscription "$SUB" -g "$RG" -o json > "$LOG.rules.json" 2>"$LOG.err" \
    || { result FAIL "A3 scheduled query rules not readable: $(head -c 160 "$LOG.err")"; echo "[]" > "$LOG.rules.json"; }
  az monitor metrics alert list --subscription "$SUB" -g "$RG" -o json > "$LOG.metric.json" 2>/dev/null || echo "[]" > "$LOG.metric.json"
  az monitor action-group list --subscription "$SUB" -g "$RG" -o json > "$LOG.groups.json" 2>"$LOG.err" \
    || { result FAIL "A3 action groups not readable: $(head -c 160 "$LOG.err")"; echo "[]" > "$LOG.groups.json"; }
  check a3 "$LOG.rules.json" "$LOG.metric.json" "$LOG.groups.json"
fi

section "A1 rows from every scheduled workflow, per repo (nightly 26 h, advisory watch 10 h or 30 h daily)"
KQL_A1="HarnessResults_CL | where TimeGenerated > ago(2d) | where RecordType == 'check' and workflow in ('nightly-estate', 'advisory-watch') and isnotempty(repo)${APP:+ | where repo =~ '$APP'} | summarize newest = max(TimeGenerated) by repo = tolower(repo), workflow | extend age_h = round((now() - newest) / 1h, 1) | order by repo asc, workflow asc"
if [ "$MODE" = dry-run ]; then log "WOULD RUN (read-only): $KQL_A1"; else
  q "$KQL_A1" > "$LOG.a1.json"
  check a1 "$LOG.a1.json" "$LOG.rules.json"
fi

section "A2 collectors: the newest inbox_snapshot marker per repo and source is PASS"
KQL_A2="HarnessResults_CL | where TimeGenerated > ago(2d) | where RecordType == 'inbox_snapshot'${APP:+ | where repo =~ '$APP'} | summarize arg_max(TimeGenerated, outcome, reason) by repo = tolower(repo), source"
if [ "$MODE" = dry-run ]; then log "WOULD RUN (read-only): $KQL_A2"; else
  q "$KQL_A2" > "$LOG.a2.json"
  check a2 "$LOG.a2.json" "$LOG.rules.json"
fi

section "A4 delivery records (notify writes one per send attempt)"
KQL_A4='HarnessResults_CL | where TimeGenerated > ago(7d) | where RecordType == "delivery" | summarize n = count() by channel, outcome'
if [ "$MODE" = dry-run ]; then log "WOULD RUN (read-only): $KQL_A4"; else
  q "$KQL_A4" > "$LOG.a4.json"; out=$(cat "$LOG.a4.json"); log "deliveries: $(tr -d '\n ' <<<"$out")"
  grep -q '"outcome": "failed"' <<<"$out" && result FAIL "A4 failed deliveries in the last 7 days" || result PASS "A4 no failed deliveries"
  grep -q '"channel"' <<<"$out" || log "A4 note: no delivery records at all in 7 days (nothing was sent: expected only when no alert was due)"
fi

section "A5 every dashboard panel query runs; panels with data"
if [ "$MODE" = dry-run ]; then log "WOULD RUN (read-only): panel_queries.py --workspace-id <id> --subscription $SUB"; else
  python3 "$HERE/panel_queries.py" --workspace-id "$WSID" --subscription "$SUB" > "$LOG.panels"; code=$?
  log "panels: $(cut -f3 "$LOG.panels" | sort | uniq -c | tr -s ' \n' ' ')"
  awk -F'\t' '$3 == "ERROR" {print "  " $1 ": " $2 ": " $4}' "$LOG.panels" | head -5 >&2
  [ "$code" = 0 ] && result PASS "A5 every panel query ran" || result FAIL "A5 panel queries failed: $(awk -F'\t' '$3 == "ERROR"' "$LOG.panels" | wc -l | tr -d ' ') (see $LOG.panels)"
fi
manual "A5: open the three dashboards in Grafana with every filter on All, check the header links open the other dashboards, and compare row counts with one filter set (TO-TEST 8, 23)"

section "A7 planted rows through the alert rules (datatable, nothing written)"
if [ "$MODE" = dry-run ]; then log "WOULD RUN (read-only): rules_kql.py --tree $ROOT --workspace-id <id> --subscription $SUB"; else
  python3 "$HERE/rules_kql.py" --tree "$ROOT" --workspace-id "$WSID" --subscription "$SUB" > "$LOG.rules"; code=$?
  log "rules: $(cut -f1,2 "$LOG.rules" | tr '\t\n' ': ')"
  [ "$code" = 0 ] && result PASS "A7 every planted rule row BLOCKED, controls OK" || result FAIL "A7 see $LOG.rules"
fi

section "A6 fire drills on a throwaway install"
if [ -z "$DRILL" ]; then
  log "A6 skipped: no --drill-config (a setup.env for a NEW resource group with e-mail contacts only)"
else
  DRG=$(sed -n 's/^RESOURCE_GROUP=//p' "$DRILL" | tr -d "\"'")
  DREPO=$(sed -n 's/^GITHUB_REPO=//p' "$DRILL" | tr -d "\"'")
  [ -n "$DRG" ] && [ "$DRG" != "$RG" ] || { echo "the drill config must name its own resource group, not $RG" >&2; exit 2; }
  rw "plan the throwaway install in $DRG (no change)" "$ROOT/harness/azure/setup.sh" --config "$DRILL" --dry-run
  # setup.sh also writes the GitHub environment and AZURE_* variables on GITHUB_REPO of the drill
  # config: that must be a throwaway repo, never one whose install is in use.
  rw "create the throwaway install in $DRG (about USD 0.25 a day) and point the GitHub variables of $DREPO at it" \
     "$ROOT/harness/azure/setup.sh" --config "$DRILL" --yes
  manual "A6 missed run: send no rows to $DRG for 26 hours; the missed-run alert e-mails the contact (check the alert's fired history in the portal)"
  manual "A6 silent source (W-4c): remove the throwaway Activity Log diagnostic setting; after the rule's window the activity-log-silent alert fires (TO-TEST 24)"
  manual "A6 Teams: blocked until a Teams channel is connected (TO-TEST 6); with one, fail a check on main and see the post, then fix it and see RESOLVED"
  rw "delete the throwaway install in $DRG (teardown; the setup.sh teardown removes only what it created)" \
     "$ROOT/harness/azure/setup.sh" --config "$DRILL" --teardown --yes --confirm-group "$DRG"
fi
finish "T4 Azure on $RG"
