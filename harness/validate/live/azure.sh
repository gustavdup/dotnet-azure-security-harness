#!/usr/bin/env bash
# T4 Azure live checks (harness/docs/TESTING.md) on a TEST install: rows arrive, dashboards show
# data, alert rules are deployed and enabled, delivery records exist; then fire drills on a
# throwaway install in its own resource group, torn down at the end.
#
# usage: harness/validate/live/azure.sh --subscription SUB --resource-group RG --workspace LAW
#            [--repo OWNER/TEST-APP] [--drill-config FILE] [--dry-run | --read-only | --execute]
#   --repo limits A1 to one product repo (default: every repo that sends rows).
#   --read-only runs A1 to A5 (az queries and lists only). --execute also runs the A6 fire drills:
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
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
[ -n "$SUB" ] && [ -n "$RG" ] && [ -n "$LAW" ] || { echo "--subscription, --resource-group and --workspace are required" >&2; exit 2; }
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

section "A1 rows from every scheduled workflow in the last 26 hours"
KQL_A1="HarnessResults_CL | where TimeGenerated > ago(26h) | where RecordType == 'check'${APP:+ | where repo == '$APP'} | summarize runs = dcount(run_id), rows = count(), newest = max(TimeGenerated) by repo, workflow | order by repo asc, workflow asc"
if [ "$MODE" = dry-run ]; then log "WOULD RUN (read-only): $KQL_A1"; else
  out=$(q "$KQL_A1"); echo "$out" | python3 -c 'import json,sys; [print("  ", r["repo"], r["workflow"], "runs", r["runs"], "rows", r["rows"], "newest", r["newest"]) for r in json.load(sys.stdin)]'
  for wf in nightly-estate advisory-watch; do
    grep -q "\"workflow\": \"$wf\"" <<<"$out" && result PASS "A1 $wf rows in the last 26 h" || result FAIL "A1 no $wf rows in the last 26 h"
  done
fi

section "A2 Azure schema 3 (the 3.3.0 nightly collectors write inbox_snapshot, workflow_run and pr_run rows)"
KQL_A2='HarnessResults_CL | where TimeGenerated > ago(2d) | where RecordType in ("inbox_snapshot", "workflow_run", "pr_run", "pr_check", "security_pr") | summarize rows = count() by RecordType'
if [ "$MODE" = dry-run ]; then log "WOULD RUN (read-only): $KQL_A2"; else
  out=$(q "$KQL_A2"); log "collector rows: $(tr -d '\n ' <<<"$out")"
  grep -q '"inbox_snapshot"' <<<"$out" && result PASS "A2 collector rows (schema 3) in the last 2 days" \
    || result FAIL "A2 no inbox_snapshot rows in 2 days: Azure not on schema 3, or the nightly collectors did not run"
fi

section "A3 alert rules deployed and enabled (missed-run, W-4b/W-4c silent sources, main verdict missing)"
if [ "$MODE" = dry-run ]; then log "WOULD RUN (read-only): az monitor scheduled-query list -g $RG"; else
  rules=$(az monitor scheduled-query list --subscription "$SUB" -g "$RG" --query '[].{n:name,e:enabled}' -o tsv)
  log "$(wc -l <<<"$rules" | tr -d ' ') scheduled query rules"
  # Expected rules from this tree's bicep: name suffix and the legacy name an adopted install keeps.
  want=$(python3 - "$ROOT/harness/azure" <<'PY'
import re, sys
from pathlib import Path
root = Path(sys.argv[1])
pairs = {}
for f in ("results/main.bicep", "alerts/main.bicep"):
    t = (root / f).read_text()
    for legacy, suffix in re.findall(r"legacy: '([^']+)'\s*\n\s*suffix: '([^']+)'", t):
        pairs[suffix] = legacy
for s in ("advisory-watch-missed", "nightly-check-missed", "main-verdict-missing",
          "w4b-entra-audit-log-silent", "w4c-activity-log-silent"):
    print(s, pairs.get(s, "-"))
PY
)
  while read -r suffix legacy; do
    line=$(awk -F'\t' -v s="-$suffix" -v l="$legacy" '$1 == l || substr($1, length($1) - length(s) + 1) == s' <<<"$rules" | head -1)
    if [ -z "$line" ]; then result FAIL "A3 rule $suffix (or $legacy) not deployed"
    elif [ "$(cut -f2 <<<"$line")" = True ] || [ "$(cut -f2 <<<"$line")" = true ]; then result PASS "A3 $(cut -f1 <<<"$line") enabled"
    else result FAIL "A3 $(cut -f1 <<<"$line") deployed but disabled"; fi
  done <<<"$want"
fi

section "A4 delivery records (notify writes one per send attempt)"
KQL_A4='HarnessResults_CL | where TimeGenerated > ago(7d) | where RecordType == "delivery" | summarize n = count() by channel, outcome'
if [ "$MODE" = dry-run ]; then log "WOULD RUN (read-only): $KQL_A4"; else
  out=$(q "$KQL_A4"); log "deliveries: $(tr -d '\n ' <<<"$out")"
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
