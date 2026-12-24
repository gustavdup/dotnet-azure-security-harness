#!/usr/bin/env bash
# T4 Azure live checks (harness/docs/TESTING.md) on a TEST install, per part (3.4.0: core, github,
# estate): rows arrive, dashboards show data, alert rules are deployed and enabled, every resource
# carries its part, delivery records exist; then fire drills and the split drill on a throwaway
# install in its own resource group, torn down at the end.
#
# usage: harness/validate/live/azure.sh --subscription SUB --resource-group RG --workspace NAME
#            [--repo OWNER/TEST-APP] [--estate-repo OWNER/HARNESS-REPO] [--expect-estate]
#            [--drill-config FILE] [--dry-run | --read-only | --execute]
#   --workspace takes the Log Analytics workspace NAME (as in the portal, for example
#   law-harness-...), not its workspace id (customerId GUID) or resource id: the script looks the id up.
#   A1 and A2 check every repo in the deployed missed-run rules' expected list plus every repo that
#   sent rows in 2 days, each against its own limit (repo-nightly 26 h; repo-watch 10 h, or 30 h for
#   a repo in the daily-watch list), and the estate jobs of ESTATE_REPO (estate-github and
#   estate-azure 26 h, estate-watch 10 h; read from the estate-jobs-missed rule, or --estate-repo).
#   --repo checks only that repo (case ignored). --expect-estate: the Azure and Entra part (estate
#   rules, W-4c, the Azure and Entra dashboard) must be installed; without it a missing estate
#   resource is a note (the part is the team's).
#   --read-only runs A1 to A5, A7, A8 and EST-08 (az show, list and query calls only; it never
#   changes anything). --execute also runs the A6 fire drills and the A9 split drill: a throwaway
#   install from --drill-config (a setup.env for a NEW resource group, at least e-mail contacts;
#   never the real install's group), its alerts, the drift and teardown drills, then its teardown.
#   The owner confirms each step that creates, changes or deletes anything, and each cost.
# Needs: az (signed in, Reader on RG and the subscription for A1 to A8; Owner on the subscription for
# A6 and A9) with the resource-graph extension (A5), python3.
# Cost: A1 to A8 nothing. A6 and A9 about USD 0.25 a day while the throwaway group exists (alert rules,
# ingestion); SMS and voice cost extra, so the drill config should list e-mail only. Every A6 and A9
# setup run writes resources W-4 watches: it pages the drill config's on-call contact once per run.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
. "$HERE/common.sh"
parse_mode "$@"; set -- "${ARGS[@]+"${ARGS[@]}"}"
SUB=""; RG=""; LAW=""; DRILL=""; APP=""; ESTATE=""; EXPECT_ESTATE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --subscription) SUB=$2; shift ;;
    --resource-group) RG=$2; shift ;;
    --workspace) LAW=$2; shift ;;
    --drill-config) DRILL=$2; shift ;;
    --repo) APP=$2; shift ;;
    --estate-repo) ESTATE=$2; shift ;;
    --expect-estate) EXPECT_ESTATE=--expect-estate ;;
    -h|--help) sed -n '2,31p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
[ -n "$SUB" ] && [ -n "$RG" ] && [ -n "$LAW" ] || { echo "--subscription, --resource-group and --workspace NAME are required" >&2; exit 2; }
[ -z "$APP" ] || [[ "$APP" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] || { echo "--repo takes OWNER/REPO ($APP)" >&2; exit 2; }
[ -z "$ESTATE" ] || [[ "$ESTATE" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] || { echo "--estate-repo takes OWNER/REPO ($ESTATE)" >&2; exit 2; }
case "$LAW" in
  /subscriptions/*|????????-????-????-????-????????????)
    echo "--workspace takes the workspace name, not its id ($LAW): use the name shown in the portal" >&2; exit 2 ;;
esac
need az python3
SETUP="$ROOT/harness/azure/setup.sh"
DIR=$(mktemp -d "${TMPDIR:-/tmp}/harness-t4.XXXXXX")   # the JSON the checks read (az output, no secret)

q() {  # q KQL: run a workspace query, print JSON rows ([] and a FAIL when the query fails)
  local out
  if out=$(az monitor log-analytics query --subscription "$SUB" -w "$WSID" --analytics-query "$1" -o json 2>"$LOG.err"); then
    printf '%s\n' "$out"
  else
    result FAIL "query failed: $(grep -m1 -i message "$LOG.err" | tr -s ' ' | cut -c1-160)"; echo "[]"
  fi
}

# rd FILE WHAT CMD...: a read-only az listing saved to $DIR/FILE ([] and a FAIL when it cannot be read)
rd() {
  local f=$1 what=$2; shift 2
  "$@" -o json > "$DIR/$f" 2>"$LOG.err" || { result FAIL "$what not readable: $(head -c 160 "$LOG.err")"; echo "[]" > "$DIR/$f"; }
}

# check CHECK: run azure_checks.py over $DIR; each output line is "PASS|FAIL<TAB>text" or a note
check() {
  local line
  while IFS= read -r line; do
    case "$line" in
      PASS$'\t'*) result PASS "${line#*$'\t'}" ;;
      FAIL$'\t'*) result FAIL "${line#*$'\t'}" ;;
      *) [ -n "$line" ] && log "$line" ;;
    esac
  done < <(python3 "$HERE/azure_checks.py" "$1" --dir "$DIR" ${APP:+--repo "$APP"} ${ESTATE:+--estate-repo "$ESTATE"} $EXPECT_ESTATE)
}

deployed() {  # deployed NAME: the deployment record NAME is in the listing with Succeeded
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if any(x.get("name")==sys.argv[2] and (x.get("properties") or {}).get("provisioningState")=="Succeeded" for x in d) else 1)' \
    "$DIR/deployments.json" "$1" 2>/dev/null
}

section "T4 Azure checks on $RG ($MODE)"
if [ "$MODE" = dry-run ]; then
  log "WOULD RUN (read-only): az monitor log-analytics workspace show -g $RG -n $LAW (its customerId)"
  WSID=WORKSPACE-ID
else
  WSID=$(az monitor log-analytics workspace show --subscription "$SUB" -g "$RG" -n "$LAW" --query customerId -o tsv) \
    || { result FAIL "workspace $LAW not readable"; finish "T4"; exit 1; }
fi

section "A0 read the install (deployments, resources, rules, action groups; read only)"
if [ "$MODE" = dry-run ]; then
  log "WOULD RUN (read-only): az deployment group list, resource list, monitor scheduled-query list, metrics alert list, action-group list, activity-log alert list -g $RG"
else
  rd deployments.json "deployments" az deployment group list --subscription "$SUB" -g "$RG"
  rd resources.json "resources" az resource list --subscription "$SUB" -g "$RG"
  rd rules.json "A3 scheduled query rules" az monitor scheduled-query list --subscription "$SUB" -g "$RG"
  rd metric.json "A3 metric alerts" az monitor metrics alert list --subscription "$SUB" -g "$RG"
  rd groups.json "A3 action groups" az monitor action-group list --subscription "$SUB" -g "$RG"
  rd actlog.json "A3 Activity Log alerts" az monitor activity-log alert list --subscription "$SUB" -g "$RG"
  if deployed harness-github-alerts-drift; then
    az deployment group show --subscription "$SUB" -g "$RG" -n harness-github-alerts-drift \
      --query properties.outputs.baseline.value -o json > "$DIR/drift-github-alerts.json" 2>/dev/null || echo "null" > "$DIR/drift-github-alerts.json"
  fi
fi

section "A3 alert rules per part: github deployed and enabled (no drift), core paging health, estate present or absent"
if [ "$MODE" = dry-run ]; then log "WOULD CHECK the listings above against setup-questions.json rules.core, rules.github, rules.estate, rules.vpn"; else
  check a3
fi

section "A8 parts: every harness resource tagged with its part, deployments harness-<step>, the four dashboards"
if [ "$MODE" = dry-run ]; then log "WOULD CHECK the resource and deployment listings (tags harness-part, managed-by)"; else
  check a8
fi

section "A1 rows from every scheduled workflow, per repo (repo-nightly 26 h, repo-watch 10 h or 30 h daily) and the estate jobs"
KQL_A1="HarnessResults_CL | where TimeGenerated > ago(2d) | where RecordType == 'check' and workflow in ('repo-nightly', 'repo-watch', 'estate-github', 'estate-azure', 'estate-watch') and isnotempty(repo)${APP:+ | where repo =~ '$APP'} | summarize newest = max(TimeGenerated) by repo = tolower(repo), workflow | extend age_h = round((now() - newest) / 1h, 1) | order by repo asc, workflow asc"
if [ "$MODE" = dry-run ]; then log "WOULD RUN (read-only): $KQL_A1"; else
  q "$KQL_A1" > "$DIR/a1.json"
  check a1
fi

section "A2 collectors: the newest inbox_snapshot marker per repo and source is PASS"
KQL_A2="HarnessResults_CL | where TimeGenerated > ago(2d) | where RecordType == 'inbox_snapshot'${APP:+ | where repo =~ '$APP'} | summarize arg_max(TimeGenerated, outcome, reason) by repo = tolower(repo), source"
if [ "$MODE" = dry-run ]; then log "WOULD RUN (read-only): $KQL_A2"; else
  q "$KQL_A2" > "$DIR/a2.json"
  check a2
fi

section "EST-08 log exports (estate-azure in ESTATE_REPO): the newest result"
KQL_E8="HarnessResults_CL | where TimeGenerated > ago(2d) | where RecordType == 'check' and check_id == 'EST-08' | summarize arg_max(TimeGenerated, outcome, reason, summary) by repo = tolower(repo)"
if [ "$MODE" = dry-run ]; then log "WOULD RUN (read-only): $KQL_E8"; else
  q "$KQL_E8" > "$DIR/est08.json"
  check est08
fi

section "A4 delivery records (notify writes one per send attempt)"
KQL_A4='HarnessResults_CL | where TimeGenerated > ago(7d) | where RecordType == "delivery" | summarize n = count() by channel, outcome'
if [ "$MODE" = dry-run ]; then log "WOULD RUN (read-only): $KQL_A4"; else
  q "$KQL_A4" > "$DIR/a4.json"; out=$(cat "$DIR/a4.json"); log "deliveries: $(tr -d '\n ' <<<"$out")"
  if grep -q '"outcome": "failed"' <<<"$out"; then result FAIL "A4 failed deliveries in the last 7 days"; else result PASS "A4 no failed deliveries"; fi
  grep -q '"channel"' <<<"$out" || log "A4 note: no delivery records at all in 7 days (nothing was sent: expected only when no alert was due)"
fi

section "A5 every dashboard panel query runs (Log Analytics and Resource Graph); panels with data"
if [ "$MODE" = dry-run ]; then log "WOULD RUN (read-only): panel_queries.py --workspace-id <id> --subscription $SUB [--skip azure-entra]"; else
  SKIP=()
  if ! deployed harness-estate-dashboard; then
    SKIP=(--skip azure-entra); log "A5 note: Azure and Entra dashboard not deployed (no harness-estate-dashboard): its panels are not run"
    [ -n "$EXPECT_ESTATE" ] && result FAIL "A5 Azure and Entra dashboard not deployed (--expect-estate): setup.sh estate-dashboard"
  fi
  WSRID="/subscriptions/$SUB/resourceGroups/$RG/providers/Microsoft.OperationalInsights/workspaces/$LAW"
  python3 "$HERE/panel_queries.py" --workspace-id "$WSID" --subscription "$SUB" --workspace-resource-id "$WSRID" \
    ${SKIP[@]+"${SKIP[@]}"} > "$LOG.panels"; code=$?
  log "panels: $(cut -f3 "$LOG.panels" | sort | uniq -c | tr -s ' \n' ' ')"
  awk -F'\t' '$3 == "ERROR" || $3 == "LINKS" {print "  " $1 ": " $2 ": " $4}' "$LOG.panels" | head -5 >&2
  if [ "$code" = 0 ]; then result PASS "A5 every panel query ran"; else
    result FAIL "A5 panel queries failed: $(awk -F'\t' '$3 == "ERROR" || $3 == "LINKS"' "$LOG.panels" | wc -l | tr -d ' ') (see $LOG.panels)"; fi
fi
manual "A5: open the four dashboards (Action needed, Harness health, Pull requests and Actions; Azure and Entra when the estate part is installed) in Grafana with every filter on All, check the header links open the other dashboards, and compare row counts with one filter set (TO-TEST 8, 23)"

section "A7 planted rows through the alert rules, each read from its template file (datatable, nothing written)"
if [ "$MODE" = dry-run ]; then
  log "WOULD RUN (read-only): rules_kql.py --tree $ROOT --workspace-id <id> --subscription $SUB"
  log "WOULD RUN (read-only, when deployment harness-estate-vpn exists): vpn_kql.py --tree $ROOT --workspace-id <id> --subscription $SUB"
else
  python3 "$HERE/rules_kql.py" --tree "$ROOT" --workspace-id "$WSID" --subscription "$SUB" > "$LOG.rules"; code=$?
  log "rules: $(cut -f1,2 "$LOG.rules" | tr '\t\n' ': ')"
  if [ "$code" = 0 ]; then result PASS "A7 every planted rule row BLOCKED, controls OK"; else result FAIL "A7 see $LOG.rules"; fi
  if deployed harness-estate-vpn; then
    python3 "$HERE/vpn_kql.py" --tree "$ROOT" --workspace-id "$WSID" --subscription "$SUB" > "$LOG.vpn"; code=$?
    log "vpn: $(cut -f1,2 "$LOG.vpn" | tr '\t\n' ': ')"
    if [ "$code" = 0 ]; then result PASS "A7 VPN: every planted sign-in BLOCKED, controls and parsers OK"; else result FAIL "A7 VPN: see $LOG.vpn"; fi
  else
    log "A7 note: VPN kit not installed (no deployment harness-estate-vpn): vpn_kql.py not run"
  fi
fi

section "A6 fire drills and A9 split drill on a throwaway install"
if [ -z "$DRILL" ]; then
  log "A6 and A9 skipped: no --drill-config (a setup.env for a NEW resource group with e-mail contacts only)"
else
  DRG=$(sed -n 's/^RESOURCE_GROUP=//p' "$DRILL" | tr -d "\"'")
  DREPO=$(sed -n 's/^GITHUB_REPO=//p' "$DRILL" | tr -d "\"'")
  [ -n "$DRG" ] && [ "$DRG" != "$RG" ] || { echo "the drill config must name its own resource group, not $RG" >&2; exit 2; }
  # The drill runs setup.sh only in execute mode (even a plan reads the drill config and may save answers):
  # --read-only never runs setup.sh.
  if [ "$MODE" = execute ]; then "$SETUP" plan all --config "$DRILL"; else log "WOULD RUN (plan, read-only): $SETUP plan all --config $DRILL"; fi
  # setup.sh also writes the GitHub environment and HARNESS_AZURE_* variables on GITHUB_REPO of the drill
  # config: that must be a throwaway repo, never one whose install is in use.
  rw "create the throwaway install in $DRG (about USD 0.25 a day), point the GitHub variables of $DREPO at it; pages the drill contact through W-4 (once per resource type it writes)" \
     "$SETUP" all --config "$DRILL" --yes
  manual "A6 missed run: send no rows to $DRG for 26 hours; the missed-run alert e-mails the contact (check the alert's fired history in the portal)"
  rw "rewrite the throwaway subscription export of $DRG (setup.sh estate-logs); W-4c pages once, W-4 pages once" \
     "$SETUP" estate-logs --config "$DRILL" --yes
  manual "A6 W-4c: within minutes the Activity Log alert alert-*-w4c-activity-export-changed of $DRG pages the drill contact once (TO-TEST 24)"
  manual "A6 Teams: blocked until a Teams channel is connected (TO-TEST 6); with one, fail a check on main and see the post, then fix it and see RESOLVED"

  # A9 the split drill (plan 4.2): upgrade and teardown touch only their part.
  # Rule names: alert-<stem>-<suffix>, the stem exactly as setup.sh derives it (lib/names.sh install_stem).
  DSTEM=$(bash -c '. "$1"; install_stem "$2" "$3"' _ "$ROOT/harness/azure/lib/names.sh" "$SUB" "$DRG") || DSTEM=${DRG#rg-}
  GRULE="alert-$DSTEM-finding-opened"; ERULE="alert-$DSTEM-n5-role-assigned"; URULE="alert-$DSTEM-drill-untagged"
  rw "A9 disable the github rule $GRULE in $DRG (drift; pages W-4)" \
     az monitor scheduled-query update --subscription "$SUB" -g "$DRG" -n "$GRULE" --disabled true
  rw "A9 change the severity of the estate rule $ERULE in $DRG to 4 (a team's edit; pages W-4)" \
     az monitor scheduled-query update --subscription "$SUB" -g "$DRG" -n "$ERULE" --severity 4
  manual "A9 create one untagged rule $URULE in $DRG by hand in the portal (any query on HarnessResults_CL, disabled, no tags)"
  if [ "$MODE" = execute ]; then
    "$SETUP" plan upgrade --config "$DRILL" > "$LOG.a9plan" 2>&1; log "A9 plan upgrade exit $?"
    if grep -q "$GRULE" "$LOG.a9plan" && grep -qi drift "$LOG.a9plan" && ! grep -q "$ERULE" "$LOG.a9plan"; then
      result PASS "A9 plan upgrade shows drift on $GRULE only (the estate rule is not named)"
    else
      result FAIL "A9 plan upgrade: drift on $GRULE not shown, or the estate rule named (see $LOG.a9plan)"
    fi
  else
    log "WOULD RUN (read-only): $SETUP plan upgrade --config $DRILL (expect drift on $GRULE only)"
  fi
  rw "A9 upgrade with --overwrite-drift in $DRG (github part only; pages W-4)" "$SETUP" upgrade --config "$DRILL" --yes --overwrite-drift
  manual "A9 after upgrade: $GRULE enabled again; $ERULE still severity 4; $URULE unchanged (az monitor scheduled-query show)"
  rw "A9 teardown github in $DRG (deletes the github part: rules and dashboards)" \
     "$SETUP" teardown github --config "$DRILL" --yes --confirm-group "$DRG"
  manual "A9 after teardown github: the estate rules, the action groups and $URULE remain in $DRG"
  rw "A9 teardown all in $DRG (deletes every harness part; the untagged rule keeps the group)" \
     "$SETUP" teardown all --config "$DRILL" --yes --confirm-group "$DRG"
  manual "A9 after teardown all: $URULE and the group $DRG remain; the owner deletes both by hand"
fi
finish "T4 Azure on $RG"
