# shellcheck shell=bash
# Step github-alerts (3.4.0, part github): harness/azure/github/alerts.bicep, deployment
# harness-github-alerts. The rules on the harness's own rows and W-4 (monitoring changed); rule names
# alert-<stem>-<suffix>, suffixes from setup-questions.json rules.github (RULES_GITHUB). Harness-owned:
# every upgrade redeploys it; a rule changed outside setup is drift (lib/drift.sh), refused until
# --overwrite-drift. Writing alert rules pages the on-call owner once through W-4 (the plan says so).
#
# W-4 reads AzureActivity. Group V: whether the Activity Log reaches the workspace is the value the
# estate-logs step records, ACTIVITY_LOG_IN_WORKSPACE, so this step never reads the subscription's
# diagnostic settings and Owner (or Contributor) on the resource group is enough.
# Contract: steps/_registry.sh. Functions only.

gpart_lib() { declare -F drift_plan >/dev/null || . "$HERE/lib/drift.sh"; }   # lib/drift.sh (G0 may source it in setup.sh)

gpart_get() {  # gpart_get KEY: the setup.env value, else the default in setup-questions.json (upgrade asks nothing)
  local v; v="$(get "$1")"
  if [ -z "$v" ]; then v="$(kv KDEF "$1")"; case "$v" in =*) v="$(get "${v#=}")" ;; esac; fi
  printf '%s' "$v"
}

github_alerts_w4() {  # sets GA_W4 (yes, no, later) and GA_W4_TEXT from ACTIVITY_LOG_IN_WORKSPACE
  case "$(get ACTIVITY_LOG_IN_WORKSPACE)" in
    yes) GA_W4=yes; GA_W4_TEXT="yes (the Activity Log reaches $WS: ACTIVITY_LOG_IN_WORKSPACE=yes, recorded by estate-logs)" ;;
    no) GA_W4=no; GA_W4_TEXT="not created: the subscription Activity Log does not reach $WS (ACTIVITY_LOG_IN_WORKSPACE=no), so W-4 could never fire" ;;
    *) case " ${STEP_LIST:-} " in
         *" estate-logs "*) GA_W4=later; GA_W4_TEXT="decided by estate-logs in this run (created when the Activity Log reaches $WS)" ;;
         *) GA_W4=no; GA_W4_TEXT="not created: ACTIVITY_LOG_IN_WORKSPACE is not recorded yet. Run harness/azure/setup.sh estate-logs, then github-alerts again, to add W-4" ;;
       esac ;;
  esac
}

github_alerts_names() {  # the rules this run deploys, one name per line (rules.github order); needs GA_W4
  local r
  for r in $RULES_GITHUB; do
    case "$r" in
      w4-monitoring-changed) [ "$GA_W4" != no ] || continue ;;
      estate-jobs-missed) [ -n "$(get ESTATE_REPO)" ] || continue ;;
      finding-opened|item-overdue|exploited-vulnerability-overdue) [ "$(gpart_get SECURITY_ALERT_RULES)" = yes ] || continue ;;
    esac
    printf 'alert-%s-%s\n' "$STEM" "$r"
  done
}

github_alerts_stale() {  # GA_STALE_ID: the existing W-4 when ACTIVITY_LOG_IN_WORKSPACE=no (stale-rules guard, 3.3.1 AZ-4)
  GA_STALE_ID=""
  [ "$(get ACTIVITY_LOG_IN_WORKSPACE)" = no ] || return 0
  GA_STALE_ID="$(printf '%s\n' "$RG_RESOURCES" | awk -F'\t' -v n="$(lc "alert-$STEM-w4-monitoring-changed")" -v t="$(lc "$T_RULE")" \
    'tolower($1) == n && tolower($2) == t {print $3; exit}')"
}

github_alerts_cost() {  # one line: the monthly cost of the rules this run deploys
  local freq per ev=2 hourly=0 sec missed
  freq="$(gpart_get FREQUENCY_MINUTES)"; sec="$(gpart_get SECURITY_ALERT_RULES)"; missed="$(gpart_get MISSED_RUN_RULES)"
  case "$freq" in 5) per=1.50 ;; 10) per=1.00 ;; *) per=0.50 ;; esac
  [ "$sec" != yes ] || { ev=$((ev + 1)); hourly=$((hourly + 2)); }
  [ "$GA_W4" = no ] || ev=$((ev + 1))
  if [ "$missed" = yes ]; then
    hourly=$((hourly + 4)); [ -z "$(get ESTATE_REPO)" ] || hourly=$((hourly + 1))
  fi
  printf 'Cost: %s rules every %s minutes x USD %s + %s hourly rules x USD 0.50 = USD %s per month (Log Analytics alert pricing; disabled rules are free)' \
    "$ev" "$freq" "$per" "$hourly" "$(python3 -I -c "print(f'{$ev*$per+$hourly*0.5:.2f}')")"
}

step_github_alerts_plan() {
  gpart_lib
  github_alerts_w4
  github_alerts_stale
  [ -z "$RULES_ONLY" ] || refuse "github-alerts: --rule applies to the team's starter rules (estate-alerts); the harness rules are always deployed together"
  local missed sec estate names
  missed="$(gpart_get MISSED_RUN_RULES)"; sec="$(gpart_get SECURITY_ALERT_RULES)"; estate="$(get ESTATE_REPO)"
  names="$(github_alerts_names)"
  say "   harness/azure/github/alerts.bicep -> $(printf '%s\n' "$names" | grep -c .) rules alert-$STEM-<name>, to $(get AG_PAGE_NAME) (page) or $(get AG_NOTIFY_NAME) (notify), every $(gpart_get FREQUENCY_MINUTES) minutes or hourly:"
  say "     $(printf '%s\n' "$names" | sed "s/^alert-$STEM-//" | tr '\n' ' ')"
  say "   W-4 (monitoring changed, page): $GA_W4_TEXT"
  say "   Missed-run rules: $( [ "$missed" = yes ] && echo on || echo 'created disabled (MISSED_RUN_RULES=no)'); repos expected to report: $(expected_repos | tr '\n' ' ')$( [ -n "$(get DAILY_WATCH_REPOS)" ] && echo "(repo watch once a day: $(get DAILY_WATCH_REPOS))")"
  if [ -n "$estate" ]; then say "   Estate jobs (estate-github, estate-azure, estate-watch) of $estate: estate-jobs-missed"
  else say "   Estate jobs: no rule (ESTATE_REPO is empty; set it to the harness repo to watch its estate jobs)"; fi
  say "   Security rules (finding opened, item overdue, exploited vulnerability overdue): $sec"
  if [ -n "$GA_STALE_ID" ]; then
    if [ "$REMOVE_STALE" = 1 ]; then
      say "   DELETE alert-$STEM-w4-monitoring-changed: it can never fire (no Activity Log reaches $WS; --remove-stale-rules)"
    else
      refuse "github-alerts: W-4 (alert-$STEM-w4-monitoring-changed) exists, but the Activity Log no longer reaches $WS (ACTIVITY_LOG_IN_WORKSPACE=no): the condition W-4c reports. Setup does not delete it. Restore the export (harness/azure/setup.sh estate-logs), or run again with --remove-stale-rules to delete it"
    fi
  fi
  say "   $(github_alerts_cost)"
  drift_plan github-alerts rule
}

github_alerts_params() {  # writes the parameters file for alerts.bicep (mode 600), prints its path
  local f; f="$(mktemp)"; chmod 600 "$f"; TMPFILES="$TMPFILES $f"
  local tags; tags="$(tags_json github)" || exit 1
  P_WS="$WS" P_LOC="$LOC" P_STEM="$STEM" P_AG_PAGE="$(get AG_PAGE_NAME)" P_AG_NOTIFY="$(get AG_NOTIFY_NAME)" \
  P_FREQ="$(gpart_get FREQUENCY_MINUTES)" P_MISSED="$(gpart_get MISSED_RUN_RULES)" P_SEC="$(gpart_get SECURITY_ALERT_RULES)" \
  P_W4="$GA_W4" P_EXPECTED="$(expected_repos | tr '\n' ',')" P_DAILY="$(get DAILY_WATCH_REPOS)" P_ESTATE="$(get ESTATE_REPO)" \
  P_TAGS="$tags" python3 -I - "$f" <<'PY'
import json, os, sys
E = os.environ
def csv(v):
    return [x.strip() for x in v.split(",") if x.strip()]
p = {"workspaceName": E["P_WS"], "location": E["P_LOC"], "installStem": E["P_STEM"],
     "pageActionGroupName": E["P_AG_PAGE"], "notifyActionGroupName": E["P_AG_NOTIFY"],
     "evaluationFrequencyMinutes": int(E["P_FREQ"]), "missedRunRulesEnabled": E["P_MISSED"] == "yes",
     "securityRulesEnabled": E["P_SEC"] == "yes", "activityRulesEnabled": E["P_W4"] == "yes",
     "expectedRepos": csv(E["P_EXPECTED"]), "dailyWatchRepos": csv(E["P_DAILY"]), "estateRepo": E["P_ESTATE"],
     "tags": json.loads(E["P_TAGS"])}
json.dump({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
           "contentVersion": "1.0.0.0", "parameters": {k: {"value": v} for k, v in p.items()}}, open(sys.argv[1], "w"), indent=1)
PY
  printf '%s' "$f"
}

step_github_alerts_apply() {
  gpart_lib
  # estate-logs may have recorded ACTIVITY_LOG_IN_WORKSPACE earlier in this run: decide W-4 again.
  github_alerts_w4
  [ "$GA_W4" != later ] || GA_W4=no
  local pf; pf="$(github_alerts_params)"
  az deployment group create $(S) -g "$RG" -n "$SDEPLOY_github_alerts" -f "$HERE/github/alerts.bicep" -p @"$pf" \
    --query properties.provisioningState -o tsv
  github_alerts_stale
  if [ -n "$GA_STALE_ID" ] && [ "$REMOVE_STALE" = 1 ]; then
    say "   deleting alert-$STEM-w4-monitoring-changed (can never fire: no Activity Log reaches $WS)"
    az resource delete $(S) --ids "$GA_STALE_ID" -o none
  fi
  # shellcheck disable=SC2046
  drift_record github-alerts rule $(github_alerts_names)
}

step_github_alerts_check() {
  local have n missing="" count=0
  have="$(az monitor scheduled-query list $(S) -g "$RG" --query "[].name" -o tsv)" || die "could not list the alert rules in $RG"
  for n in $(github_alerts_names); do
    count=$((count + 1))
    printf '%s\n' "$have" | grep -qixF "$n" || missing="$missing $n"
  done
  [ -z "$missing" ] || die "github-alerts: rules missing after the deployment:$missing"
  say "   $count harness rules in $RG$( [ "$GA_W4" = yes ] && echo ', W-4 included' || echo ', no W-4 (no Activity Log in the workspace)')"
}
