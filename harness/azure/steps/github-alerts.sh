# shellcheck shell=bash
# Step github-alerts (3.4.0, part github): harness/azure/github/alerts.bicep, deployment
# harness-github-alerts. The rules on the harness's own rows and W-4 (monitoring changed); rule names
# alert-<stem>-<suffix>, suffixes from setup-questions.json rules.github (RULES_GITHUB). Harness-owned:
# every upgrade redeploys it; a rule changed outside setup is drift (lib/drift.sh), refused until
# --overwrite-drift. Writing alert rules pages the on-call owner through W-4, once per resource type it writes (the plan says so).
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
      estate-jobs-missed) [ -n "$(estate_repo)" ] || continue ;;
      finding-opened|item-overdue|exploited-vulnerability-overdue) [ "$(gpart_get SECURITY_ALERT_RULES)" = yes ] || continue ;;
    esac
    printf 'alert-%s-%s\n' "$STEM" "$r"
  done
}

github_alerts_stale() {  # GA_STALE: "name<TAB>id" of each existing rule this run no longer manages (stale-rules guard)
  # W-4 when ACTIVITY_LOG_IN_WORKSPACE=no (3.3.1 AZ-4); estate-jobs-missed when ESTATE_REPO is empty
  # (3.4.0 round 3 R3-4: left alone it would stay enabled, watching the old repo, outside the drift record).
  local want=""
  GA_STALE=""
  [ "$(get ACTIVITY_LOG_IN_WORKSPACE)" != no ] || want="alert-$STEM-w4-monitoring-changed"
  [ -n "$(estate_repo)" ] || want="$want alert-$STEM-estate-jobs-missed"
  [ -n "$want" ] || return 0
  GA_STALE="$(printf '%s\n' "$RG_RESOURCES" | awk -F'\t' -v w="$(lc "$want")" -v t="$(lc "$T_RULE")" \
    'BEGIN {n = split(w, a, " "); for (i = 1; i <= n; i++) want[a[i]] = 1}
     (tolower($1) in want) && tolower($2) == t && !seen[tolower($1)]++ {print $1 "\t" $3}')"
}

github_alerts_stale_why() {  # github_alerts_stale_why NAME: why that rule is stale, in words
  case "$(lc "$1")" in
    *-w4-monitoring-changed) printf 'it can never fire (no Activity Log reaches %s)' "$WS" ;;
    *) printf 'ESTATE_REPO is empty, so no rule watches the estate jobs (this one still watches the repo it was deployed for)' ;;
  esac
}

github_alerts_cost() {  # one line: the monthly cost of the rules this run deploys
  local freq per ev=2 hourly=0 sec missed
  freq="$(gpart_get FREQUENCY_MINUTES)"; sec="$(gpart_get SECURITY_ALERT_RULES)"; missed="$(gpart_get MISSED_RUN_RULES)"
  case "$freq" in 5) per=1.50 ;; 10) per=1.00 ;; *) per=0.50 ;; esac
  [ "$sec" != yes ] || { ev=$((ev + 1)); hourly=$((hourly + 2)); }
  [ "$GA_W4" = no ] || ev=$((ev + 1))
  if [ "$missed" = yes ]; then
    hourly=$((hourly + 4)); [ -z "$(estate_repo)" ] || hourly=$((hourly + 1))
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
  missed="$(gpart_get MISSED_RUN_RULES)"; sec="$(gpart_get SECURITY_ALERT_RULES)"; estate="$(estate_repo)"
  paging_check || true
  if paging_text_missing github-alerts; then refuse "$PAGING_TEXT_WHY"; fi
  names="$(github_alerts_names)"
  daily_watch_repos >/dev/null   # read once in this shell (one gh read per run)
  say "   harness/azure/github/alerts.bicep -> $(printf '%s\n' "$names" | grep -c .) rules alert-$STEM-<name>, every $(gpart_get FREQUENCY_MINUTES) minutes or hourly, each to the group of its"
  say "   alert-routes.yml level: W-6 (and the overdue KEV rule) $(paging_rule_level W-6), W-4 $(paging_rule_level W-4), the others notify ($(get AG_NOTIFY_NAME)):"
  say "     $(printf '%s\n' "$names" | sed "s/^alert-$STEM-//" | tr '\n' ' ')"
  say "   W-4 (monitoring changed, page): $GA_W4_TEXT"
  say "   Missed-run rules: $( [ "$missed" = yes ] && echo on || echo 'created disabled (MISSED_RUN_RULES=no)'); repos expected to report: $(expected_repos | tr '\n' ' ')$( [ -n "$(daily_watch_repos)" ] && echo "(repo watch once a day, 30 hours: $(daily_watch_repos))")"
  if [ -n "$estate" ]; then say "   Estate jobs (estate-github, estate-azure, estate-watch) of ESTATE_REPO $estate: estate-jobs-missed (expects their rows from $estate)"
  else say "   Estate jobs: no estate-jobs-missed rule (ESTATE_REPO is empty; set it to the harness repo to watch the estate jobs)"; fi
  say "   Security rules (finding opened, item overdue, exploited vulnerability overdue): $sec"
  local sn sid
  while IFS="$(printf '\t')" read -r sn sid; do
    [ -n "$sn" ] || continue
    if [ "$REMOVE_STALE" = 1 ]; then
      say "   DELETE $sn: $(github_alerts_stale_why "$sn") (--remove-stale-rules)"
    else
      case "$sn" in
        *-w4-monitoring-changed) refuse "github-alerts: W-4 ($sn) exists, but the Activity Log no longer reaches $WS (ACTIVITY_LOG_IN_WORKSPACE=no): the condition W-4c reports. Setup does not delete it. Restore the export (harness/azure/setup.sh estate-logs), or run again with --remove-stale-rules to delete it" ;;
        *) refuse "github-alerts: $sn exists, but ESTATE_REPO is empty in $CONFIG: the rule would stay enabled, watching the repo it was deployed for, outside setup's records. Set ESTATE_REPO to the harness repo (OWNER/REPO) to keep it, or run again with --remove-stale-rules to delete it" ;;
      esac
    fi
  done <<< "$GA_STALE"
  say "   $(github_alerts_cost)"
  drift_plan github-alerts rule
}

github_alerts_params() {  # writes the parameters file for alerts.bicep (mode 600), prints its path
  local f; f="$(run_tmp)"
  local tags; tags="$(tags_json github)" || exit 1
  python3 -I "$HERE/lib/deploy_params.py" "$f" "workspaceName=$WS" "location=$LOC" "installStem=$STEM" \
    "pageActionGroupName=$(get AG_PAGE_NAME)" "pageTextActionGroupName=$(paging_text_ag)" "notifyActionGroupName=$(get AG_NOTIFY_NAME)" \
    "pageLevels:json=$(paging_levels_json)" \
    "evaluationFrequencyMinutes:int=$(gpart_get FREQUENCY_MINUTES)" "missedRunRulesEnabled:bool=$(gpart_get MISSED_RUN_RULES)" \
    "securityRulesEnabled:bool=$(gpart_get SECURITY_ALERT_RULES)" "activityRulesEnabled:bool=$GA_W4" \
    "expectedRepos:csv=$(expected_repos | tr '\n' ',')" "dailyWatchRepos:csv=$(daily_watch_repos)" \
    "estateRepo=$(estate_repo)" "tags:json=$tags"
  printf '%s' "$f"
}

step_github_alerts_apply() {
  gpart_lib
  # estate-logs may have recorded ACTIVITY_LOG_IN_WORKSPACE earlier in this run: decide W-4 again.
  github_alerts_w4
  [ "$GA_W4" != later ] || GA_W4=no
  paging_py --check >/dev/null || die "$(paging_routes): paging levels are not valid (python3 harness/azure/lib/paging_levels.py --check); nothing deployed"
  daily_watch_repos >/dev/null
  local pf; pf="$(github_alerts_params)"
  az deployment group create $(S) -g "$RG" -n "$SDEPLOY_github_alerts" -f "$HERE/github/alerts.bicep" -p @"$pf" \
    --query properties.provisioningState -o tsv
  github_alerts_stale
  if [ "$REMOVE_STALE" = 1 ]; then
    local sn sid
    while IFS="$(printf '\t')" read -r sn sid; do
      [ -n "$sid" ] || continue
      say "   deleting $sn ($(github_alerts_stale_why "$sn"))"
      az resource delete $(S) --ids "$sid" -o none </dev/null
    done <<< "$GA_STALE"
  fi
  # shellcheck disable=SC2046
  drift_record github-alerts rule $(github_alerts_names)
}

step_github_alerts_check() {
  local have n missing="" count=0
  have="$(az monitor scheduled-query list $(S) -g "$RG" --query "[].name" -o tsv)" || die "could not list the alert rules in $RG"
  for n in $(github_alerts_names); do
    count=$((count + 1))
    # A here-string, not printf | grep -q: under pipefail an early grep exit gives printf SIGPIPE (141), a false
    # "missing" (review r13 I1).
    grep -qixF -- "$n" <<< "$have" || missing="$missing $n"
  done
  [ -z "$missing" ] || die "github-alerts: rules missing after the deployment:$missing"
  say "   $count harness rules in $RG$( [ "$GA_W4" = yes ] && echo ', W-4 included' || echo ', no W-4 (no Activity Log in the workspace)')"
}
