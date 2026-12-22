# shellcheck shell=bash
# Step estate-alerts (3.4.0, part estate "Azure and Entra"): the starter alert rules on Entra and Azure
# activity, harness/azure/estate/alerts.bicep, deployment harness-estate-alerts. Contract in
# steps/_registry.sh. Sourced: functions only.
#
# The starter kit is the team's after install (decision D8): a harness upgrade never redeploys it, and
# this step deploys the whole kit once. Run again by name it is REFUSED; --rule NAME[,NAME] deploys
# exactly those rules (add a new one, or reset an edited one). Inside a longer run (all) an installed
# kit is kept and skipped, so a full re-run still works.
# Sources: the Activity Log rules follow ACTIVITY_LOG_IN_WORKSPACE (recorded by estate-logs), the Entra
# rules ENTRA_EXPORT or another setting that already sends AuditLogs to the workspace.
# W-4c (export changed) is an Activity Log alert on the subscription setting that sends the Activity
# Log here; finding it needs Reader on the subscription (group V).
# The stale-rules guard (3.3.1, AZ-4) for the estate rules only: a rule whose source has gone is never
# deleted by a re-run (REFUSED), only with --remove-stale-rules after the plan shows it. The harness's
# W-4 is the github part's (github-alerts), never touched here.

ESTATE_ALERTS_DEPLOYMENT=harness-estate-alerts

estate_deployment_info() {  # estate_deployment_info NAME: "state<TAB>timestamp<TAB>starter release", empty when not deployed
  local out
  if ! out="$(az deployment group show $(S) -g "$RG" -n "$1" \
      --query "[properties.provisioningState, properties.timestamp, properties.parameters.tags.value.\"harness-starter\"]" -o tsv 2>&1)"; then
    case "$out" in *DeploymentNotFound*|*"could not be found"*|*ResourceGroupNotFound*) return 0 ;; esac
    die "could not read deployment $1 in $RG: $out"
  fi
  printf '%s' "$out" | tr '\n' '\t' | awk '{sub(/\t+$/, ""); sub(/\tNone$/, "\t"); printf "%s", $0}'
}

estate_alone() {  # this step is the only one in the run (run by name), not part of all
  [ "$(printf '%s' "${STEP_LIST:-}" | tr -s ' ' | sed 's/^ //; s/ $//')" = "$1" ]
}

estate_rule_known() {  # estate_rule_known SUFFIX: in rules.estate or rules.estate_on_request, or web-tests
  case " $RULES_ESTATE $RULES_ESTATE_ON_REQUEST web-tests " in *" $1 "*) return 0 ;; esac
  return 1
}

estate_rule_source() {  # estate_rule_source SUFFIX: entra, activity or none (W-4c export changed needs none)
  case "$1" in
    w1-*|w2-*|n4-*|n8-*|w4b-*) echo entra ;;
    w4c-activity-export-changed|web-tests) echo none ;;
    *) echo activity ;;
  esac
}

estate_alerts_sources() {  # ESTATE_ACT, ESTATE_ENTRA (yes|no), ESTATE_EXPORT (W-4c target), ESTATE_SUB_READ, ESTATE_ENTRA_READ
  ESTATE_ACT="$(get ACTIVITY_LOG_IN_WORKSPACE)"; [ "$ESTATE_ACT" = yes ] || ESTATE_ACT=no
  if [ "${ESTATE_LOGS_RESOLVED:-0}" = 1 ]; then
    # estate-logs is in this run: its read of the exports is the one to use (nothing exists yet on a first install).
    ESTATE_ENTRA="$ENTRA_RULES"; ESTATE_SUB_READ="$SUB_READ"; ESTATE_ENTRA_READ="$ENTRA_READ"
    ESTATE_EXPORT=""; [ "$ESTATE_ACT" = yes ] && ESTATE_EXPORT="$ACTIVITY_SOURCE"
    return 0
  fi
  local subs ents
  ESTATE_SUB_READ=yes; ESTATE_ENTRA_READ=yes
  subs="$(sub_exports)" || { ESTATE_SUB_READ=no; subs=""; }
  ESTATE_EXPORT=""
  if [ "$ESTATE_ACT" = yes ]; then
    # The setting that sends the Activity Log here: this install's when it does, else another team's.
    local own; own="$(get ACTIVITY_LOG_SETTING)"
    if [ -n "$own" ] && [ "$(lc "$(export_target "$subs" "$own")")" = "$(lc "$WS_ID")" ]; then ESTATE_EXPORT="$own"
    else ESTATE_EXPORT="$(printf '%s\n' "$subs" | awk -F'\t' -v w="$(lc "$WS_ID")" 'tolower($2) == w {print $1; exit}')"; fi
    if [ -z "$ESTATE_EXPORT" ] && [ "$ESTATE_SUB_READ" = no ]; then ESTATE_EXPORT="$own"; fi
  fi
  if [ "$(get ENTRA_EXPORT)" = yes ]; then ESTATE_ENTRA=yes
  else
    ESTATE_ENTRA=no
    ents="$(entra_exports)" || { ESTATE_ENTRA_READ=no; ents=""; }
    if [ -n "$(printf '%s\n' "$ents" | awk -F'\t' -v w="$(lc "$WS_ID")" 'tolower($2) == w {print $1; exit}')" ]; then ESTATE_ENTRA=yes; fi
  fi
}

estate_stale_rules() {  # STALE_IDS, STALE_NAMES (deleted with --remove-stale-rules), STALE_PROBLEMS, STALE_KEPT
  STALE_IDS=""; STALE_NAMES=""; STALE_KEPT=""; STALE_PROBLEMS=""
  local spec
  if [ "$ESTATE_ACT" = no ]; then
    if [ "$ESTATE_SUB_READ" = yes ]; then
      FOUND_IDS=""; FOUND_NAMES=""
      for spec in harness-w3-app-change-outside-pipeline:w3-app-changed-outside-pipeline harness-n5-role-assignment:n5-role-assigned \
                  harness-n6-key-vault-access:n6-key-vault-access-changed harness-w4c-activity-log-silent:w4c-activity-log-silent; do
        stale_one "$spec"
      done
      stale_family "the Activity Log no longer reaches $WS (no subscription diagnostic setting sends it there)" \
        "run harness/azure/setup.sh estate-logs with ACTIVITY_LOG_EXPORT='yes', or restore the setting that sent it"
    else STALE_KEPT="$STALE_KEPT W-3 W-4c N-5 N-6"; fi
  fi
  if [ "$ESTATE_ENTRA" = no ]; then
    if [ "$ESTATE_ENTRA_READ" = yes ]; then
      FOUND_IDS=""; FOUND_NAMES=""
      for spec in harness-w1-priv-role-added:w1-privileged-role-added harness-w2-sp-credential-added:w2-app-credential-added \
                  harness-n4-new-user-or-guest:n4-user-or-guest-added harness-n8-app-or-consent:n8-app-or-consent-added \
                  harness-w4b-audit-logs-silent:w4b-entra-audit-log-silent; do
        stale_one "$spec"
      done
      stale_family "AuditLogs no longer reach $WS (no Entra diagnostic setting sends them there)" \
        "ENTRA_EXPORT='yes' and harness/azure/setup.sh estate-logs, or restore the setting that sent them"
    else STALE_KEPT="$STALE_KEPT W-1 W-2 W-4b N-4 N-8"; fi
  fi
}

estate_alerts_user_params() {  # the team's parameters file (web tests, roles, groups), or nothing
  local f="$ROOT/harness/azure/estate/alerts.parameters.json"
  [ -f "$f" ] && printf '%s' "$f"
  return 0
}

step_estate_alerts_plan() {
  ESTATE_ALERTS_SKIP=0; ESTATE_RULES=""
  local info state when starter r
  info="$(estate_deployment_info "$ESTATE_ALERTS_DEPLOYMENT")"
  state="$(printf '%s' "$info" | cut -f1)"; when="$(printf '%s' "$info" | cut -f2 | cut -c1-10)"; starter="$(printf '%s' "$info" | cut -f3)"
  if [ "$state" = Succeeded ] && [ -z "$RULES_ONLY" ]; then
    if estate_alone estate-alerts; then
      refuse "estate-alerts is installed (deployed $when, starter kit ${starter:-unknown}) and the rules are the team's now: setup never redeploys the kit. Add or reset single rules with --rule NAME[,NAME] (names: $RULES_ESTATE $RULES_ESTATE_ON_REQUEST web-tests)."
    else
      say " kept: installed (deployed $when, starter kit ${starter:-unknown}), the team's rules; not redeployed (add or reset one: harness/azure/setup.sh estate-alerts --rule NAME)"
      ESTATE_ALERTS_SKIP=1
      return 0
    fi
  fi
  if [ -n "$RULES_ONLY" ]; then
    for r in $(printf '%s' "$RULES_ONLY" | tr ',' ' '); do
      if ! estate_rule_known "$r"; then refuse "--rule $r is not a starter rule of the Azure and Entra part (names: $RULES_ESTATE $RULES_ESTATE_ON_REQUEST web-tests)"; fi
    done
  fi
  paging_check || true
  if paging_text_missing estate-alerts; then refuse "$PAGING_TEXT_WHY"; fi
  estate_alerts_sources
  estate_stale_rules
  # The rules this run deploys: the starter kit, or exactly --rule; each only when its source reaches the workspace.
  local list skipped="" src
  if [ -n "$RULES_ONLY" ]; then list="$(printf '%s' "$RULES_ONLY" | tr ',' ' ')"; else list="$RULES_ESTATE"; fi
  for r in $list; do
    if [ "$r" = web-tests ]; then
      # TODO 58: the W-5 (and N-3) web tests and their alerts again, from the team's parameters file,
      # for example after a W-5 level change in alert-routes.yml. Nothing else is redeployed.
      if [ -z "$(estate_alerts_user_params)" ]; then
        refuse "--rule web-tests needs the team's harness/azure/estate/alerts.parameters.json (appInsightsId, productionUrls, exposureUrls)"
      elif ! python3 -I -c 'import json,sys; p=json.load(open(sys.argv[1])).get("parameters") or {}; v=lambda k: (p.get(k) or {}).get("value"); sys.exit(0 if v("appInsightsId") and (v("productionUrls") or v("exposureUrls")) else 1)' "$(estate_alerts_user_params)" 2>/dev/null; then
        # round 2 N21: without these the template deploys no web test and would still report Succeeded
        refuse "--rule web-tests: harness/azure/estate/alerts.parameters.json has no appInsightsId, or no productionUrls or exposureUrls, so nothing would be deployed. Fill them in first"
      fi
      ESTATE_RULES="$ESTATE_RULES $r"; continue
    fi
    src="$(estate_rule_source "$r")"
    if { [ "$src" = entra ] && [ "$ESTATE_ENTRA" = no ]; } || { [ "$src" = activity ] && [ "$ESTATE_ACT" = no ]; } \
       || { [ "$r" = w4c-activity-export-changed ] && [ -z "$ESTATE_EXPORT" ]; }; then
      skipped="$skipped $r"
      if [ -n "$RULES_ONLY" ]; then
        refuse "--rule $r: its source does not reach $WS ($( [ "$src" = none ] && echo 'no subscription export of the Activity Log to watch' || echo "$src log not exported here")); run harness/azure/setup.sh estate-logs first"
      fi
    else ESTATE_RULES="$ESTATE_RULES $r"; fi
  done
  local per n=0
  case "$(get FREQUENCY_MINUTES)" in 5) per=1.50 ;; 10) per=1.00 ;; *) per=0.50 ;; esac
  say " harness/azure/estate/alerts.bicep, deployment $ESTATE_ALERTS_DEPLOYMENT$( [ -n "$RULES_ONLY" ] && echo " (--rule: exactly these, nothing else)")"
  say "    rules every $(get FREQUENCY_MINUTES) minutes, named alert-$STEM-<rule>, each to the group of its alert-routes.yml level:"
  say "    W-1 $(paging_rule_level W-1), W-2 $(paging_rule_level W-2), W-3 $(paging_rule_level W-3), W-4c $(paging_rule_level W-4c), W-5 $(paging_rule_level W-5), the others notify ($(get AG_NOTIFY_NAME)):"
  for r in $ESTATE_RULES; do
    case "$r" in
      w4c-activity-export-changed) say "      $r (Activity Log alert, free, $(paging_rule_level W-4c): watches subscription setting $ESTATE_EXPORT)" ;;
      w4b-*|w4c-activity-log-silent) say "      $r (hourly, notify)"; n=$((n + 1)) ;;
      web-tests) say "      web-tests: the availability tests of alerts.parameters.json and their alerts (W-5 $(paging_rule_level W-5), N-3 notify); App Insights pricing" ;;
      *) say "      $r"; n=$((n + 1)) ;;
    esac
  done
  [ -z "${skipped// /}" ] || say "    not created (their log does not reach $WS, so they could never fire):$skipped"
  if [ -z "$RULES_ONLY" ] && [ -n "$(estate_alerts_user_params)" ]; then
    say "    with the team's parameters file harness/azure/estate/alerts.parameters.json (web tests W-5 and N-3 when it sets appInsightsId)"
  fi
  say "    Cost: $n rules x about USD $per a month = USD $(python3 -I -c "print(f'{$n*$per:.2f}')"), the Activity Log alert is free."
  if [ "$ESTATE_ACT" = yes ] && [ "$ESTATE_SUB_READ" = no ]; then
    say "NOTE: could not list the subscription diagnostic settings (needs Reader on subscription $SUB); W-4c watches the recorded setting ${ESTATE_EXPORT:-(none)}."
  fi
  if [ "$ESTATE_ENTRA" = no ] && [ "$ESTATE_ENTRA_READ" = no ]; then
    say "NOTE: ENTRA_EXPORT=no and the Entra diagnostic settings could not be read (needs an Entra role): the Entra rules are not created."
  fi
  if [ -n "${STALE_NAMES// /}" ]; then
    say " DELETE existing alert rules that can never fire (their log no longer reaches $WS; --remove-stale-rules):"
    say "   $STALE_NAMES"
  fi
  [ -z "${STALE_KEPT// /}" ] || say "NOTE: rules$STALE_KEPT are not deployed, and existing ones are kept: the diagnostic settings could not be read."
  if [ -n "$STALE_PROBLEMS" ]; then refuse "alert rules whose source has gone would be left unable to fire:$STALE_PROBLEMS"; fi
  local up; up="$(estate_alerts_user_params)"
  if [ -n "$up" ]; then
    local bad
    bad="$(python3 -I - "$up" "$ROOT/harness/azure/estate/alerts.bicep" <<-'PY'
	import json, re, sys
	try:
	    p = json.load(open(sys.argv[1])).get("parameters") or {}
	except Exception as e:
	    print(f"not valid JSON ({e})"); sys.exit(0)
	known = set(re.findall(r"^param (\w+) ", open(sys.argv[2]).read(), re.M))
	bad = sorted(set(p) - known)
	if bad:
	    print("parameters the template does not have: " + ", ".join(bad))
	PY
    )"
    [ -z "$bad" ] || refuse "harness/azure/estate/alerts.parameters.json: $bad (copy alerts.parameters.example.json of this release)"
  fi
}

step_estate_alerts_apply() {
  if [ "${ESTATE_ALERTS_SKIP:-0}" = 1 ]; then say "   estate-alerts kept (installed, the team's)"; return 0; fi
  stage_remove_stale
  local tags pf up only
  tags="$(tags_json estate)"
  only='[]'
  if [ -n "$RULES_ONLY" ]; then only="$(csv_json "$RULES_ONLY")"; fi
  pf="$(mktemp)"; chmod 600 "$pf"; TMPFILES="$TMPFILES $pf"
  paging_py --check >/dev/null || die "$(paging_routes): paging levels are not valid (python3 harness/azure/lib/paging_levels.py --check); nothing deployed"
  P_WS="$WS" P_STEM="$STEM" P_AG_PAGE="$(get AG_PAGE_NAME)" P_AG_NOTIFY="$(get AG_NOTIFY_NAME)" \
  P_AG_TEXT="$(paging_text_ag)" P_LEVELS="$(paging_levels_json)" \
  P_TAGS="$tags" P_ONLY="$only" P_EXPORT="$ESTATE_EXPORT" P_ENTRA="$ESTATE_ENTRA" P_ACT="$ESTATE_ACT" \
  P_FREQ="$(get FREQUENCY_MINUTES)" P_CALLERS="$(get PIPELINE_CALLER_IDS)" P_LOC="$LOC" \
  python3 -I - "$pf" <<-'PY'
	import json, os, sys
	E = os.environ
	p = {
	    "workspaceName": E["P_WS"], "location": E["P_LOC"], "installStem": E["P_STEM"],
	    "pageActionGroupName": E["P_AG_PAGE"], "notifyActionGroupName": E["P_AG_NOTIFY"],
	    "pageTextActionGroupName": E["P_AG_TEXT"], "pageLevels": json.loads(E["P_LEVELS"]),
	    "tags": json.loads(E["P_TAGS"]), "onlyRules": json.loads(E["P_ONLY"]), "activityExportName": E["P_EXPORT"],
	    "enableEntraRules": E["P_ENTRA"] == "yes", "enableActivityRules": E["P_ACT"] == "yes",
	    "evaluationFrequencyMinutes": int(E["P_FREQ"] or 15),
	}
	# Only when PIPELINE_CALLER_IDS is set: an empty list here would replace the team's own
	# pipelineCallerIds in its parameters file (deployed first), and every pipeline deploy would page W-3.
	callers = [x.strip() for x in E["P_CALLERS"].split(",") if x.strip()]
	if callers:
	    p["pipelineCallerIds"] = callers
	json.dump({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
	           "contentVersion": "1.0.0.0", "parameters": {k: {"value": v} for k, v in p.items()}}, open(sys.argv[1], "w"), indent=1)
	PY
  up="$(estate_alerts_user_params)"
  step "Azure and Entra alert rules: $ESTATE_RULES"
  if [ -n "$up" ]; then
    # The team's file first, setup's values after it (the later -p wins for the same name).
    az deployment group create $(S) -g "$RG" -n "$ESTATE_ALERTS_DEPLOYMENT" -f "$ROOT/harness/azure/estate/alerts.bicep" \
      -p @"$up" -p @"$pf" --query properties.provisioningState -o tsv
  else
    az deployment group create $(S) -g "$RG" -n "$ESTATE_ALERTS_DEPLOYMENT" -f "$ROOT/harness/azure/estate/alerts.bicep" \
      -p @"$pf" --query properties.provisioningState -o tsv
  fi
}

step_estate_alerts_check() {
  if [ "${ESTATE_ALERTS_SKIP:-0}" = 1 ]; then return 0; fi
  local st
  st="$(az deployment group show $(S) -g "$RG" -n "$ESTATE_ALERTS_DEPLOYMENT" --query properties.provisioningState -o tsv 2>/dev/null || true)"
  [ "$st" = Succeeded ] || die "check: deployment $ESTATE_ALERTS_DEPLOYMENT is '${st:-not found}', not Succeeded"
  say "   check: $ESTATE_ALERTS_DEPLOYMENT Succeeded. The rules are the team's now: edit them in the portal, add your own"
  say "   from harness/azure/estate/team-rule.example.bicep (copy into team-azure-alerts/); upgrades never touch them."
}
