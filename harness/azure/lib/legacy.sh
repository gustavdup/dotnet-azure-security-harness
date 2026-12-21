# shellcheck shell=bash
# Sourced by harness/azure/setup.sh (3.4.0). The 3.3.1 full run, kept while the 3.4.0 steps are built: each step group moves its part into steps/<id>.sh; G10 deletes this file.
# Moved from setup.sh byte for byte unless a comment says otherwise; no code runs at source time
# except plain assignments.

collect() {
  load_config "$CONFIG"
  if [ "$NOASK" = 1 ] && [ ! -f "$CONFIG" ]; then die "no terminal to ask and no answers: $CONFIG not found (copy setup.env.example)"; fi
  [ "$NOASK" = 0 ] && say "Answers are saved to $CONFIG. Press Enter to keep the value in brackets, '-' for empty."
  collect_place
  ask EMAILS "Alert e-mail addresses, comma separated (all three action groups)" "" '^$|^[^ ,@]+@[^ ,@]+(,[^ ,@]+@[^ ,@]+)*$'
  ask PAGE_SMS "On-call SMS numbers, countrycode:number, comma separated (e.g. 1:XXXXXXXXXX, with your own country code)" "" '^$|^[0-9]{1,3}:[0-9]{6,14}(,[0-9]{1,3}:[0-9]{6,14})*$' \
      "Number without the leading 0. Azure sends an SMS at most once every 5 minutes per number."
  ask PAGE_VOICE "On-call voice numbers (same format)" "$(get PAGE_SMS)" '^$|^[0-9]{1,3}:[0-9]{6,14}(,[0-9]{1,3}:[0-9]{6,14})*$'
  ask BACKUP_SMS "Backup SMS numbers (paged by the escalation only)" "" '^$|^[0-9]{1,3}:[0-9]{6,14}(,[0-9]{1,3}:[0-9]{6,14})*$'
  ask BACKUP_VOICE "Backup voice numbers" "$(get BACKUP_SMS)" '^$|^[0-9]{1,3}:[0-9]{6,14}(,[0-9]{1,3}:[0-9]{6,14})*$'
  ask GITHUB_REPO "GitHub repository (owner/name)" "$(gh repo view --json nameWithOwner -q .nameWithOwner 2>/dev/null || true)" '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'
  [ -n "$(get GITHUB_ENVIRONMENT)" ] || put GITHUB_ENVIRONMENT harness-main
  printf '%s\n' "$(get GITHUB_ENVIRONMENT)" | grep -Eq '^[A-Za-z0-9_.-]+$' || die "GITHUB_ENVIRONMENT: letters, digits, '.', '_' and '-' only"
  # A second install in this subscription: its W-4 already watches the whole subscription's
  # Activity Log, so this install defaults to no Activity Log rules of its own (they would page twice).
  local act_default=yes
  [ -n "$(other_w4)" ] && act_default=no
  ask RECOMMENDED "Use the recommended settings? (rules every 15 minutes, Activity Log $( [ "$act_default" = yes ] && echo 'and Entra audit export' || echo 'export off (another install watches it), Entra audit export'), missed-run and security rules on, harness rows kept 365 days, no Teams, no escalation)" "yes" "$yesno" \
      "No: answer each setting. Every setting can also be set in $CONFIG (see setup.env.example)."
  if [ "$NOASK" = 1 ] || [ "$(get RECOMMENDED)" = no ]; then
    ask FREQUENCY_MINUTES "Alert rule frequency in minutes: 5 (about USD 1.50 per rule a month), 10, or 15 (about USD 0.50)" "15" '^(5|10|15)$' \
        "15 means an alert can arrive up to 15 minutes later."
    ask RETENTION_DAYS "Workspace default retention in days (AzureActivity, AuditLogs; 30 included in the price)" "30" "$days30_730"
    ask HARNESS_TABLE_RETENTION_DAYS "Days to keep harness rows (HarnessResults_CL; beyond 31 days about USD 0.10 per GB a month)" "$(table_days_default)" "$days30_730" \
        "Harness rows are small (well under 1 GB a year per repo), so a year costs cents. Trend panels need the history."
    ask USE_TEAMS "Post alerts to Teams through a Logic App (needs a Teams Workflows webhook URL)" "no" "$yesno"
    ask PIPELINE_CALLER_IDS "Deploy pipeline identities for W-3 (object or app ids, comma separated)" "" '^$|^[-0-9a-fA-F,]+$' \
        "Deploys by any other identity page (W-3). Empty: every App Service deploy pages. See harness/azure/estate/README.md."
    ask ACTIVITY_LOG_EXPORT "Export the subscription Activity Log to the workspace" "$act_default" "$yesno"
    ask ENTRA_EXPORT "Export Entra audit logs (needs Security Administrator or Global Administrator)" "yes" "$yesno" \
        "AuditLogs export works on Entra ID Free. Without it, rules W-1, W-2, N-4 and N-8 are not created."
    if [ "$(get ENTRA_EXPORT)" = yes ]; then
      ask ENTRA_SIGNIN_LOGS "Also export SignInLogs (needs Entra ID P1 or P2, more ingestion cost)" "no" "$yesno"
    else put ENTRA_SIGNIN_LOGS no; fi
    ask ESCALATION "Deploy the escalation Logic App (page the backup when nobody acknowledges)" "no" "$yesno"
    [ "$(get ESCALATION)" = yes ] && ask ESCALATION_WAIT_MINUTES "Minutes to wait for an acknowledgement" "15" '^([5-9]|[1-5][0-9]|60)$'
    ask MISSED_RUN_RULES "Turn on the missed-run rules now (they fire once until GitHub sends its first rows)" "yes" "$yesno"
    ask SECURITY_ALERT_RULES "Rules for open critical or high findings and overdue items (3 rules, about USD 1.50 a month)" "yes" "$yesno"
  else
    # Recommended: an answer already in setup.env is kept; only empty settings get the default.
    put_default FREQUENCY_MINUTES 15; put_default RETENTION_DAYS 30; put_default HARNESS_TABLE_RETENTION_DAYS "$(table_days_default)"
    put_default USE_TEAMS no; put_default ACTIVITY_LOG_EXPORT "$act_default"; put_default ENTRA_EXPORT yes
    put_default ENTRA_SIGNIN_LOGS no; put_default ESCALATION no; put_default MISSED_RUN_RULES yes; put_default SECURITY_ALERT_RULES yes
  fi
  # Only from setup.env (not asked): AzureActivity retention; empty leaves the workspace default.
  printf '%s\n' "$(get HARNESS_ACTIVITY_RETENTION_DAYS)" | grep -Eq "^$|$days30_730" || die "HARNESS_ACTIVITY_RETENTION_DAYS must be empty or 30 to 730"
  [ -n "$(get ESCALATION_WAIT_MINUTES)" ] || put ESCALATION_WAIT_MINUTES 15
  # The webhook URL is a bearer secret: it is only ever tested with ${TEAMS_WEBHOOK_URL:+set} (a
  # shell trace, bash -x, shows "set", never the URL), exported, and read by the Python that writes
  # the mode-600 parameters file (monitoring_params). It is never an argument of any command.
  if [ "$(get USE_TEAMS)" = yes ] && [ -z "${TEAMS_WEBHOOK_URL:+set}" ]; then
    # A dry run only shows the plan: it needs no webhook URL.
    [ "$NOASK" = 1 ] && [ "$DRY" = 1 ] && TEAMS_WEBHOOK_URL="(not needed for a dry run)"
    [ "$NOASK" = 1 ] && [ -z "${TEAMS_WEBHOOK_URL:+set}" ] && die "USE_TEAMS=yes needs TEAMS_WEBHOOK_URL in the environment when nothing is asked"
    if [ -z "${TEAMS_WEBHOOK_URL:+set}" ]; then
      printf 'Teams Workflows webhook URL (hidden, not saved): ' > "$TTY"; IFS= read -rs TEAMS_WEBHOOK_URL < "$TTY"; echo > "$TTY"
    fi
  fi
  [ -n "${TEAMS_WEBHOOK_URL+set}" ] || TEAMS_WEBHOOK_URL=""
  export TEAMS_WEBHOOK_URL
  [ "$(get USE_TEAMS)" = yes ] && [ -z "${TEAMS_WEBHOOK_URL:+set}" ] && die "USE_TEAMS=yes but no webhook URL: an empty URL would silently skip the Teams Logic App"
  [ "$DRY" = 1 ] || save_config
}

# Retention is never lowered without --lower-retention: shrinking it deletes rows. The current
# workspace and HarnessResults_CL retention are read (read only); an empty setting takes the
# current value (this is how --adopt records it), a lower one is raised to it.
retention_guard() {
  RETENTION_NOTES=""
  local cur_ws cur_tab want
  cur_ws="$(az monitor log-analytics workspace show $(S) -g "$RG" -n "$WS" --query retentionInDays -o tsv 2>/dev/null || true)"
  cur_tab="$(az monitor log-analytics workspace table show $(S) -g "$RG" --workspace-name "$WS" -n HarnessResults_CL --query retentionInDays -o tsv 2>/dev/null || true)"
  case "$cur_ws" in ''|*[!0-9]*) cur_ws="" ;; esac
  case "$cur_tab" in ''|*[!0-9]*) cur_tab="" ;; esac
  if [ -n "$cur_ws" ] && [ "$(get WORKSPACE_MODE)" != existing ]; then
    want="$(get RETENTION_DAYS)"
    if [ -z "$want" ]; then put RETENTION_DAYS "$cur_ws"
    elif [ "$want" -lt "$cur_ws" ] && [ "$LOWER_RETENTION" = 0 ]; then
      put RETENTION_DAYS "$cur_ws"
      RETENTION_NOTES="$RETENTION_NOTES
   Workspace retention stays $cur_ws days (setup.env asks for $want; --lower-retention to shrink it, which deletes older rows)."
    fi
  fi
  if [ -n "$cur_tab" ]; then
    want="$(get HARNESS_TABLE_RETENTION_DAYS)"
    if [ -z "$want" ]; then put HARNESS_TABLE_RETENTION_DAYS "$(( cur_tab > $(table_days_default) ? cur_tab : $(table_days_default) ))"
    elif [ "$want" -lt "$cur_tab" ] && [ "$LOWER_RETENTION" = 0 ]; then
      put HARNESS_TABLE_RETENTION_DAYS "$cur_tab"
      RETENTION_NOTES="$RETENTION_NOTES
   HarnessResults_CL retention stays $cur_tab days (setup.env asks for $want; --lower-retention to shrink it, which deletes older rows)."
    fi
  fi
  [ -z "$RETENTION_NOTES" ] || say "NOTE: retention is not lowered:$RETENTION_NOTES"
}

# Resource groups of other harness installs in this subscription (their W-4, old or new name).
other_w4() {
  az resource list $(S) --resource-type Microsoft.Insights/scheduledQueryRules \
    --query "[?(name=='harness-w4-diagnostic-settings-changed' || ends_with(name, '-w4-monitoring-changed')) && resourceGroup!='$(get RESOURCE_GROUP)'].resourceGroup" \
    -o tsv 2>/dev/null | sort -u | tr '\n' ' ' || true
}

# 3.3.1 (AZ-3, decision 8): every rule fires into an action group, so a group with no receiver is a
# silent install. The page group (W-1 to W-6, KEV) must have an SMS or voice number: e-mail alone
# does not wake anyone. The notify group (missed-run, findings, W-4b/W-4c) must reach someone by
# e-mail or Teams. A placeholder address (RFC 2606 and 6761 names: example.com/.net/.org, *.example,
# *.invalid, *.test, *.localhost), as in setup.env.example, reaches nobody and is refused too.
# Escalation with no backup number pages the same people again: a warning. Full run only.
placeholder_domains() {  # placeholder_domains "a@b,c@d": the placeholder domains in the list, one per line
  printf '%s\n' "$1" | tr ',' '\n' | awk -F@ 'NF > 1 { d = tolower($NF)
    if (d ~ /(^|\.)(example|invalid|test|localhost)$/ || d ~ /(^|\.)example\.(com|net|org)$/) print d }' | sort -u
}
receiver_check() {  # sets RECEIVER_PROBLEMS (refusals) and RECEIVER_WARNINGS
  RECEIVER_PROBLEMS=""; RECEIVER_WARNINGS=""
  local bad
  bad="$(placeholder_domains "$(get EMAILS)" | tr '\n' ' ' | sed 's/ $//')"
  if [ -n "$bad" ]; then
    RECEIVER_PROBLEMS="$RECEIVER_PROBLEMS
   EMAILS holds a placeholder address (at $bad), which nobody receives: set the real addresses in $CONFIG."
  fi
  if [ -z "$(get PAGE_SMS)$(get PAGE_VOICE)" ]; then
    RECEIVER_PROBLEMS="$RECEIVER_PROBLEMS
   The page group $(get AG_PAGE_NAME) has no SMS or voice number (PAGE_SMS, PAGE_VOICE): its alerts (W-1 to W-6,
   overdue KEV) would wake nobody. Set at least one on-call number in $CONFIG."
  fi
  if [ -z "$(get EMAILS)" ] && [ "$(get USE_TEAMS)" != yes ]; then
    RECEIVER_PROBLEMS="$RECEIVER_PROBLEMS
   The notify group $(get AG_NOTIFY_NAME) has no e-mail address and no Teams (EMAILS, USE_TEAMS): missed-run,
   open finding and source-silent alerts would reach nobody. Set EMAILS, or USE_TEAMS='yes'."
  fi
  if [ "$(get ESCALATION)" = yes ] && [ -z "$(get BACKUP_SMS)$(get BACKUP_VOICE)" ]; then
    RECEIVER_WARNINGS="$RECEIVER_WARNINGS
WARNING: ESCALATION='yes' but BACKUP_SMS and BACKUP_VOICE are empty: an unacknowledged page escalates to the
   backup group $(get AG_BACKUP_NAME), which then holds only the same e-mail addresses. Set a backup number."
  fi
}

b_text() {  # b_text FOREIGN KEY WHAT SUFFIX: the plan's B1/B2 state
  if [ -n "$1" ] && [ "$(get "$2")" = yes ]; then
    printf 'not created: setting %s (not this install'"'"'s) already sends %s here; used as the source, never changed or deleted' "$1" "$3"
  else printf '%s%s' "$(get "$2")" "$( [ "$(get "$2")" = yes ] && printf '%s' "$4")"; fi
}

plan() {
  step "Plan (subscription $SUB, tenant $(get TENANT_ID))"
  print_names
  cat <<EOF
 A  Resource group $RG ($LOC$( [ -n "$RG_EXISTS" ] && echo ', exists' || echo ', new')) and workspace $WS, $(get RETENTION_DAYS) days default retention$( [ "$(get WORKSPACE_MODE)" = existing ] && echo ' (existing workspace, kept)')
 B1 Activity Log export to the workspace (subscription diagnostic setting $ACT_NAME): $(b_text "$ACT_FOREIGN" ACTIVITY_LOG_EXPORT "the Activity Log" "")
 B2 Entra export, diagnostic setting $ENTRA_NAME: $(b_text "$ENTRA_FOREIGN" ENTRA_EXPORT AuditLogs " (AuditLogs$( [ "$(get ENTRA_SIGNIN_LOGS)" = yes ] && echo ', SignInLogs'); categories already on stay on)")
 C  harness/azure/estate/alerts.bicep: action groups $(get AG_PAGE_NAME), $(get AG_BACKUP_NAME), $(get AG_NOTIFY_NAME),
    rules every $(get FREQUENCY_MINUTES) minutes: Entra (W-1, W-2, N-4, N-8): $ENTRA_RULES$( [ -n "$ENTRA_SOURCE" ] && echo " (the workspace already receives AuditLogs from setting $ENTRA_SOURCE)"), AzureActivity (W-3, W-4, N-5, N-6): $ACTIVITY_RULES$( [ -n "$ACTIVITY_SOURCE" ] && [ "$(get ACTIVITY_LOG_EXPORT)" = no ] && echo " (the workspace already receives the Activity Log from setting $ACTIVITY_SOURCE)"),
    Teams Logic App: $(get USE_TEAMS)
      e-mail: $(mask "$(get EMAILS)")   page SMS: $(mask "$(get PAGE_SMS)")   page voice: $(mask "$(get PAGE_VOICE)")
      backup SMS: $(mask "$(get BACKUP_SMS)")   backup voice: $(mask "$(get BACKUP_VOICE)")
 E0 GitHub $(env_text) (before E1)
 E1 Managed identity $ID_NAME and its federated credential for environment $ENVN of $REPO
    (subject read from GitHub: $(oidc_subject 2>/dev/null || echo '(could not read)'))
 D  harness/azure/core/results.bicep: table HarnessResults_CL (schema $SCHEMA_TARGET, kept $TABLE_DAYS days), DCR $DCR_NAME, Grafana dashboards
    "$DASH_ACTION_NEEDED", "$DASH_HEALTH", "$DASH_PRS_ACTIONS" (Azure Monitor dashboards with Grafana, free), harness rules (missed-run rules on: $(get MISSED_RUN_RULES);
    open critical or high finding or scheduled check in ERROR, overdue item, overdue KEV item: $(get SECURITY_ALERT_RULES)), Monitoring Metrics Publisher for $ID_NAME on the DCR only
    missed-run rules per repo, expected repos: $(expected_repos | tr '\n' ' ')$( [ -n "$(get DAILY_WATCH_REPOS)" ] && echo "(watch once a day: $(get DAILY_WATCH_REPOS))")
    AzureActivity retention: $( [ -n "$(get HARNESS_ACTIVITY_RETENTION_DAYS)" ] && echo "$(get HARNESS_ACTIVITY_RETENTION_DAYS) days" || echo 'not changed (workspace default)')
 C2 Escalation Logic App $LA_ESC (wait $(get ESCALATION_WAIT_MINUTES) min), Monitoring Reader on the
    subscription and Monitoring Metrics Publisher on the DCR for its own identity, and a metric alert that pages
    the backup when one of its runs fails: $(get ESCALATION)
 E2 GitHub $REPO: variables $VAR_TEXT,
    HARNESS_AZURE_SCHEMA=$SCHEMA_TARGET (after D succeeds)
    HARNESS_AZURE_SCHEMA=$SCHEMA_TARGET also on the other connected repos: $(other_repos_text)
Cost: about $nrules alert rules x USD $per + $nmissed hourly missed-run rules x USD 0.50 + $nsec hourly overdue rules x USD 0.50
+ $nsilent hourly source-silent rules x USD 0.50
= USD $(python3 -I -c "print(f'{$nrules*$per+($nmissed+$nsec+$nsilent)*0.5:.2f}')") per month, plus Log Analytics ingestion (small for the harness; AuditLogs and AzureActivity
depend on the tenant), harness rows kept $TABLE_DAYS days (beyond 31 days about USD 0.10 per GB a month, cents for the harness)
and a few cents for Logic App runs.
Side effects: each action group sends a "you were added" e-mail or SMS to every receiver. Deploying
writes alert rules, action groups, the DCR, the table, Logic Apps and the federated credential, which
rule W-4 (sev 0, page) reports once its own rule exists.
EOF
  if [ "$ACTIVITY_RULES" = no ]; then
    say "WARNING: no Activity Log reaches $WS (ACTIVITY_LOG_EXPORT=no and no subscription setting sends it there):"
    say "   W-3, W-4, N-5 and N-6 are not created; they could never fire. Export later (ACTIVITY_LOG_EXPORT='yes') to add them."
  fi
  if [ -n "${STALE_NAMES// /}" ]; then
    say " C3 DELETE existing alert rules that can never fire (no Activity Log or AuditLogs reaches $WS; --remove-stale-rules):"
    say "   $STALE_NAMES"
  fi
  if [ -n "$STALE_PROBLEMS" ]; then
    say "REFUSED: alert rules whose source has gone would be left unable to fire:$STALE_PROBLEMS"
  fi
  if [ -n "$(get DASHBOARD_NAME)" ] && rg_has "$(get DASHBOARD_NAME)" Microsoft.Dashboard/dashboards; then
    say "NOTE: dashboard $(get DASHBOARD_NAME) (Action needed before 3.3.1) is replaced by $DASH_ACTION_NEEDED and is not deleted:"
    say "   delete it in the portal once $DASH_ACTION_NEEDED works (teardown removes it too: it carries harness-install=$STEM)."
  fi
  if [ -n "${STALE_KEPT// /}" ]; then
    say "NOTE: rules$STALE_KEPT are not deployed, and existing ones are kept: the diagnostic settings could not be read."
  fi
  if [ -n "${OTHER_W4// /}" ]; then
    say "WARNING: another harness install in this subscription (resource group: $OTHER_W4) has W-4, a"
    say "   subscription-wide AzureActivity rule (sev 0, pages). This deploy writes alert rules, action groups and"
    say "   diagnostic settings, so that install's on-call is paged. Tell them first, or have them disable its"
    say "   W-4 rule (monitoring or diagnostic settings changed) for the deploy and turn it back on after."
  fi
  [ -z "$RECEIVER_WARNINGS" ] || say "${RECEIVER_WARNINGS#?}"
  if [ -n "$RECEIVER_PROBLEMS" ]; then
    say "REFUSED: alerts would reach nobody:$RECEIVER_PROBLEMS"
  fi
  if [ -n "$NAME_PROBLEMS" ]; then
    say "REFUSED: names of the existing install are not clear:$NAME_PROBLEMS"
  fi
  if [ -n "$EXPORT_PROBLEMS" ]; then
    say "REFUSED: this would redirect another install's export:$EXPORT_PROBLEMS"
  fi
  if [ -n "$VAR_PROBLEMS" ]; then
    say "REFUSED: GitHub variables that are not this install's:$VAR_PROBLEMS"
  fi
}

stage_a() {
  step "A  resource group and workspace"
  if [ "$(get WORKSPACE_MODE)" = existing ]; then
    retry_once az monitor log-analytics workspace show $(S) -g "$RG" -n "$WS" --query provisioningState -o tsv
    return
  fi
  # An existing group is left as it is (its tags may be someone else's); a new one gets the tags.
  [ -n "$RG_EXISTS" ] || retry_once az group create $(S) -n "$RG" -l "$LOC" --tags harness=setup $TAGS_CLI -o none
  retry_once az monitor log-analytics workspace create $(S) -g "$RG" -n "$WS" -l "$LOC" --retention-time "$(get RETENTION_DAYS)" \
    --tags $TAGS_CLI --query provisioningState -o tsv
}

stage_b() {
  if [ "$(get ACTIVITY_LOG_EXPORT)" = yes ] && [ -n "$ACT_FOREIGN" ]; then
    say "B1 skipped: setting $ACT_FOREIGN (not this install's) already sends the Activity Log to $WS"
  elif [ "$(get ACTIVITY_LOG_EXPORT)" = yes ]; then
    step "B1 Activity Log export"
    local had; had="$(export_target "$SUB_EXPORTS" "$ACT_NAME")"
    az deployment sub create $(S) -n "$ACT_NAME" -l "$LOC" -f "$ROOT/harness/azure/estate/activity-log.bicep" \
      -p workspaceId="$WS_ID" settingName="$ACT_NAME" --query properties.provisioningState -o tsv
    # Recorded so teardown deletes only an export this install created (3.3.0, I12).
    [ -n "$had" ] || { put ACTIVITY_LOG_SETTING_CREATED yes; save_config; }
  fi
  if [ "$(get ENTRA_EXPORT)" = yes ] && [ -n "$ENTRA_FOREIGN" ]; then
    say "B2 skipped: Entra setting $ENTRA_FOREIGN (not this install's) already sends to $WS; it is never changed"
  elif [ "$(get ENTRA_EXPORT)" = yes ]; then
    step "B2 Entra export (az rest PUT, tenant level, no elevated access needed)"
    local body cur had; body="$(mktemp)"; cur="$(mktemp)"
    had="$(export_target "$ENTRA_EXPORTS" "$ENTRA_NAME")"
    # An existing setting keeps every category that is on (3.3.0, I12): the PUT replaces the whole
    # setting, so a body with AuditLogs alone would switch off sign-in and risk logs tenant-wide.
    if [ -n "$had" ]; then
      az rest --method get --url "$ENTRA_URL" -o json > "$cur" 2>/dev/null \
        || { rm -f "$body" "$cur"; die "B2: could not read Entra setting $ENTRA_NAME before changing it; nothing changed"; }
    else printf '{}' > "$cur"; fi
    python3 -I - "$WS_ID" "$(get ENTRA_SIGNIN_LOGS)" "$cur" > "$body" <<'PY'
import json, sys
cur = json.load(open(sys.argv[3])) or {}
# Every property of the existing setting goes back (3.3.0 final, R3-17): the PUT replaces the whole
# setting, so an event hub or storage destination left out of the body would be removed.
props = dict(cur.get("properties") or {})
logs = {l["category"]: dict(l) for l in props.get("logs") or [] if l.get("category")}
logs.setdefault("AuditLogs", {"category": "AuditLogs"})["enabled"] = True
if sys.argv[2] == "yes":
    logs.setdefault("SignInLogs", {"category": "SignInLogs"})["enabled"] = True
else:
    logs.setdefault("SignInLogs", {"category": "SignInLogs", "enabled": False})
props["workspaceId"] = sys.argv[1]
props["logs"] = list(logs.values())
print(json.dumps({"properties": props}))
PY
    rm -f "$cur"
    if ! az rest --method put --url "$ENTRA_URL" --body @"$body" --query name -o tsv; then
      say "   Entra export failed. Needs Security Administrator or Global Administrator. SignInLogs need Entra ID P1."
      say "   Portal: Entra admin centre > Monitoring and health > Diagnostic settings (harness/docs/SETUP-GUIDE.md 2.3)."
      rm -f "$body"; return 1
    fi
    rm -f "$body"
    [ -n "$had" ] || { put ENTRA_SETTING_CREATED yes; save_config; }
  fi
}

monitoring_params() {  # $1 = escalation yes|no; writes a temporary parameters file (mode 600), prints its path.
  # The Teams webhook URL goes into this file from the exported TEAMS_WEBHOOK_URL, never onto a command line.
  local f; f="$(mktemp)"; chmod 600 "$f"
  P_EMAILS="$(get EMAILS)" P_PAGE_SMS="$(get PAGE_SMS)" P_PAGE_VOICE="$(get PAGE_VOICE)" P_BACKUP_SMS="$(get BACKUP_SMS)" \
  P_BACKUP_VOICE="$(get BACKUP_VOICE)" P_TEAMS="$(get USE_TEAMS)" P_WAIT="$(get ESCALATION_WAIT_MINUTES)" \
  P_CALLERS="$(get PIPELINE_CALLER_IDS)" P_ACTIVITY="${ACTIVITY_RULES:-yes}" P_FREQ="$(get FREQUENCY_MINUTES)" \
  P_WS="$WS" P_LOC="$LOC" P_ESC="$1" P_DCR_EP="${DCR_ENDPOINT:-}" P_DCR_IMM="${DCR_IMMUTABLE_ID:-}" P_DCR_ID="${DCR_RESOURCE_ID:-}" \
  P_ENTRA="${ENTRA_RULES:-$(get ENTRA_EXPORT)}" P_STEM="$STEM" P_STYLE="$(get RULE_NAMES)" P_AG_PAGE="$(get AG_PAGE_NAME)" \
  P_AG_BACKUP="$(get AG_BACKUP_NAME)" P_AG_NOTIFY="$(get AG_NOTIFY_NAME)" P_LA_TEAMS="$(get LOGIC_TEAMS_NAME)" P_LA_ESC="$LA_ESC" \
  python3 -I - "$f" <<'PY'
import json, os, sys
E = os.environ
def csv(v):
    return [x.strip() for x in v.split(",") if x.strip()]
def phones(v, kind):
    return [{"name": f"{kind}-{i+1}", "countryCode": x.split(":")[0], "phoneNumber": x.split(":")[1]} for i, x in enumerate(csv(v))]
esc = E["P_ESC"] == "yes"
p = {
    "workspaceName": E["P_WS"], "location": E["P_LOC"],
    "pageSmsReceivers": phones(E["P_PAGE_SMS"], "page-sms"), "pageVoiceReceivers": phones(E["P_PAGE_VOICE"], "page-voice"),
    "backupSmsReceivers": phones(E["P_BACKUP_SMS"], "backup-sms"), "backupVoiceReceivers": phones(E["P_BACKUP_VOICE"], "backup-voice"),
    "emailReceivers": [{"name": f"email-{i+1}", "emailAddress": e} for i, e in enumerate(csv(E["P_EMAILS"]))],
    "useTeamsLogicApp": E["P_TEAMS"] == "yes",
    "enableEscalation": esc, "escalationWaitMinutes": int(E["P_WAIT"] or 15),
    "harnessDcrEndpoint": E["P_DCR_EP"] if esc else "", "harnessDcrImmutableId": E["P_DCR_IMM"] if esc else "",
    "harnessDcrResourceId": E["P_DCR_ID"] if esc else "",
    "pipelineCallerIds": csv(E["P_CALLERS"]), "enableEntraRules": E["P_ENTRA"] == "yes",
    "enableActivityRules": E["P_ACTIVITY"] == "yes",
    "evaluationFrequencyMinutes": int(E["P_FREQ"]),
    "installStem": E["P_STEM"], "ruleNameStyle": E["P_STYLE"], "pageActionGroupName": E["P_AG_PAGE"],
    "backupActionGroupName": E["P_AG_BACKUP"], "notifyActionGroupName": E["P_AG_NOTIFY"],
    "teamsLogicAppName": E["P_LA_TEAMS"], "escalationLogicAppName": E["P_LA_ESC"],
    "tags": {"workload": "security-harness", "harness-install": E["P_STEM"], "managed-by": "harness-setup"},
}
if E["P_TEAMS"] == "yes":
    p["teamsWebhookUrl"] = E.get("TEAMS_WEBHOOK_URL", "")
json.dump({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
           "contentVersion": "1.0.0.0", "parameters": {k: {"value": v} for k, v in p.items()}}, open(sys.argv[1], "w"), indent=1)
PY
  printf '%s' "$f"
}

# 3.3.1 (AZ-6): the page action group is a full PUT, so a deploy with escalation off removes the
# escalation receiver from it. Only a brand-new install (no harness-results yet: the escalation's
# role on the DCR needs the DCR) deploys it off first and on after stage D; a re-run reads the
# existing DCR outputs and deploys it on from the start. While it is off, a stop says so.
results_outputs() {  # DCR_ENDPOINT, DCR_IMMUTABLE_ID, DCR_RESOURCE_ID of an existing harness-results, or empty
  DCR_ENDPOINT="$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.dcrEndpoint.value -o tsv 2>/dev/null || true)"
  DCR_IMMUTABLE_ID="$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.dcrImmutableId.value -o tsv 2>/dev/null || true)"
  DCR_RESOURCE_ID="$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.dcrResourceId.value -o tsv 2>/dev/null || true)"
}
ESC_OFF=no
escalation_notice() {  # on exit: a run that stopped while the escalation receiver was detached says so
  [ "$ESC_OFF" = yes ] || return 0
  say ""
  say "WARNING: escalation is OFF: setup stopped before its last stage C, so the page group $(get AG_PAGE_NAME) has no"
  say "   escalation receiver and an unacknowledged page reaches no backup. Run setup.sh again to finish."
}

stage_c() {  # $1 = escalation yes|no
  step "C  action groups and identity rules$( [ "$1" = yes ] && echo ', escalation Logic App')"
  local pf; pf="$(monitoring_params "$1")"; TMPFILES="$TMPFILES $pf"
  az deployment group create $(S) -g "$RG" -n harness-monitoring -f "$ROOT/harness/azure/estate/alerts.bicep" \
    -p @"$pf" --query properties.provisioningState -o tsv
  PAGE_AG="$(az deployment group show $(S) -g "$RG" -n harness-monitoring --query properties.outputs.pageActionGroupId.value -o tsv)"
  NOTIFY_AG="$(az deployment group show $(S) -g "$RG" -n harness-monitoring --query properties.outputs.notifyActionGroupId.value -o tsv)"
}

stage_dashboard() {  # --only dashboard: the three dashboards on their own, nothing else
  step "D  Grafana dashboards $DASH_ACTION_NEEDED, $DASH_HEALTH, $DASH_PRS_ACTIONS (harness/azure/github/dashboards.bicep)"
  register_dashboard_provider
  az deployment group create $(S) -g "$RG" -n harness-dashboard -f "$ROOT/harness/azure/github/dashboards.bicep" \
    -p workspaceName="$WS" dashboardName="$DASH_ACTION_NEEDED" healthDashboardName="$DASH_HEALTH" activityDashboardName="$DASH_PRS_ACTIONS" \
    -p "dailyWatchRepos=$(csv_json "$(get DAILY_WATCH_REPOS)")" \
    -p "tags={\"workload\": \"security-harness\", \"harness-install\": \"$STEM\", \"managed-by\": \"harness-setup\"}" \
    --query properties.provisioningState -o tsv
}

stage_d() {
  step "D  table, DCR, Grafana dashboard, harness rules, role on the DCR"
  register_dashboard_provider
  deploy_results
  DCR_ENDPOINT="$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.dcrEndpoint.value -o tsv)"
  DCR_IMMUTABLE_ID="$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.dcrImmutableId.value -o tsv)"
  DCR_RESOURCE_ID="$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.dcrResourceId.value -o tsv)"
  SCHEMA_LEVEL="$(deployed_schema)"
  # The GitHub identity may write to this DCR only (not the workspace, not the group).
  az role assignment create $(S) --assignee-object-id "$PRINCIPAL_ID" --assignee-principal-type ServicePrincipal \
    --role "Monitoring Metrics Publisher" --scope "$DCR_RESOURCE_ID" -o none
  say "   Monitoring Metrics Publisher for $ID_NAME on $DCR_NAME"
}

deploy_results() {  # harness/azure/core/results.bicep, alerts to the action groups of harness-monitoring
  local pf; pf="$(mktemp)"; TMPFILES="$TMPFILES $pf"
  P_WS="$WS" P_LOC="$LOC" P_PAGE="${PAGE_AG:-}" P_NOTIFY="${NOTIFY_AG:-}" P_RET="$(get HARNESS_TABLE_RETENTION_DAYS)" P_RET_DEFAULT="$(table_days_default)" \
  P_ACT_RET="$(get HARNESS_ACTIVITY_RETENTION_DAYS)" P_SEC="$(get SECURITY_ALERT_RULES)" \
  P_FREQ="$(get FREQUENCY_MINUTES)" P_MISSED="$(get MISSED_RUN_RULES)" P_STEM="$STEM" P_STYLE="$(get RULE_NAMES)" \
  P_DCR="$DCR_NAME" P_DASH="$DASH_ACTION_NEEDED" P_DASH_H="$DASH_HEALTH" P_DASH_A="$DASH_PRS_ACTIONS" \
  P_EXPECTED="$(expected_repos | tr '\n' ',')" P_DAILY="$(get DAILY_WATCH_REPOS)" python3 -I - "$pf" <<'PY'
import json, os, sys
E = os.environ
def csv(v):
    return [x.strip() for x in v.split(",") if x.strip()]
p = {"workspaceName": E["P_WS"], "location": E["P_LOC"], "harnessPrincipalId": "",
     "pageActionGroupId": E["P_PAGE"], "notifyActionGroupId": E["P_NOTIFY"], "retentionDays": int(E["P_RET"] or E["P_RET_DEFAULT"]),
     "activityRetentionDays": int(E["P_ACT_RET"] or 0), "securityRulesEnabled": E["P_SEC"] != "no",
     "evaluationFrequencyMinutes": int(E["P_FREQ"]), "missedRunRulesEnabled": E["P_MISSED"] == "yes",
     "installStem": E["P_STEM"], "ruleNameStyle": E["P_STYLE"], "dcrName": E["P_DCR"], "dashboardName": E["P_DASH"],
     "healthDashboardName": E["P_DASH_H"], "activityDashboardName": E["P_DASH_A"],
     "expectedRepos": csv(E["P_EXPECTED"]), "dailyWatchRepos": csv(E["P_DAILY"]),
     "tags": {"workload": "security-harness", "harness-install": E["P_STEM"], "managed-by": "harness-setup"}}
json.dump({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
           "contentVersion": "1.0.0.0", "parameters": {k: {"value": v} for k, v in p.items()}}, open(sys.argv[1], "w"), indent=1)
PY
  az deployment group create $(S) -g "$RG" -n harness-results -f "$ROOT/harness/azure/core/results.bicep" -p @"$pf" \
    --query properties.provisioningState -o tsv
}

# ------------------------------------------------------------------------------------- more repos
add_repo() {
  # One more product repo on an existing install: its own federated credential on the existing
  # identity, its GitHub environment and the five variables. Then (3.3.1, item 17) the results
  # template is redeployed, so the missed-run rules list the new repo; the action groups are not
  # (no "you were added" message is re-sent). The federated credential write and the rule writes are
  # operations W-4 watches (3.3.0, I14): it pages once.
  [ -f "$CONFIG" ] || die "--add-repo needs the answers of the existing install: $CONFIG not found (use --config FILE)"
  load_config "$CONFIG"
  place_subscription
  derive
  REPO="$ADD_REPO"
  step "Plan: add $REPO to the install in $RG (subscription $SUB)"
  CLIENT_ID="$(az identity show $(S) -g "$RG" -n "$ID_NAME" --query clientId -o tsv 2>/dev/null || true)"
  [ -n "$CLIENT_ID" ] || die "identity $ID_NAME not found in $RG: run setup.sh for the first repo first"
  DCR_ENDPOINT="$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.dcrEndpoint.value -o tsv 2>/dev/null || true)"
  DCR_IMMUTABLE_ID="$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.dcrImmutableId.value -o tsv 2>/dev/null || true)"
  { [ -n "$DCR_ENDPOINT" ] && [ -n "$DCR_IMMUTABLE_ID" ]; } || die "deployment harness-results not found in $RG: run setup.sh for the first repo first"
  PAGE_AG="$(az deployment group show $(S) -g "$RG" -n harness-monitoring --query properties.outputs.pageActionGroupId.value -o tsv 2>/dev/null || true)"
  NOTIFY_AG="$(az deployment group show $(S) -g "$RG" -n harness-monitoring --query properties.outputs.notifyActionGroupId.value -o tsv 2>/dev/null || true)"
  { [ -n "$PAGE_AG" ] && [ -n "$NOTIFY_AG" ]; } || die "deployment harness-monitoring not found in $RG: run the full setup for the first repo first"
  retention_guard
  SCHEMA_LEVEL="$(deployed_schema)"
  vars_check "$REPO"
  cat <<PLAN
 E0 GitHub $(env_text) (before E1)
 E1 federated credential $(fic_name "$REPO" "$ENVN") on identity $ID_NAME (subject read from GitHub:
    $(oidc_subject 2>/dev/null || echo '(could not read)'))
 E2 GitHub $REPO: variables $VAR_TEXT (the same values as the first repo),
    HARNESS_AZURE_SCHEMA: $( [ "$SCHEMA_LEVEL" -ge "$SCHEMA_TARGET" ] && echo "$SCHEMA_LEVEL" || echo "not set (harness-results is at schema $SCHEMA_LEVEL)")
 D  harness/azure/core/results.bicep redeployed so the missed-run rules list $REPO (expected repos:
    $( { printf '%s\n' "$REPO"; connected_repos; } | awk 'NF && !seen[tolower($0)]++' | tr '\n' ' ')). This also brings the table, DCR $DCR_NAME,
    the dashboards and every harness rule to this version (the same deploy as --only missed-run-rules).
 Not changed: the action groups, the identity rules (harness/azure/estate), and $CONFIG (GITHUB_REPO stays $(get GITHUB_REPO)).
 Side effect: rule W-4 (page) reports the new federated credential and the rule writes once (a new
 credential on the GitHub identity is one way to write rows as the harness). Tell the on-call person first.
PLAN
  [ -z "$VAR_PROBLEMS" ] || say "REFUSED: GitHub variables that are not this install's:$VAR_PROBLEMS"
  [ "$DRY" = 1 ] && { say ""; say "Dry run: nothing changed."; exit 0; }
  [ -z "$VAR_PROBLEMS" ] || die "refused: GitHub variables on $REPO that are not this install's (see above); nothing changed"
  if [ "$YES" = 0 ]; then
    printf '\nApply this plan? (yes/no) [no]: ' > "$TTY"; IFS= read -r a < "$TTY" || a=""
    [ "$a" = yes ] || die "not applied"
  fi
  env_guard
  step "E1 federated credential"
  add_fic
  step "D  harness/azure/core/results.bicep (missed-run rules now list $REPO)"
  deploy_results
  SCHEMA_LEVEL="$(deployed_schema)"
  stage_e2
  step "Done"
  say "Run the nightly on $REPO, then check its rows (harness/docs/SETUP-GUIDE.md 2.11 with repo == \"$REPO\")."
}

only_missed_run_rules() {
  # Redeploys harness/azure/core/results.bicep with the missed-run rules on. It writes alert rules,
  # so this install's W-4 pages once: tell the on-call person first.
  step "Plan: turn on the missed-run rules ($(rule_name harness-watch-missed advisory-watch-missed), $(rule_name harness-nightly-missed nightly-check-missed), $(rule_name harness-gate-result-missing main-verdict-missing), $(rule_name harness-collector-missed collector-missed)) in $RG"
  say "   redeploys the whole harness/azure/core/results.bicep: the table schema, the DCR, the three dashboards and"
  say "   every harness rule are brought to this version (on an older install that is the schema $SCHEMA_TARGET upgrade),"
  say "   then HARNESS_AZURE_SCHEMA is set on the connected repos. No action group or identity rule changes. W-4 pages once"
  PAGE_AG="$(az deployment group show $(S) -g "$RG" -n harness-monitoring --query properties.outputs.pageActionGroupId.value -o tsv 2>/dev/null || true)"
  NOTIFY_AG="$(az deployment group show $(S) -g "$RG" -n harness-monitoring --query properties.outputs.notifyActionGroupId.value -o tsv 2>/dev/null || true)"
  [ -n "$NOTIFY_AG" ] || die "deployment harness-monitoring not found in $RG: run the full setup first"
  [ "$DRY" = 1 ] && { say "Dry run: nothing changed."; exit 0; }
  confirm "Type yes to deploy" yes
  put MISSED_RUN_RULES yes
  deploy_results
  save_config
  say "Missed-run rules on; MISSED_RUN_RULES='yes' saved to $CONFIG."
  SCHEMA_LEVEL="$(deployed_schema)"
  set_schema_var "$REPO"
  set_schema_other_repos
}

# ------------------------------------------------------------------------------------- adopt
adopt() {
  # An install from before 3.2.0: read the names in use and write them to setup.env, so later runs
  # keep them (workspace, DCR and identity names are expensive to change: new ids in every repo).
  # Nothing is deployed. Names already in setup.env are kept as they are.
  load_config "$CONFIG"
  collect_adopt_place
  NAMES_IN_PLAN=1
  derive
  [ -n "$RG_EXISTS" ] || die "resource group $RG not found in subscription $SUB: nothing to adopt"
  retention_guard
  resolve_exports
  step "Adopt: names of the install in $RG (subscription $SUB)"
  print_names
  say "    Activity Log export: $ACT_NAME   Entra export: $ENTRA_NAME"
  [ -z "$ACT_FOREIGN$ENTRA_FOREIGN" ] || say "    Not this install's, read only (never changed or deleted): ${ACT_FOREIGN:+Activity Log setting $ACT_FOREIGN }${ENTRA_FOREIGN:+Entra setting $ENTRA_FOREIGN}"
  say "    Retention: workspace $(get RETENTION_DAYS) days, HarnessResults_CL $(get HARNESS_TABLE_RETENTION_DAYS) days"
  [ -z "${ADOPTED// /}" ] && say "NOTE: no resource of an install from before 3.2.0 found in $RG; the names above are the derived ones."
  [ -z "$NAME_PROBLEMS" ] || die "names are not clear:$NAME_PROBLEMS"
  if [ "$DRY" = 1 ]; then say ""; say "Dry run: $CONFIG not written."; exit 0; fi
  save_config
  say "Saved to $CONFIG. Next: harness/azure/setup.sh --config $CONFIG (updates display names, titles and tags in place)."
}

collect_adopt_place() {
  place_subscription
  put_default WORKSPACE_MODE new
  if [ -z "$(get RESOURCE_GROUP)" ]; then
    [ "$NOASK" = 1 ] && die "RESOURCE_GROUP is missing in $CONFIG (no terminal to ask)"
    ask RESOURCE_GROUP "Resource group of the existing install" "rg-harness" '^[-A-Za-z0-9_.()]{1,90}$'
  fi
  [ -n "$(get LOCATION)" ] || put LOCATION "$(az group show $(S) -n "$(get RESOURCE_GROUP)" --query location -o tsv 2>/dev/null || true)"
}

# ------------------------------------------------------------------------------------- teardown
# Teardown deletes the whole group only when setup created it (tag managed-by=harness-setup, or
# harness=setup from before 3.2.0) and the workspace is not someone else's; otherwise only the
# harness resources in it.
teardown_mode() {
  RG_TAG="$(az group show $(S) -n "$RG" --query "[tags.\"managed-by\", tags.harness]" -o tsv 2>/dev/null | tr '\t\n' '  ' || true)"
  TEARDOWN_MODE=resources; FOREIGN_RESOURCES=""
  if [ "$(get WORKSPACE_MODE)" != existing ]; then
    case " $RG_TAG " in *" harness-setup "*|*" setup "*) TEARDOWN_MODE=group ;; esac
  fi
  # 3.3.0 (M25): the group goes only when everything in it is this install's (tag harness-install).
  # Anything else someone put there since, or a listing that fails, keeps the group: only the
  # harness resources are removed.
  if [ "$TEARDOWN_MODE" = group ]; then
    local all
    if ! all="$(az resource list $(S) -g "$RG" --query "[].[name, type, id, tags.\"harness-install\"]" -o tsv 2>/dev/null)"; then
      TEARDOWN_MODE=resources; FOREIGN_RESOURCES="(the group's resources could not be listed)"
    else
      FOREIGN_RESOURCES="$(printf '%s\n' "$all" | awk -F'\t' -v stem="$STEM" 'NF && $4 != stem {printf "%s ", $1}')"
      [ -z "$FOREIGN_RESOURCES" ] || TEARDOWN_MODE=resources
    fi
  fi
}
# The harness resources: anything tagged with this install, and the names from before 3.2.0 (no
# tags) of the types the harness creates only. Filtered here, not in a --query, so no name from
# setup.env can change the selection.
teardown_ids() {
  # 3.3.0 (M25): the tag harness-install=<stem>, or the exact names an install from before 3.2.0
  # used (LEGACY_RULES, the action groups and Logic Apps in setup.env and their old defaults).
  # Never a prefix: a team's own alert called harness-api-latency stays.
  local rules ags las
  rules="$(echo $LEGACY_RULES | tr '[:upper:]' '[:lower:]')"
  ags="$(lc "$(get AG_PAGE_NAME) $(get AG_BACKUP_NAME) $(get AG_NOTIFY_NAME) ag-harness-page ag-harness-page-backup ag-harness-notify")"
  las="$(lc "$(get LOGIC_TEAMS_NAME) $(get LOGIC_ESCALATION_NAME) la-harness-teams la-harness-escalation")"
  az resource list $(S) -g "$RG" --query "[].[name, type, id, tags.\"harness-install\"]" -o tsv 2>/dev/null | awk -F'\t' \
    -v stem="$STEM" -v dcr="$(lc "$DCR_NAME")" -v idn="$(lc "$ID_NAME")" -v dash="$(lc "$DASH_ACTION_NEEDED")" -v dash_h="$(lc "$DASH_HEALTH")" -v dash_a="$(lc "$DASH_PRS_ACTIONS")" -v keepws="$(get WORKSPACE_MODE)" \
    -v rules="$rules" -v ags="$ags" -v las="$las" '
    BEGIN { n = split(rules, a, " "); for (i = 1; i <= n; i++) R[a[i]] = 1
            n = split(ags, a, " "); for (i = 1; i <= n; i++) G[a[i]] = 1
            n = split(las, a, " "); for (i = 1; i <= n; i++) L[a[i]] = 1 }
    { n = tolower($1); t = tolower($2); sel = 0
      if ($4 == stem) sel = 1
      if ((n in R) && t == "microsoft.insights/scheduledqueryrules") sel = 1
      if ((n in G) && t == "microsoft.insights/actiongroups") sel = 1
      if ((n in L) && t == "microsoft.logic/workflows") sel = 1
      if ((n == "dcr-harness-results" || n == dcr) && t == "microsoft.insights/datacollectionrules") sel = 1
      if (n == idn && t == "microsoft.managedidentity/userassignedidentities") sel = 1
      if ((n == dash || n == dash_h || n == dash_a) && t == "microsoft.dashboard/dashboards") sel = 1
      if (keepws == "existing" && t == "microsoft.operationalinsights/workspaces") sel = 0
      if (sel) print $3 }'
}

teardown_repos() {  # GITHUB_REPO and every repo with a federated credential on the identity (read before it is deleted)
  { printf '%s\n' "$REPO"; connected_repos; } | awk 'NF && !seen[tolower($0)]++'
}
created_export() {  # created_export activity|entra: setup created this export (3.3.0, I12)
  # Recorded at creation; an export with this install's own per-install name (diag-<stem>-...) is
  # also its own, from before the record existed.
  if [ "$1" = activity ]; then [ "$(get ACTIVITY_LOG_SETTING_CREATED)" = yes ] || [ "$ACT_NAME" = "$(export_name activity)" ] || rg_ws_export activity "$ACT_NAME"
  else [ "$(get ENTRA_SETTING_CREATED)" = yes ] || [ "$ENTRA_NAME" = "$(export_name entra)" ] || rg_ws_export entra "$ENTRA_NAME"; fi
}
# 3.3.1 (item 5): installs from 3.1.3 to 3.2.x named their exports harness-activity-log-<rg>-<ws> and
# harness-entra-<rg>-<ws>, before *_SETTING_CREATED existed. Those names hold this install's own
# group and workspace, so they are its own (the bare fixed names, shared before 3.1.3, are not).
rg_ws_export() {  # rg_ws_export activity|entra NAME
  local own; if [ "$1" = activity ]; then own="harness-activity-log-$RG-$WS"; else own="harness-entra-$RG-$WS"; fi
  [ "$(lc "$2")" = "$(lc "$own")" ]
}
teardown_export() {  # teardown_export activity|entra NAME LISTING: delete NAME when it is this install's and sends to $WS
  local t; t="$(export_target "$3" "$2")"
  if [ -z "$t" ]; then say "$2: not found"; return 0; fi
  if [ "$(lc "$t")" != "$(lc "$WS_ID")" ]; then say "$2: kept, it sends to another workspace ($t)"; return 0; fi
  if [ "$1" = activity ]; then
    if [ "$2" = "$ACT_NAME" ] && ! created_export activity; then say "$2: kept, this install did not create it (ACTIVITY_LOG_SETTING_CREATED is not yes)"; return 0; fi
    az monitor diagnostic-settings subscription delete $(S) -n "$2" --yes -o none && say "deleted $2" || say "$2: not deleted"
  else
    if [ "$2" = "$ENTRA_NAME" ] && ! created_export entra; then say "$2: kept, this install did not create it (ENTRA_SETTING_CREATED is not yes)"; return 0; fi
    az rest --method delete --url "https://management.azure.com/providers/microsoft.aadiam/diagnosticSettings/$2?api-version=2017-04-01" -o none \
      && say "deleted $2" || say "$2: not deleted (no rights)"
  fi
}
teardown() {
  teardown_mode
  step "Teardown plan$( [ "$DRY" = 1 ] && echo ' (dry run: nothing is deleted)')"
  cat <<EOF
 1 Entra diagnostic setting $ENTRA_NAME (tenant level): $(get ENTRA_EXPORT), only if it sends to $WS and this install created it;
   also harness-entra-$RG-$WS (this install's name before 3.3.0) when it sends to $WS
 2 Subscription diagnostic setting $ACT_NAME: $(get ACTIVITY_LOG_EXPORT), only if it sends to $WS and this install created it;
   also harness-activity-log-$RG-$WS (this install's name before 3.3.0) when it sends to $WS
 3 Subscription-scope role assignments of the escalation Logic App identity
 4 $( [ "$TEARDOWN_MODE" = group ] && echo "Workspace $WS (permanently, no 14-day soft delete) and resource group $RG with everything in it, including identity $ID_NAME (setup created the group: tag $RG_TAG; every resource in it carries harness-install=$STEM)" || echo "Harness resources in $RG only (tag harness-install=$STEM, or the exact names from before 3.2.0: rules, action groups, Logic Apps, DCR $DCR_NAME, dashboards $DASH_ACTION_NEEDED, $DASH_HEALTH and $DASH_PRS_ACTIONS, table, identity$( [ "$(get WORKSPACE_MODE)" = existing ] || echo ", the workspace when it carries the tag")); the group$( [ "$(get WORKSPACE_MODE)" = existing ] && echo ' and the workspace') are kept$( [ -n "$FOREIGN_RESOURCES" ] && echo " (it also holds resources that are not this install's: $FOREIGN_RESOURCES)" || { [ "$(get WORKSPACE_MODE)" = existing ] || echo ' (setup did not create the group)'; })")
 5 GitHub variables AZURE_* on $(teardown_repos | tr '\n' ' '): $( [ "$KEEP_GITHUB" = 1 ] && echo kept || echo "each deleted only when it holds this install's value, and HARNESS_AZURE_SCHEMA only where AZURE_MONITOR_DCR_ID is this install's") (the environments are kept)
EOF
  [ "$DRY" = 1 ] && { say ""; say "Dry run: nothing deleted."; exit 0; }
  # 3.3.0 (M25): --yes does not skip this; unattended, the group name comes from --confirm-group.
  if [ "$YES" = 1 ]; then
    [ "$CONFIRM_GROUP" = "$RG" ] || die "teardown with --yes needs --confirm-group $RG (the resource group name); nothing deleted"
  else
    local ans; printf '%s [%s]: ' "Delete these? Type the resource group name to confirm" "" > "$TTY"; IFS= read -r ans < "$TTY" || ans=""
    [ "$ans" = "$RG" ] || die "not confirmed; nothing deleted"
  fi
  local repos; repos="$(teardown_repos)"
  # Read before anything is deleted (3.3.0 final, R3-6 and R3-18): this install's variable values
  # (the identity and the DCR are deleted below) and, in resources mode, the resources to delete.
  # A listing that fails stops teardown here, with nothing deleted.
  install_values
  local ids=""
  if [ "$TEARDOWN_MODE" != group ]; then
    ids="$(teardown_ids)" || die "could not list the resources in $RG (az resource list failed; needs Reader): nothing deleted"
  fi
  # Only a setting that sends to this install's workspace: never another install's export. Besides
  # the export in setup.env, this install's older <name>-<rg>-<ws> export (item 5) is looked for
  # whatever ENTRA_EXPORT / ACTIVITY_LOG_EXPORT say; it is deleted only when it sends to $WS.
  local list old
  if ! list="$(entra_exports)"; then
    [ "$(get ENTRA_EXPORT)" = yes ] && say "$ENTRA_NAME: kept, the Entra settings could not be read (needs Security Administrator)"
  else
    [ "$(get ENTRA_EXPORT)" = yes ] && teardown_export entra "$ENTRA_NAME" "$list"
    old="harness-entra-$RG-$WS"
    if [ "$(lc "$old")" != "$(lc "$ENTRA_NAME")" ] || [ "$(get ENTRA_EXPORT)" != yes ]; then
      [ -z "$(export_target "$list" "$old")" ] || teardown_export entra "$old" "$list"
    fi
  fi
  if ! list="$(sub_exports)"; then
    [ "$(get ACTIVITY_LOG_EXPORT)" = yes ] && say "$ACT_NAME: kept, the subscription settings could not be read (needs Reader)"
  else
    [ "$(get ACTIVITY_LOG_EXPORT)" = yes ] && teardown_export activity "$ACT_NAME" "$list"
    old="harness-activity-log-$RG-$WS"
    if [ "$(lc "$old")" != "$(lc "$ACT_NAME")" ] || [ "$(get ACTIVITY_LOG_EXPORT)" != yes ]; then
      [ -z "$(export_target "$list" "$old")" ] || teardown_export activity "$old" "$list"
    fi
  fi
  local la_pid
  la_pid="$(az resource show $(S) -g "$RG" -n "$LA_ESC" --resource-type Microsoft.Logic/workflows --query identity.principalId -o tsv 2>/dev/null || true)"
  if [ -n "$la_pid" ]; then
    az role assignment delete $(S) --assignee "$la_pid" --scope "/subscriptions/$SUB" -o none 2>/dev/null && say "deleted the escalation identity's subscription role" || true
  fi
  if [ "$TEARDOWN_MODE" = group ]; then
    az monitor log-analytics workspace delete $(S) -g "$RG" -n "$WS" --force true --yes -o none 2>/dev/null || true
    az group delete $(S) -n "$RG" --yes
  else
    [ -n "$ids" ] && az resource delete $(S) --ids $ids -o none
    az monitor log-analytics workspace table delete $(S) -g "$RG" --workspace-name "$WS" -n HarnessResults_CL --yes -o none 2>/dev/null || true
  fi
  if [ "$KEEP_GITHUB" = 0 ]; then
    # Every connected repo (3.3.0, M25): a repo added with --add-repo would otherwise keep trying to
    # log in to an identity that is gone.
    # 3.3.0 final (R3-6): a variable is deleted only when it still holds this install's value; a
    # repo's own AZURE_CLIENT_ID (its deploy login) is kept and named.
    local r v cur want ours
    for r in $repos; do
      ours=no
      for v in $GENERIC_VARS $HARNESS_VARS; do
        cur="$(var_get "$r" "$v")" || continue
        eval "want=\${VAL_$v:-}"
        if [ -n "$want" ] && [ "$cur" = "$want" ]; then
          gh variable delete "$v" --repo "$r" 2>/dev/null && say "deleted $v on $r" || say "$v on $r: not deleted"
          [ "$v" = AZURE_MONITOR_DCR_ID ] && ours=yes
        else say "$v on $r: kept, it does not hold this install's value"; fi
      done
      if [ "$ours" = yes ]; then gh variable delete HARNESS_AZURE_SCHEMA --repo "$r" 2>/dev/null || true
      else say "HARNESS_AZURE_SCHEMA on $r: kept (its AZURE_MONITOR_DCR_ID is not this install's)"; fi
    done
  fi
  say "Teardown done. The answers file $CONFIG is kept."
}


# ------------------------------------------------------------------------------------- the 3.3.1 full run
# Bare setup.sh (all) runs this until every step in run_order has its step file (3.4.0 build).
legacy_all() {
if [ -n "$ADD_REPO" ]; then add_repo; exit 0; fi
if [ "$ADOPT" = 1 ]; then adopt; exit 0; fi
if [ "$ONLY" = missed-run-rules ]; then
  [ -f "$CONFIG" ] || die "--only missed-run-rules needs the install's answers: $CONFIG not found (use --config FILE)"
  load_config "$CONFIG"; derive; retention_guard; only_missed_run_rules; exit 0
fi
collect
[ "$TEARDOWN" = 1 ] || [ -n "$ONLY" ] || NAMES_IN_PLAN=1
derive
if [ "$TEARDOWN" = 1 ]; then teardown; exit 0; fi
retention_guard
if [ "$ONLY" = dashboard ]; then
  step "Plan: only the Grafana dashboards $DASH_ACTION_NEEDED, $DASH_HEALTH and $DASH_PRS_ACTIONS in $RG (workspace $WS), subscription $SUB"
  [ "$DRY" = 1 ] && { say "Dry run: nothing changed."; exit 0; }
  stage_dashboard
  say "Dashboards:"; dashboard_urls
  exit 0
fi
resolve_exports
vars_check "$REPO"
receiver_check
# Unclear names: nothing is saved, so the next run does not take a guess for a choice.
[ "$DRY" = 1 ] || [ -n "$NAME_PROBLEMS" ] || save_config
plan
if [ "$DRY" = 1 ]; then say ""; say "Dry run: nothing changed."; exit 0; fi
[ -z "$EXPORT_PROBLEMS" ] || die "refused: an existing export would be redirected (see above); nothing changed"
[ -z "$VAR_PROBLEMS" ] || die "refused: GitHub variables on $REPO that are not this install's (see above); nothing changed"
[ -z "$NAME_PROBLEMS" ] || die "refused: set the names in $CONFIG or run setup.sh --adopt (see above); nothing changed"
[ -z "$RECEIVER_PROBLEMS" ] || die "refused: alerts would reach nobody (see above); nothing changed"
[ -z "$STALE_PROBLEMS" ] || die "refused: the source of existing alert rules has gone (see above): restore it, or run with --remove-stale-rules; nothing changed"
if [ "$YES" = 0 ]; then
  printf '\nApply this plan? (yes/no) [no]: ' > "$TTY"; IFS= read -r a < "$TTY" || a=""
  [ "$a" = yes ] || die "not applied"
fi
env_guard
stage_a
stage_b
ESC_FIRST=no
if [ "$(get ESCALATION)" = yes ]; then
  results_outputs
  if [ -n "$DCR_RESOURCE_ID" ]; then ESC_FIRST=yes; else ESC_OFF=yes; fi
fi
stage_c "$ESC_FIRST"
stage_remove_stale
stage_e1
stage_d
if [ "$ESC_OFF" = yes ]; then stage_c yes; ESC_OFF=no; fi
stage_e2
set_schema_other_repos
step "Done"
cat <<EOF
Dashboards: portal > Monitor > Dashboards with Grafana > "$DASH_ACTION_NEEDED" (Action needed), "$DASH_HEALTH"
(Harness health) and "$DASH_PRS_ACTIONS" (Pull requests and Actions), resource group $RG, or
$(dashboard_urls)
Viewers need Reader on the dashboards and Monitoring Reader (or Log Analytics Reader) on the workspace
(harness/docs/SETUP-GUIDE.md 3.2).
Next: run the nightly on $(gh api "repos/$REPO" -q .default_branch 2>/dev/null || echo main) (Actions > nightly-estate > Run workflow) and check rows
with: az monitor log-analytics query --subscription $SUB -w $(az monitor log-analytics workspace show $(S) -g "$RG" -n "$WS" --query customerId -o tsv) \\
  --analytics-query 'HarnessResults_CL | summarize count() by RecordType, workflow'
EOF
}
