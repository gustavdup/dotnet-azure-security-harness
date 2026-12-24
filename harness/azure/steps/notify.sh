# shellcheck shell=bash
# Step notify (3.4.0, part core): harness/azure/notify/notify.bicep (deployment harness-notify): the
# action groups of the paging levels (lib/paging.sh: call = page group, text = page-text group, only
# with an SMS number, notify) and the backup, the optional Teams and escalation Logic Apps (with the escalation's two role
# assignments) and the alerts that watch the paging path itself (D3: page-not-acknowledged,
# teams-run-failed, escalation-run-failed). Needs step core (the escalation writes to the harness DCR).
# Contract in steps/_registry.sh. Installed: the default (deployment harness-notify Succeeded).
#
# Guards ported from the 3.3.1 full run (none may be lost):
#   receiver_check  alerts that would reach nobody, and placeholder addresses, are REFUSED; an
#                   escalation with no backup number is a warning
#   Teams webhook   a bearer secret: read from TEAMS_WEBHOOK_URL or asked (hidden), never saved, never an
#                   argument, only tested with ${TEAMS_WEBHOOK_URL:+set}; it reaches the deployment through
#                   the mode-600 parameters file. USE_TEAMS=yes without it is REFUSED (an empty URL would
#                   drop the Teams receiver on the full PUT of the action groups)
#   escalation      ESC_OFF and escalation_notice are gone: core runs before notify, so the escalation is
#                   deployed in one pass, and with ESCALATION=yes it is never deployed off (REFUSED when
#                   the core outputs are missing)
# Group V: each NEW e-mail receiver must enter Azure's one-time confirmation code within 30 minutes or
# gets no alerts (the plan lists them); writing action groups and Logic Apps pages W-4 once.

# 3.3.1 (AZ-3, decision 8): every rule fires into an action group, so a group with no receiver is a
# silent install. The page group (W-1 to W-6, KEV) must have an SMS or voice number: e-mail alone
# does not wake anyone. The notify group (missed-run, findings, W-4b/W-4c) must reach someone by
# e-mail or Teams. A placeholder address (RFC 2606 and 6761 names: example.com/.net/.org, *.example,
# *.invalid, *.test, *.localhost), as in setup.env.example, reaches nobody and is refused too.
placeholder_domains() {  # placeholder_domains "a@b,c@d": the placeholder domains in the list, one per line
  printf '%s\n' "$1" | tr ',' '\n' | awk -F@ 'NF > 1 { d = tolower($NF)
    if (d ~ /(^|\.)(example|invalid|test|localhost)$/ || d ~ /(^|\.)example\.(com|net|org)$/) print d }' | sort -u
}
receiver_warn() { RECEIVER_WARNINGS="${RECEIVER_WARNINGS:+$RECEIVER_WARNINGS
}$1"; }   # receiver_warn TEXT: one more warning line
receiver_check() {  # sets RECEIVER_PROBLEMS (refusals) and RECEIVER_WARNINGS
  RECEIVER_PROBLEMS=""; RECEIVER_WARNINGS=""
  local bad
  bad="$(placeholder_domains "$(get EMAILS)" | tr '\n' ' ' | sed 's/ $//')"
  if [ -n "$bad" ]; then
    RECEIVER_PROBLEMS="$RECEIVER_PROBLEMS
   EMAILS holds a placeholder address (at $bad), which nobody receives: set the real addresses in $CONFIG."
  fi
  if [ -z "$(call_sms)$(call_voice)" ]; then
    RECEIVER_PROBLEMS="$RECEIVER_PROBLEMS
   The page group $(get AG_PAGE_NAME) has no SMS or voice number (CALL_SMS, CALL_VOICE, or PAGE_SMS, PAGE_VOICE): its
   alerts (call-level wake-up items, text items without a text number, teams-run-failed) would wake nobody.
   Set at least one on-call number in $CONFIG."
  fi
  if [ -z "$(call_voice)" ] && paging_has call; then
    receiver_warn "WARNING: alert-routes.yml has call-level items but no voice number (CALL_VOICE, PAGE_VOICE): they only text."
  fi
  if [ -z "$(get EMAILS)" ] && [ "$(get USE_TEAMS)" != yes ]; then
    RECEIVER_PROBLEMS="$RECEIVER_PROBLEMS
   The notify group $(get AG_NOTIFY_NAME) has no e-mail address and no Teams (EMAILS, USE_TEAMS): missed-run,
   open finding and source-silent alerts would reach nobody. Set EMAILS, or USE_TEAMS='yes'."
  fi
  if [ "$(get ESCALATION)" = yes ] && [ -z "$(get BACKUP_SMS)$(get BACKUP_VOICE)" ]; then
    receiver_warn "WARNING: ESCALATION='yes' but BACKUP_SMS and BACKUP_VOICE are empty: an unacknowledged page escalates to the
   backup group $(get AG_BACKUP_NAME), which then holds only the same e-mail addresses. Set a backup number."
  fi
}

notify_webhook() {  # the Teams webhook URL: from TEAMS_WEBHOOK_URL, else asked (hidden) when there is a terminal
  [ "$(get USE_TEAMS)" = yes ] || return 0
  if [ -z "${TEAMS_WEBHOOK_URL:+set}" ] && [ "$NOASK" = 0 ]; then
    printf 'Teams Workflows webhook URL (hidden, not saved): ' > "$TTY"; IFS= read -rs TEAMS_WEBHOOK_URL < "$TTY"; echo > "$TTY"
  fi
  [ -n "${TEAMS_WEBHOOK_URL+set}" ] || TEAMS_WEBHOOK_URL=""
  export TEAMS_WEBHOOK_URL
}

step_notify_ask() {
  ask_step_keys notify
  # Voice numbers matter only when an alert-routes.yml item rings (level call): asked then, else optional.
  if [ "$ADVANCED" != 1 ] && paging_has call; then ask_key PAGE_VOICE; fi
  put_default ESCALATION_WAIT_MINUTES 15
  notify_webhook
}

notify_new_emails() {  # NOTIFY_NEW_EMAILS: the EMAILS addresses not on the page group yet (they get a confirmation code), one per line
  local cur
  NEW_EMAILS_UNREAD=no
  if ! cur="$(az monitor action-group show $(S) -g "$RG" -n "$(get AG_PAGE_NAME)" --query "emailReceivers[].emailAddress" -o tsv 2>&1)"; then
    case "$cur" in *ResourceNotFound*|*"was not found"*|*"could not be found"*|*ResourceGroupNotFound*) ;; *) NEW_EMAILS_UNREAD=yes ;; esac
    cur=""
  fi
  NOTIFY_NEW_EMAILS="$(printf '%s\n' "$(get EMAILS)" | tr ',' '\n' | awk -v cur="$(lc "$cur" | tr '\n\t' '  ')" \
    'BEGIN { n = split(cur, c, " "); for (i = 1; i <= n; i++) have[c[i]] = 1 }
     { gsub(/^ +| +$/, "") } NF && !(tolower($0) in have) { print }')"
}

notify_frequency() { local f; f="$(get FREQUENCY_MINUTES)"; case "$f" in 5|10|15) printf '%s' "$f" ;; *) printf 15 ;; esac; }

step_notify_plan() {
  paging_check || true
  receiver_check
  other_w4_warning
  local new n esc_text teams_text text_text
  if paging_text_group; then text_text="$(get AG_PAGE_TEXT_NAME) (text: SMS, e-mail, no call)"
  else text_text="no $(get AG_PAGE_TEXT_NAME) (no text SMS number: text-level items page through $(get AG_PAGE_NAME))"; fi
  notify_new_emails
  new="$NOTIFY_NEW_EMAILS"
  n="$(printf '%s\n' "$new" | awk 'NF' | wc -l | tr -d ' ')"
  teams_text=no
  if [ "$(get USE_TEAMS)" = yes ]; then teams_text="yes, Logic App $(get LOGIC_TEAMS_NAME) and alert alert-$STEM-teams-run-failed (pages when its runs fail)"; fi
  esc_text=no
  if [ "$(get ESCALATION)" = yes ]; then
    esc_text="yes, Logic App $LA_ESC (wait $(get ESCALATION_WAIT_MINUTES) min), Monitoring Reader on the subscription and
    Monitoring Metrics Publisher on the DCR for its own identity, alerts alert-$STEM-page-not-acknowledged
    and alert-$STEM-escalation-run-failed (both page the backup group). Needs Owner on the subscription"
  fi
  cat <<-EOF
	 harness/azure/notify/notify.bicep (deployment $(kv SDEPLOY notify), revision $(kv SREV notify)):
	    action groups $(get AG_PAGE_NAME) (call: voice, SMS, e-mail), $text_text,
	      $(get AG_BACKUP_NAME) (backup), $(get AG_NOTIFY_NAME) (notify: e-mail, Teams)
	      e-mail: $(mask "$(get EMAILS)")   call SMS: $(mask "$(call_sms)")   call voice: $(mask "$(call_voice)")   text SMS: $(mask "$(text_sms)")
	      backup SMS: $(mask "$(get BACKUP_SMS)")   backup voice: $(mask "$(get BACKUP_VOICE)")
	    Teams: $teams_text
	    Escalation: $esc_text
	 Each action group is a full PUT: receivers not in $CONFIG are removed from it.
	EOF
  paging_plan
  if ! paging_text_group && rg_has "$(get AG_PAGE_TEXT_NAME)" Microsoft.Insights/actionGroups; then
    say " NOTE: $(get AG_PAGE_TEXT_NAME) exists but has no text SMS number any more, so this run leaves it as it is (with its old"
    say "    numbers). The rule steps move text items to $(get AG_PAGE_NAME) when they run again (github-alerts, estate-vpn;"
    say "    a starter rule: estate-alerts --rule NAME); until then those rules still text the old numbers. Then delete it by hand:"
    say "    az monitor action-group delete -g $RG -n $(get AG_PAGE_TEXT_NAME)"
  fi
  if [ "$n" -gt 0 ]; then
    say " NEW e-mail receivers ($n): $(mask "$(printf '%s' "$new" | tr '\n' ',' | sed 's/,$//')")"
    say "    Azure sends each one an e-mail with a one-time confirmation code. It must be entered within 30 minutes,"
    say "    or that address gets no alerts. Tell them before you apply."
  else
    say " New e-mail receivers: none$( [ "$NEW_EMAILS_UNREAD" = yes ] && echo ' known (the page group could not be read: treat every address as new)')"
  fi
  say " New SMS or voice numbers get a \"you were added\" message from Azure."
  say " W-4: writing action groups and Logic Apps pages the on-call owner through W-4 (monitoring changed), once for each."
  if [ "$(get USE_TEAMS)" = yes ] && [ -z "${TEAMS_WEBHOOK_URL:+set}" ]; then
    if [ "$DRY" = 1 ]; then say "NOTE: USE_TEAMS='yes': the real run needs TEAMS_WEBHOOK_URL in the environment (it is never saved)."
    else refuse "USE_TEAMS='yes' needs TEAMS_WEBHOOK_URL in the environment (never saved; nothing asks for it without a terminal).
   An empty URL would remove the Teams receiver from the action groups."; fi
  fi
  if [ "$(get ESCALATION)" = yes ]; then
    results_outputs
    if [ -z "$DCR_RESOURCE_ID" ]; then
      case " ${STEP_LIST:-} " in
        *" core "*) say " Escalation: the DCR comes from step core in this run (deployed before notify)." ;;
        *) refuse "ESCALATION='yes' needs the harness DCR (deployment $CORE_DEPLOYMENT has no outputs): run harness/azure/setup.sh core first.
   The escalation is never deployed off on a page group that should have it." ;;
      esac
    fi
  fi
  [ -z "$RECEIVER_WARNINGS" ] || say "$RECEIVER_WARNINGS"
  [ -z "$RECEIVER_PROBLEMS" ] || refuse "alerts would reach nobody:$RECEIVER_PROBLEMS"
  drift_plan notify actiongroup   # a receiver added or removed in the portal: refused until --overwrite-drift
}

notify_group_names() {  # the action groups this step deploys, one per line
  get AG_PAGE_NAME; echo
  if paging_text_group; then get AG_PAGE_TEXT_NAME; echo; fi
  get AG_BACKUP_NAME; echo
  get AG_NOTIFY_NAME; echo
}

notify_params() {  # notify_params FILE TAGS-JSON: the parameters file (mode 600); the webhook URL comes from the environment
  P_EMAILS="$(get EMAILS)" P_PAGE_SMS="$(call_sms)" P_PAGE_VOICE="$(call_voice)" P_TEXT_SMS="$(text_sms)" P_BACKUP_SMS="$(get BACKUP_SMS)" \
  P_BACKUP_VOICE="$(get BACKUP_VOICE)" P_TEAMS="$(get USE_TEAMS)" P_WAIT="$(get ESCALATION_WAIT_MINUTES)" P_FREQ="$(notify_frequency)" \
  P_WS="$WS" P_LOC="$LOC" P_ESC="$(get ESCALATION)" P_DCR_EP="${DCR_ENDPOINT:-}" P_DCR_IMM="${DCR_IMMUTABLE_ID:-}" P_DCR_ID="${DCR_RESOURCE_ID:-}" \
  P_STEM="$STEM" P_AG_PAGE="$(get AG_PAGE_NAME)" P_AG_TEXT="$(get AG_PAGE_TEXT_NAME)" P_AG_BACKUP="$(get AG_BACKUP_NAME)" P_AG_NOTIFY="$(get AG_NOTIFY_NAME)" \
  P_LA_TEAMS="$(get LOGIC_TEAMS_NAME)" P_LA_ESC="$LA_ESC" P_TAGS="$2" P_REV="$(kv SREV notify)" \
  python3 -I - "$1" <<-'PY'
	import json, os, sys
	E = os.environ
	def csv(v):
	    return [x.strip() for x in v.split(",") if x.strip()]
	def phones(v, kind):
	    return [{"name": f"{kind}-{i+1}", "countryCode": x.split(":")[0], "phoneNumber": x.split(":")[1]} for i, x in enumerate(csv(v))]
	esc = E["P_ESC"] == "yes"
	p = {
	    "workspaceName": E["P_WS"], "location": E["P_LOC"], "installStem": E["P_STEM"],
	    "pageSmsReceivers": phones(E["P_PAGE_SMS"], "page-sms"), "pageVoiceReceivers": phones(E["P_PAGE_VOICE"], "page-voice"),
	    "pageTextSmsReceivers": phones(E["P_TEXT_SMS"], "text-sms"),
	    "backupSmsReceivers": phones(E["P_BACKUP_SMS"], "backup-sms"), "backupVoiceReceivers": phones(E["P_BACKUP_VOICE"], "backup-voice"),
	    "emailReceivers": [{"name": f"email-{i+1}", "emailAddress": e} for i, e in enumerate(csv(E["P_EMAILS"]))],
	    "useTeamsLogicApp": E["P_TEAMS"] == "yes",
	    "enableEscalation": esc, "escalationWaitMinutes": int(E["P_WAIT"] or 15),
	    "harnessDcrEndpoint": E["P_DCR_EP"] if esc else "", "harnessDcrImmutableId": E["P_DCR_IMM"] if esc else "",
	    "harnessDcrResourceId": E["P_DCR_ID"] if esc else "",
	    "evaluationFrequencyMinutes": int(E["P_FREQ"]),
	    "pageActionGroupName": E["P_AG_PAGE"], "pageTextActionGroupName": E["P_AG_TEXT"], "backupActionGroupName": E["P_AG_BACKUP"], "notifyActionGroupName": E["P_AG_NOTIFY"],
	    "teamsLogicAppName": E["P_LA_TEAMS"], "escalationLogicAppName": E["P_LA_ESC"],
	    "tags": json.loads(E["P_TAGS"]), "stepRevision": int(E["P_REV"] or 0),
	}
	if E["P_TEAMS"] == "yes":
	    p["teamsWebhookUrl"] = E.get("TEAMS_WEBHOOK_URL", "")
	json.dump({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
	           "contentVersion": "1.0.0.0", "parameters": {k: {"value": v} for k, v in p.items()}}, open(sys.argv[1], "w"), indent=1)
	PY
}

step_notify_apply() {
  paging_py --check >/dev/null || die "$(paging_routes): paging levels are not valid (python3 harness/azure/lib/paging_levels.py --check); nothing deployed"
  if [ "$(get USE_TEAMS)" = yes ] && [ -z "${TEAMS_WEBHOOK_URL:+set}" ]; then
    die "USE_TEAMS='yes' but no TEAMS_WEBHOOK_URL: an empty URL would silently drop the Teams receiver; nothing deployed"
  fi
  if [ "$(get ESCALATION)" = yes ]; then
    results_outputs
    [ -n "$DCR_RESOURCE_ID" ] || die "ESCALATION='yes' but deployment $CORE_DEPLOYMENT has no DCR outputs: run harness/azure/setup.sh core first; nothing deployed"
  fi
  local tags pf
  tags="$(tags_json core)"
  pf="$(mktemp)"; chmod 600 "$pf"; TMPFILES="$TMPFILES $pf"
  notify_params "$pf" "$tags"
  step "Action groups, Logic Apps, paging-health alerts (harness/azure/notify/notify.bicep, deployment $(kv SDEPLOY notify))"
  az deployment group create $(S) -g "$RG" -n "$(kv SDEPLOY notify)" -f "$ROOT/harness/azure/notify/notify.bicep" \
    -p @"$pf" --query properties.provisioningState -o tsv
  if [ -n "$(printf '%s' "${NOTIFY_NEW_EMAILS:-}" | tr -d '[:space:]')" ]; then
    say "   NOW: each new e-mail receiver ($(mask "$(printf '%s' "$NOTIFY_NEW_EMAILS" | awk 'NF' | tr '\n' ',' | sed 's/,$//')")) has an e-mail from Azure"
    say "   with a one-time confirmation code: enter it within 30 minutes, or that address gets no alerts."
  fi
  # The baseline is what Azure returns now; a receiver's status (changed by that confirmation) is not compared.
  # shellcheck disable=SC2046
  drift_record notify actiongroup $(notify_group_names)
}

step_notify_check() {
  local g text=""
  if paging_text_group; then text="$(get AG_PAGE_TEXT_NAME)"; fi
  for g in "$(get AG_PAGE_NAME)" $text "$(get AG_BACKUP_NAME)" "$(get AG_NOTIFY_NAME)"; do
    az monitor action-group show $(S) -g "$RG" -n "$g" --query name -o tsv >/dev/null || die "check: action group $g not found in $RG"
  done
  say "   notify: action groups $(get AG_PAGE_NAME) (call), ${text:+$text (text), }$(get AG_BACKUP_NAME), $(get AG_NOTIFY_NAME)$( [ "$(get ESCALATION)" = yes ] && echo ", escalation on")$( [ -z "$text" ] && echo "; no text group (no text SMS number): text pages as call")"
}
