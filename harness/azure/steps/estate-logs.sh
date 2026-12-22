# shellcheck shell=bash
# Step estate-logs (3.4.0, part estate "Azure and Entra"): the subscription Activity Log and the Entra
# audit log into the workspace, one time. Contract in steps/_registry.sh. Sourced: functions only.
#
# Ported from the 3.3.1 flow (lib/legacy.sh stage_b and the B1/B2 lines of plan): the export guards of
# lib/exports.sh resolve_exports are unchanged (never redirect, narrow or delete another install's or
# another team's export; a listing that fails stops a write; every property of an existing Entra
# setting goes back). New in 3.4.0:
#  - it records ACTIVITY_LOG_IN_WORKSPACE (yes or no) in setup.env: github-alerts decides W-4 from it
#    and estate-alerts the Activity Log rules, so neither needs to read the subscription (group V);
#  - it owns the AzureActivity retention (HARNESS_ACTIVITY_RETENTION_DAYS), never lowered without
#    --lower-retention;
#  - there is no deployment in the resource group, so step_estate_logs_installed reads the record.

step_estate_logs_installed() {  # 0: the step ran (ACTIVITY_LOG_IN_WORKSPACE recorded), 1: not yet
  case "$(get ACTIVITY_LOG_IN_WORKSPACE)" in yes|no) return 0 ;; esac
  return 1
}

estate_logs_state() {  # estate_logs_state FOREIGN KEY WHAT SUFFIX: the B1/B2 state (3.3.1 b_text)
  if [ -n "$1" ] && [ "$(get "$2")" = yes ]; then
    printf 'not created: setting %s (not this install'"'"'s) already sends %s here; used as the source, never changed or deleted' "$1" "$3"
  else printf '%s%s' "$(get "$2")" "$( [ "$(get "$2")" = yes ] && printf '%s' "$4")"; fi
}

estate_logs_resolve() {  # read only, once per run: the export names, sources and problems (lib/exports.sh)
  [ "${ESTATE_LOGS_RESOLVED:-0}" = 1 ] && return 0
  resolve_exports
  ESTATE_LOGS_RESOLVED=1
}

# 3.4.0 round 4 S4: Azure logs every PUT of the Activity Log export as diagnosticSettings/write, changed
# or not, and W-4c (estate-alerts) pages at call level on it. So B1 is written only when this install's
# setting is missing, sends elsewhere, or lacks a category of estate/activity-log.bicep; a rerun of
# estate-logs (or of all) with the export as it should be writes nothing. Decided in the plan (read only).
ACTIVITY_LOG_CATEGORIES="Administrative Security Policy Alert ServiceHealth Recommendation Autoscale ResourceHealth"
estate_logs_b1_unchanged() {  # 0: $ACT_NAME already sends every category to $WS (read fails: 1, write as before)
  local had cur; had="$(export_target "$SUB_EXPORTS" "$ACT_NAME")"
  [ -n "$had" ] && [ "$(lc "$had")" = "$(lc "$WS_ID")" ] || return 1
  cur="$(mktemp)"; TMPFILES="$TMPFILES $cur"
  az monitor diagnostic-settings subscription show $(S) --name "$ACT_NAME" -o json > "$cur" 2>/dev/null </dev/null || return 1
  python3 -I - "$cur" "$ACTIVITY_LOG_CATEGORIES" "$WS_ID" <<-'PY'
	import json, sys
	try:
	    d = json.load(open(sys.argv[1]))
	except ValueError:
	    sys.exit(1)
	if not isinstance(d, dict):
	    sys.exit(1)
	p = d.get("properties") or {}
	logs = d.get("logs") or p.get("logs") or []
	ws = d.get("workspaceId") or p.get("workspaceId") or ""
	on = {l.get("category") for l in logs if isinstance(l, dict) and l.get("enabled")}
	sys.exit(0 if ws.lower() == sys.argv[3].lower() and all(c in on for c in sys.argv[2].split()) else 1)
	PY
}
estate_logs_b1_decide() {  # ESTATE_LOGS_B1: write, unchanged or skip (once per run)
  [ -z "${ESTATE_LOGS_B1:-}" ] || return 0
  if [ "$(get ACTIVITY_LOG_EXPORT)" != yes ] || [ -n "$ACT_FOREIGN" ]; then ESTATE_LOGS_B1=skip
  elif estate_logs_b1_unchanged; then ESTATE_LOGS_B1=unchanged
  else ESTATE_LOGS_B1=write; fi
}

estate_activity_days() {  # the AzureActivity retention now, or nothing when it cannot be read (new workspace)
  az monitor log-analytics workspace table show $(S) -g "$RG" --workspace-name "$WS" -n AzureActivity \
    --query retentionInDays -o tsv 2>/dev/null || true
}

step_estate_logs_plan() {
  estate_logs_resolve
  estate_logs_b1_decide
  say " B1 Activity Log export to the workspace (subscription diagnostic setting $ACT_NAME): $(estate_logs_state "$ACT_FOREIGN" ACTIVITY_LOG_EXPORT "the Activity Log" "")"
  case "$ESTATE_LOGS_B1" in
    unchanged) say "    B1 unchanged: $ACT_NAME already sends every Activity Log category to $WS; not written again (W-4c does not page)" ;;
    write) say "    B1 is written: when W-4c (estate-alerts, export changed) exists, this write pages at call level (voice, SMS, e-mail)" ;;
  esac
  say " B2 Entra export, diagnostic setting $ENTRA_NAME: $(estate_logs_state "$ENTRA_FOREIGN" ENTRA_EXPORT AuditLogs " (AuditLogs$( [ "$(get ENTRA_SIGNIN_LOGS)" = yes ] && echo ', SignInLogs'); categories already on stay on)")"
  say "    Activity Log in $WS: $ACTIVITY_RULES$( [ -n "$ACTIVITY_SOURCE" ] && echo " (from setting $ACTIVITY_SOURCE)") (recorded as ACTIVITY_LOG_IN_WORKSPACE: github-alerts creates W-4 from it)"
  say "    AuditLogs in $WS: $ENTRA_RULES$( [ -n "$ENTRA_SOURCE" ] && echo " (from setting $ENTRA_SOURCE)") (the Entra rules W-1, W-2, N-4, N-8 read them)"
  local want cur
  want="$(get HARNESS_ACTIVITY_RETENTION_DAYS)"
  printf '%s\n' "$want" | grep -Eq "^$|$days30_730" || die "HARNESS_ACTIVITY_RETENTION_DAYS must be empty or 30 to 730"
  if [ -n "$want" ]; then
    cur="$(estate_activity_days)"
    say "    AzureActivity retention: $want days$( [ -n "$cur" ] && echo " (now $cur)")"
    if [ -n "$cur" ] && [ "$want" -lt "$cur" ] && [ "$LOWER_RETENTION" != 1 ]; then
      refuse "AzureActivity retention would drop from $cur to $want days (rows older than $want days are deleted). Raise HARNESS_ACTIVITY_RETENTION_DAYS, or pass --lower-retention."
    fi
  else
    say "    AzureActivity retention: not changed (workspace default)"
  fi
  if [ "$ACTIVITY_RULES" = no ]; then
    say "WARNING: no Activity Log reaches $WS (ACTIVITY_LOG_EXPORT=no and no subscription setting sends it there):"
    say "   W-4 (github-alerts) and the Activity Log starter rules W-3, N-5, N-6 could never fire, so they are not created."
  fi
  if [ -n "${OTHER_W4// /}" ]; then
    say "WARNING: another harness install in this subscription (resource group: $OTHER_W4) has W-4, a"
    say "   subscription-wide AzureActivity rule (sev 0, pages). Writing the exports pages that install's on-call."
    say "   Tell them first, or have them disable its W-4 rule for the run and turn it back on after."
  fi
  if [ -n "$EXPORT_PROBLEMS" ]; then
    refuse "this would redirect another install's export, or the exports could not be read:$EXPORT_PROBLEMS"
  fi
  # In memory now, so the plans of later steps in the same run (github-alerts, estate-alerts) see it;
  # saved to setup.env by the apply.
  put ACTIVITY_LOG_IN_WORKSPACE "$ACTIVITY_RULES"
}

step_estate_logs_apply() {
  estate_logs_resolve
  estate_logs_b1_decide
  if [ "$(get ACTIVITY_LOG_EXPORT)" = yes ] && [ -n "$ACT_FOREIGN" ]; then
    say "B1 skipped: setting $ACT_FOREIGN (not this install's) already sends the Activity Log to $WS"
  elif [ "$ESTATE_LOGS_B1" = unchanged ]; then
    say "B1 unchanged: $ACT_NAME already sends every Activity Log category to $WS (not written, so W-4c does not page)"
  elif [ "$(get ACTIVITY_LOG_EXPORT)" = yes ]; then
    step "B1 Activity Log export"
    local had; had="$(export_target "$SUB_EXPORTS" "$ACT_NAME")"
    az deployment sub create $(S) -n "$ACT_NAME" -l "$LOC" -f "$ROOT/harness/azure/estate/activity-log.bicep" \
      -p workspaceId="$WS_ID" settingName="$ACT_NAME" --query properties.provisioningState -o tsv
    # Recorded so teardown deletes only an export this install created (3.3.0, I12).
    if [ -z "$had" ]; then put ACTIVITY_LOG_SETTING_CREATED yes; save_config; fi
  fi
  if [ "$(get ENTRA_EXPORT)" = yes ] && [ -n "$ENTRA_FOREIGN" ]; then
    say "B2 skipped: Entra setting $ENTRA_FOREIGN (not this install's) already sends to $WS; it is never changed"
  elif [ "$(get ENTRA_EXPORT)" = yes ]; then
    step "B2 Entra export (az rest PUT, tenant level, no elevated access needed)"
    local body cur had; body="$(mktemp)"; cur="$(mktemp)"; TMPFILES="$TMPFILES $body $cur"
    had="$(export_target "$ENTRA_EXPORTS" "$ENTRA_NAME")"
    # An existing setting keeps every category that is on (3.3.0, I12): the PUT replaces the whole
    # setting, so a body with AuditLogs alone would switch off sign-in and risk logs tenant-wide.
    if [ -n "$had" ]; then
      az rest --method get --url "$ENTRA_URL" -o json > "$cur" 2>/dev/null \
        || die "B2: could not read Entra setting $ENTRA_NAME before changing it; nothing changed"
    else printf '{}' > "$cur"; fi
    python3 -I - "$WS_ID" "$(get ENTRA_SIGNIN_LOGS)" "$cur" > "$body" <<-'PY'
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
    if ! az rest --method put --url "$ENTRA_URL" --body @"$body" --query name -o tsv; then
      say "   Entra export failed. Needs Security Administrator or Global Administrator. SignInLogs need Entra ID P1."
      say "   Portal: Entra admin centre > Monitoring and health > Diagnostic settings (harness/docs/SETUP-GUIDE.md 2.3)."
      die "B2: the Entra export was not written (see above)"
    fi
    if [ -z "$had" ]; then put ENTRA_SETTING_CREATED yes; save_config; fi
  fi
  local days; days="$(get HARNESS_ACTIVITY_RETENTION_DAYS)"
  if [ -n "$days" ]; then
    step "B3 AzureActivity retention $days days"
    az monitor log-analytics workspace table update $(S) -g "$RG" --workspace-name "$WS" -n AzureActivity \
      --retention-time "$days" --query retentionInDays -o tsv
  fi
  put ACTIVITY_LOG_IN_WORKSPACE "$ACTIVITY_RULES"
  save_config
  say "   recorded ACTIVITY_LOG_IN_WORKSPACE=$ACTIVITY_RULES in $CONFIG"
}

step_estate_logs_check() {  # read only: each export this run wrote sends to this workspace
  local t
  if [ "$(get ACTIVITY_LOG_EXPORT)" = yes ] && [ -z "$ACT_FOREIGN" ]; then
    t="$(az monitor diagnostic-settings subscription show $(S) --name "$ACT_NAME" --query workspaceId -o tsv 2>/dev/null || true)"
    [ "$(lc "$t")" = "$(lc "$WS_ID")" ] || die "check: subscription diagnostic setting $ACT_NAME does not send to $WS (read: '${t:-nothing}')"
    say "   check: $ACT_NAME sends the Activity Log to $WS"
  fi
  if [ "$(get ENTRA_EXPORT)" = yes ] && [ -z "$ENTRA_FOREIGN" ]; then
    t="$(az rest --method get --url "$ENTRA_URL" -o json 2>/dev/null \
      | python3 -I -c 'import json,sys; d=json.load(sys.stdin) or {}; p=d.get("properties") or {}; print(p.get("workspaceId","") if any(l.get("category")=="AuditLogs" and l.get("enabled") for l in p.get("logs") or []) else "")' 2>/dev/null || true)"
    [ "$(lc "$t")" = "$(lc "$WS_ID")" ] || die "check: Entra diagnostic setting $ENTRA_NAME does not send AuditLogs to $WS (read: '${t:-nothing}')"
    say "   check: $ENTRA_NAME sends AuditLogs to $WS"
  fi
  [ -n "$(get ACTIVITY_LOG_IN_WORKSPACE)" ] || die "check: ACTIVITY_LOG_IN_WORKSPACE was not recorded in $CONFIG"
}
