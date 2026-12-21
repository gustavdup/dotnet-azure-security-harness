# shellcheck shell=bash
# Sourced by harness/azure/setup.sh (3.4.0). Activity Log and Entra exports (diagnostic settings) and the stale-rules guard.
# Moved from setup.sh byte for byte unless a comment says otherwise; no code runs at source time
# except plain assignments.

entra_url() { ENTRA_URL="https://management.azure.com/providers/microsoft.aadiam/diagnosticSettings/$ENTRA_NAME?api-version=2017-04-01"; }
ENTRA_LIST_URL="https://management.azure.com/providers/microsoft.aadiam/diagnosticSettings?api-version=2017-04-01"

# Existing exports, one "name<TAB>workspace id" line each (read only). Empty output: there are none.
# A non-zero exit status: they could not be read (no rights); callers must not take that as "none".
sub_exports() {
  az monitor diagnostic-settings subscription list $(S) --query "[].[name, workspaceId] || value[].[name, workspaceId]" -o tsv 2>/dev/null
}
entra_exports() {
  az rest --method get --url "$ENTRA_LIST_URL" --query "value[].[name, properties.workspaceId]" -o tsv 2>/dev/null
}
# Default export names, per install: diag-<stem>-activity-log, and for the tenant-wide Entra export
# diag-<stem>-entra-audit-<4 characters of the subscription id> (two subscriptions can each have a
# group with the same name). Letters, digits, - and _ only, at most 64 characters.
export_name() {  # export_name activity|entra
  local n
  if [ "$1" = activity ]; then n="diag-$STEM-activity-log"; else n="diag-$STEM-entra-audit-${SUB:0:4}"; fi
  n="$(printf '%s' "$n" | tr -c 'A-Za-z0-9_-' '-')"
  printf '%s' "${n:0:64}"
}
owned_names() {  # owned_names activity|entra: the exact names this install's export can have
  # 3.3.0 (I12): exact names, never a prefix. A setting someone else made (diag-entra-central, ...)
  # is never taken as this install's, also not with --adopt: it is only ever read.
  if [ "$1" = activity ]; then printf '%s\n' harness-activity-log "harness-activity-log-$RG-$WS" "$(export_name activity)"
  else printf '%s\n' harness-entra "harness-entra-$RG-$WS" "$(export_name entra)"; fi
}
export_to_ws() {  # export_to_ws "<lines>" activity|entra: this install's setting that sends to this workspace
  printf '%s\n' "$1" | awk -F'\t' -v w="$(lc "$WS_ID")" -v own="$(owned_names "$2" | tr '[:upper:]' '[:lower:]' | tr '\n' ' ')" \
    'BEGIN {n = split(own, o, " "); for (i = 1; i <= n; i++) mine[o[i]] = 1}
     tolower($2) == w && (tolower($1) in mine) {print $1; exit}'
}
foreign_to_ws() {  # foreign_to_ws "<lines>" activity|entra: another setting (not this install's) that sends here
  printf '%s\n' "$1" | awk -F'\t' -v w="$(lc "$WS_ID")" -v own="$(owned_names "$2" | tr '[:upper:]' '[:lower:]' | tr '\n' ' ')" \
    'BEGIN {n = split(own, o, " "); for (i = 1; i <= n; i++) mine[o[i]] = 1}
     tolower($2) == w && !(tolower($1) in mine) {print $1; exit}'
}
owned_export() {  # owned_export activity|entra NAME: one of this install's own names, or recorded as created by it
  if [ "$1" = activity ]; then [ "$(get ACTIVITY_LOG_SETTING_CREATED)" = yes ] && return 0
  else [ "$(get ENTRA_SETTING_CREATED)" = yes ] && return 0; fi
  owned_names "$1" | awk -v n="$(lc "$2")" 'tolower($0) == n {f = 1} END {exit !f}'
}
export_target() {  # export_target "<lines>" NAME: the workspace id that setting sends to, or nothing
  printf '%s\n' "$1" | awk -F'\t' -v n="$2" '$1 == n {print $2; exit}'
}

resolve_exports() {
  # A new install names its exports after its workspace, so a second install in the same
  # subscription or tenant gets its own settings instead of redirecting the first one's. An install
  # from before 3.1.3 (old fixed name, pointing at this same workspace) keeps its name.
  # Fail closed: an export that cannot be read might be another install's, so a listing that
  # fails (not one that is empty) stops the deploy when this install would write that export.
  EXPORT_PROBLEMS=""; SUB_READ=yes; ENTRA_READ=yes; SUB_EXPORTS=""; ENTRA_EXPORTS=""
  SUB_EXPORTS="$(sub_exports)" || { SUB_READ=no; SUB_EXPORTS=""; }
  if [ "$(get ENTRA_EXPORT)" = yes ]; then ENTRA_EXPORTS="$(entra_exports)" || { ENTRA_READ=no; ENTRA_EXPORTS=""; }; fi
  if [ "$SUB_READ" = no ] && [ "$(get ACTIVITY_LOG_EXPORT)" = yes ]; then
    EXPORT_PROBLEMS="$EXPORT_PROBLEMS
   Could not list the subscription diagnostic settings (az monitor diagnostic-settings subscription list
   failed), so it is unknown whether the Activity Log export would redirect another install's. Needs
   Reader or Monitoring Reader on subscription $SUB (Owner, which the deploy needs, includes it)."
  fi
  if [ "$ENTRA_READ" = no ] && [ "$(get ENTRA_EXPORT)" = yes ]; then
    EXPORT_PROBLEMS="$EXPORT_PROBLEMS
   Could not list the Entra diagnostic settings (GET microsoft.aadiam/diagnosticSettings failed), so it
   is unknown whether the Entra export would redirect another install's. Needs Security Administrator
   or Global Administrator in Entra ID, or set ENTRA_EXPORT='no'."
  fi
  # Entra rules need AuditLogs in the workspace: from this install's export or from another setting.
  # With ENTRA_EXPORT=no the listing is still tried (it needs an Entra role); unreadable: unknown.
  ENTRA_RULES=no; ENTRA_SOURCE=""
  if [ "$(get ENTRA_EXPORT)" = yes ]; then ENTRA_RULES=yes
  else ENTRA_EXPORTS="$(entra_exports)" || { ENTRA_READ=no; ENTRA_EXPORTS=""; }; fi
  # 3.3.0 (I12): when another team's setting already sends the Activity Log or AuditLogs here,
  # this install creates no second export (every row would arrive twice) and never changes or
  # deletes that one: it is the source, read only (ACT_FOREIGN / ENTRA_FOREIGN).
  ACT_FOREIGN=""; ENTRA_FOREIGN=""
  if [ -z "$(get ACTIVITY_LOG_SETTING)" ]; then
    ACT_NAME="$(export_to_ws "$SUB_EXPORTS" activity)"
    [ -n "$ACT_NAME" ] || ACT_FOREIGN="$(foreign_to_ws "$SUB_EXPORTS" activity)"
    ACT_NAME="${ACT_NAME:-$(export_name activity)}"
    [ -n "$ACT_FOREIGN" ] || put ACTIVITY_LOG_SETTING "$ACT_NAME"
  fi
  if [ -z "$(get ENTRA_SETTING)" ]; then
    ENTRA_NAME="$(export_to_ws "$ENTRA_EXPORTS" entra)"
    [ -n "$ENTRA_NAME" ] || ENTRA_FOREIGN="$(foreign_to_ws "$ENTRA_EXPORTS" entra)"
    ENTRA_NAME="${ENTRA_NAME:-$(export_name entra)}"
    [ -n "$ENTRA_FOREIGN" ] || put ENTRA_SETTING "$ENTRA_NAME"
  fi
  # 3.3.0 final (R3-17): a name that setup.env already holds is written only when it is this
  # install's: one of its own names, or recorded as created by it (*_CREATED=yes), or not there yet
  # (then it is created and recorded). A setting of that name that exists and is not this install's
  # (a setup.env written by --adopt of 3.2.x, or by hand) is only read: the source, never changed.
  if [ -n "$(get ACTIVITY_LOG_SETTING)" ] && ! owned_export activity "$ACT_NAME" \
     && [ "$(lc "$(export_target "$SUB_EXPORTS" "$ACT_NAME")")" = "$(lc "$WS_ID")" ]; then ACT_FOREIGN="$ACT_NAME"; fi
  if [ -n "$(get ENTRA_SETTING)" ] && ! owned_export entra "$ENTRA_NAME" \
     && [ "$(lc "$(export_target "$ENTRA_EXPORTS" "$ENTRA_NAME")")" = "$(lc "$WS_ID")" ]; then ENTRA_FOREIGN="$ENTRA_NAME"; fi
  [ -n "$ENTRA_FOREIGN" ] && [ "$(get ENTRA_EXPORT)" = yes ] && ENTRA_SOURCE="$ENTRA_FOREIGN"
  if [ "$ENTRA_RULES" = no ] && [ "$ENTRA_READ" = yes ]; then
    ENTRA_SOURCE="$(printf '%s\n' "$ENTRA_EXPORTS" | awk -F'\t' -v w="$(lc "$WS_ID")" 'tolower($2) == w {print $1; exit}')"
    [ -n "$ENTRA_SOURCE" ] && ENTRA_RULES=yes
  fi
  entra_url
  local t
  if [ "$(get ACTIVITY_LOG_EXPORT)" = yes ]; then
    t="$(export_target "$SUB_EXPORTS" "$ACT_NAME")"
    if [ -n "$t" ] && [ "$(lc "$t")" != "$(lc "$WS_ID")" ]; then
      EXPORT_PROBLEMS="$EXPORT_PROBLEMS
   Subscription diagnostic setting $ACT_NAME already sends the Activity Log to ${t##*/} ($t).
   Deploying would redirect that install's export to $WS. Set ACTIVITY_LOG_SETTING in $CONFIG to a
   new name (for example $ACT_NAME-2), or ACTIVITY_LOG_EXPORT='no' to leave it alone."
    fi
  fi
  if [ "$(get ENTRA_EXPORT)" = yes ]; then
    t="$(export_target "$ENTRA_EXPORTS" "$ENTRA_NAME")"
    if [ -n "$t" ] && [ "$(lc "$t")" != "$(lc "$WS_ID")" ]; then
      EXPORT_PROBLEMS="$EXPORT_PROBLEMS
   Entra diagnostic setting $ENTRA_NAME already sends AuditLogs to ${t##*/} ($t).
   Deploying would redirect that install's export to $WS. Set ENTRA_SETTING in $CONFIG to a new
   name (for example $ENTRA_NAME-2), or ENTRA_EXPORT='no' to leave it alone."
    fi
  fi
  # The AzureActivity rules (W-3, W-4, N-5, N-6) only make sense when the workspace receives the
  # Activity Log: from this install's export, or from another subscription setting that already
  # sends it here.
  ACTIVITY_RULES=no; ACTIVITY_SOURCE=""
  if [ "$(get ACTIVITY_LOG_EXPORT)" = yes ]; then ACTIVITY_RULES=yes; ACTIVITY_SOURCE="${ACT_FOREIGN:-$ACT_NAME}"
  else
    ACTIVITY_SOURCE="$(printf '%s\n' "$SUB_EXPORTS" | awk -F'\t' -v w="$(lc "$WS_ID")" 'tolower($2) == w {print $1; exit}')"
    [ -n "$ACTIVITY_SOURCE" ] && ACTIVITY_RULES=yes
    [ "$SUB_READ" = no ] && say "WARNING: could not list the subscription diagnostic settings (needs Reader); assuming no Activity Log reaches $WS."
  fi
  # Another harness install in this subscription: its W-4 (subscription-wide AzureActivity, sev 0,
  # pages) fires when this deploy writes diagnostic settings, alert rules or action groups.
  OTHER_W4="$(other_w4)"
  # Rules at the chosen frequency: W-6 and verdict failed on main (plus the open-finding rule); the 4 Entra rules (W-1, W-2, N-4,
  # N-8) with the Entra export; the 4 AzureActivity rules (W-3, W-4, N-5, N-6) when the workspace
  # receives the Activity Log; the escalation rule. Plus the four hourly missed-run rules at USD 0.50
  # (advisory watch, nightly, a push to main with no gate result, a collector that sent no PASS marker) when they are on (otherwise they
  # are created disabled and not counted).
  nrules=$(( 2 + $( [ "$(get ESCALATION)" = yes ] && echo 1 || echo 0 ) + $( [ "$ENTRA_RULES" = yes ] && echo 4 || echo 0 ) \
    + $( [ "$ACTIVITY_RULES" = yes ] && echo 4 || echo 0 ) ))
  nmissed=$( [ "$(get MISSED_RUN_RULES)" = yes ] && echo 4 || echo 0 )
  # 3.3.0 (I14): W-4b (no AuditLogs) and W-4c (no Activity Log) for 48 hours by default, hourly, with
  # the Entra and the Activity Log rules.
  nsilent=$(( $( [ "$ENTRA_RULES" = yes ] && echo 1 || echo 0 ) + $( [ "$ACTIVITY_RULES" = yes ] && echo 1 || echo 0 ) ))
  # Security rules (3.2.0): the open-finding rule at the chosen frequency, two hourly overdue rules.
  nsec=0; [ "$(get SECURITY_ALERT_RULES)" = yes ] && { nrules=$((nrules + 1)); nsec=2; }
  TABLE_DAYS="$(get HARNESS_TABLE_RETENTION_DAYS)"; TABLE_DAYS="${TABLE_DAYS:-$(table_days_default)}"
  case "$(get FREQUENCY_MINUTES)" in 5) per=1.50 ;; 10) per=1.00 ;; *) per=0.50 ;; esac
  stale_rules
}

# Rules that can never fire are not deployed, and incremental deployments never delete them. When
# such rules exist, an earlier run had the source: W-3, W-4, W-4c, N-5, N-6 the Activity Log, W-1,
# W-2, W-4b, N-4, N-8 AuditLogs. That the source no longer reaches the workspace is exactly what
# W-4c and W-4b report, so a routine re-run must not delete the detector (3.3.1, AZ-4): the plan is
# refused and names the fix (restore the export) or the override, --remove-stale-rules, which
# deletes them. Only when the settings could be read: an unreadable listing keeps them.
stale_rules() {
  STALE_IDS=""; STALE_NAMES=""; STALE_KEPT=""; STALE_PROBLEMS=""
  local spec
  if [ "$ACTIVITY_RULES" = no ]; then
    if [ "$SUB_READ" = yes ]; then
      FOUND_IDS=""; FOUND_NAMES=""
      for spec in harness-w3-app-change-outside-pipeline:w3-app-changed-outside-pipeline harness-w4-diagnostic-settings-changed:w4-monitoring-changed \
                  harness-n5-role-assignment:n5-role-assigned harness-n6-key-vault-access:n6-key-vault-access-changed \
                  harness-w4c-activity-log-silent:w4c-activity-log-silent; do stale_one "$spec"; done
      stale_family "the Activity Log no longer reaches $WS (no subscription diagnostic setting sends it there)" \
        "ACTIVITY_LOG_EXPORT='yes', or restore the setting that sent it"
    else STALE_KEPT="$STALE_KEPT W-3 W-4 W-4c N-5 N-6"; fi
  fi
  if [ "$ENTRA_RULES" = no ]; then
    if [ "$ENTRA_READ" = yes ]; then
      FOUND_IDS=""; FOUND_NAMES=""
      for spec in harness-w1-priv-role-added:w1-privileged-role-added harness-w2-sp-credential-added:w2-app-credential-added \
                  harness-n4-new-user-or-guest:n4-user-or-guest-added harness-n8-app-or-consent:n8-app-or-consent-added \
                  harness-w4b-audit-logs-silent:w4b-entra-audit-log-silent; do stale_one "$spec"; done
      stale_family "AuditLogs no longer reach $WS (no Entra diagnostic setting sends them there)" \
        "ENTRA_EXPORT='yes', or restore the setting that sent them"
    else STALE_KEPT="$STALE_KEPT W-1 W-2 W-4b N-4 N-8"; fi
  fi
}
stale_one() {  # stale_one LEGACY:SUFFIX: the rule under either name, if it exists in the group
  local n id
  for n in "${1%%:*}" "alert-$STEM-${1#*:}"; do
    id="$(printf '%s\n' "$RG_RESOURCES" | awk -F'\t' -v n="$(lc "$n")" -v t="$(lc "$T_RULE")" 'tolower($1) == n && tolower($2) == t {print $3; exit}')"
    [ -n "$id" ] && { FOUND_IDS="$FOUND_IDS $id"; FOUND_NAMES="$FOUND_NAMES $n"; }
  done
  return 0
}
stale_family() {  # stale_family WHAT FIX: the rules found by stale_one are deleted (override) or refused
  [ -n "${FOUND_IDS// /}" ] || return 0
  if [ "$REMOVE_STALE" = 1 ]; then
    STALE_IDS="$STALE_IDS$FOUND_IDS"; STALE_NAMES="$STALE_NAMES$FOUND_NAMES"
  else
    STALE_PROBLEMS="$STALE_PROBLEMS
   Rules$FOUND_NAMES exist, but $1: the
   condition W-4c / W-4b report. Setup does not delete them. Restore the source ($2), or run
   again with --remove-stale-rules to delete them (they can never fire without it)."
  fi
}

stage_remove_stale() {
  [ -n "${STALE_IDS// /}" ] || return 0
  step "C3 remove rules that can never fire:$STALE_NAMES"
  az resource delete $(S) --ids $STALE_IDS -o none
}


# Resource groups of other harness installs in this subscription (their W-4, old or new name). Moved from 3.3.1.
other_w4() {
  az resource list $(S) --resource-type Microsoft.Insights/scheduledQueryRules \
    --query "[?(name=='harness-w4-diagnostic-settings-changed' || ends_with(name, '-w4-monitoring-changed')) && resourceGroup!='$(get RESOURCE_GROUP)'].resourceGroup" \
    -o tsv 2>/dev/null | sort -u | tr '\n' ' ' || true
}
default_activity_log_export() {  # default_from of ACTIVITY_LOG_EXPORT: no when another install's W-4 watches this subscription
  if [ -n "$(other_w4)" ]; then echo no; else echo yes; fi
}
