# shellcheck shell=bash
# Command migrate (3.4.0, plan section 3, M1 to M8): once, brings a 3.3.x install to the 3.4.0 parts.
# Contract in steps/_registry.sh; functions only.
#
# Group V (binding): tags are set INSIDE the Bicep deployments, never through the Tags API (a tag write
# also logs the resource's own write and pages W-4). So migrate does not tag: it redeploys each part
# that is installed with the 3.4.0 templates over the same names, and the templates carry the tags
# (harness-part, managed-by, harness-version or harness-starter). Nothing is deleted or recreated.
#   1. Inventory: what the 3.3.x install has (its deployment records harness-results, harness-monitoring,
#      harness-dashboard, its rules and dashboards by exact name), refused for a name from before 3.2.0 (D5).
#   2. Snapshot before (status --snapshot): ids, creation times, DCR immutable id and endpoint, client
#      ids, federated credentials, exports, action group receiver hashes, GitHub variable hashes.
#   3. One plan, one "yes" (run_steps, no question: answers from setup.env): core, notify, estate-logs
#      (records ACTIVITY_LOG_IN_WORKSPACE when a 3.3.x setup.env has none), github-alerts,
#      github-dashboards, estate-alerts with exactly the starter rules that exist (never one more),
#      estate-dashboard, estate-vpn and core-reader only when they exist. It writes alert rules and
#      action groups, so it pages the owner once through W-4: the plan says so.
#   4. Snapshot after and the comparison: exit 1 when an id, a creation time, the DCR, a client id, a
#      credential, an export, a receiver list or a GitHub variable changed; tags and new resources (the
#      renamed dashboards) are listed as expected. Every resource with harness-install=<stem> must now
#      have harness-part, except the retired ones below.
#   5. migrate --cleanup-records: the retired 3.3.1 leftovers go (steps/teardown.sh teardown_retired:
#      the dashboards <base>-action and <base>-activity by exact name, the records harness-results,
#      harness-monitoring, harness-dashboard).
# Idempotent: a second run finds every resource with its part and changes nothing.

# Names only an install from before 3.2.0 has (the 3.2.0 names are log-<stem>, logic-<stem>-*, alert-<stem>-*).
MG_OLD_NAMES="law-harness la-harness-teams la-harness-escalation harness-w1-priv-role-added harness-w6-kev-page harness-nightly-missed harness-watch-missed"

mg_record() {  # mg_record NAME: 0 when that deployment record exists in $RG
  az deployment group show $(S) -g "$RG" -n "$1" --query name -o tsv >/dev/null 2>&1
}

mg_rows() {  # name<TAB>type<TAB>install<TAB>part, every resource in the group; fails when it cannot be read
  az resource list $(S) -g "$RG" --query "[].[name, type, tags.\"harness-install\", tags.\"harness-part\"]" -o tsv 2>/dev/null
}

mg_exists() {  # mg_exists NAME: a resource of that exact name is in the group (from MG_ROWS)
  printf '%s\n' "$MG_ROWS" | awk -F'\t' -v n="$(lc "$1")" 'tolower($1) == n {f = 1} END {exit !f}'
}

mg_untagged() {  # this install's resources without harness-part, minus the retired dashboards and the source-gone rules
  local retired; retired="$(lc "$(teardown_retired_names) ${MG_ESTATE_GONE:-}")"
  printf '%s\n' "$MG_ROWS" | awk -F'\t' -v stem="$STEM" -v r=" $retired " \
    '$3 == stem && ($4 == "" || $4 == "None") && index(r, " " tolower($1) " ") == 0 {print $1 "\t" $2}'
}

mg_inventory() {  # MG_ROWS, MG_STEPS (run order), MG_ESTATE_RULES (comma list), MG_RETIRED; refuses a pre-3.2.0 install
  MG_ROWS="$(mg_rows)" || die "could not list the resources in $RG (needs Reader): nothing changed"
  local n r s
  # D5: installs from before 3.2.0 are not supported (their names were taken over by --adopt, now removed).
  if grep -Eq "^RULE_NAMES=['\"]?legacy" "$CONFIG" 2>/dev/null; then
    die "this install uses the rule names from before 3.2.0 (RULE_NAMES=legacy in $CONFIG): not supported by 3.4.0 (decision D5). Install 3.4.0 in a new resource group, then teardown the old one with the 3.3.1 setup.sh"
  fi
  for n in $MG_OLD_NAMES; do
    if mg_exists "$n"; then die "resource $n is a name from before 3.2.0: not supported by 3.4.0 (decision D5); install 3.4.0 in a new resource group"; fi
  done
  MG_STEPS=""
  if mg_record harness-results || mg_record "$(kv SDEPLOY core)" || mg_exists "$ID_NAME"; then MG_STEPS="core"; fi
  if mg_record harness-monitoring || mg_record "$(kv SDEPLOY notify)" || mg_exists "$(get AG_PAGE_NAME)"; then MG_STEPS="$MG_STEPS notify"; fi
  if ! step_estate_logs_installed && { [ "$(get ACTIVITY_LOG_EXPORT)" = yes ] || [ "$(get ENTRA_EXPORT)" = yes ] || [ -n "$(get ACTIVITY_LOG_SETTING)" ]; }; then
    MG_STEPS="$MG_STEPS estate-logs"
  fi
  for r in $RULES_GITHUB; do if mg_exists "alert-$STEM-$r"; then MG_STEPS="$MG_STEPS github-alerts"; break; fi; done
  if mg_record harness-dashboard || mg_exists "$DASH_HEALTH" || mg_exists "$DASH_ACTION_NEEDED"; then MG_STEPS="$MG_STEPS github-dashboards"; fi
  MG_ESTATE_RULES=""
  for r in $RULES_ESTATE $RULES_ESTATE_ON_REQUEST; do
    if mg_exists "alert-$STEM-$r"; then MG_ESTATE_RULES="${MG_ESTATE_RULES:+$MG_ESTATE_RULES,}$r"; fi
  done
  [ -z "$MG_ESTATE_RULES" ] || MG_STEPS="$MG_STEPS estate-alerts"
  if mg_exists "$DASH_AZURE_ENTRA"; then MG_STEPS="$MG_STEPS estate-dashboard"; fi
  if mg_record "$(kv SDEPLOY estate_vpn)"; then MG_STEPS="$MG_STEPS estate-vpn"; fi
  if mg_exists "$(teardown_reader_name)"; then MG_STEPS="$MG_STEPS core-reader"; fi
  mg_order
  MG_RETIRED=""
  for n in $(teardown_retired_names); do if mg_exists "$n"; then MG_RETIRED="$MG_RETIRED dashboard:$n"; fi; done
  for n in harness-results harness-monitoring harness-dashboard; do if mg_record "$n"; then MG_RETIRED="$MG_RETIRED record:$n"; fi; done
}

mg_order() {  # MG_STEPS in the order of all (run_order), then the optional steps, each once
  local s ordered=""
  for s in $STEPS_RUN_ORDER $STEPS_OPTIONAL; do
    case " $MG_STEPS " in *" $s "*) case " $ordered " in *" $s "*) ;; *) ordered="$ordered $s" ;; esac ;; esac
  done
  MG_STEPS="${ordered# }"
}

mg_estate_rules_only() {  # estate-alerts in a migration deploys exactly the starter rules that exist (no new one)
  # A wrapper, so the --rule list reaches estate-alerts only (github-alerts refuses --rule). A rule whose
  # log no longer reaches the workspace is not redeployed and not deleted: it stays as it is (no part),
  # listed in the plan and after the run, so the migration never needs --remove-stale-rules.
  local f
  for f in plan apply check; do
    declare -F "mg_estate_alerts_$f" >/dev/null && continue
    eval "$(declare -f "step_estate_alerts_$f" | sed "1s/step_estate_alerts_$f/mg_estate_alerts_$f/")"
    eval "step_estate_alerts_$f() { local RULES_ONLY=\"\$MG_ESTATE_LIVE\"; mg_estate_alerts_$f; }"
  done
  eval "step_estate_alerts_plan() { mg_estate_split; if [ -z \"\$MG_ESTATE_LIVE\" ]; then ESTATE_ALERTS_SKIP=1; ESTATE_RULES=''; say ' migrate: no starter rule of this install has its log in the workspace; nothing redeployed'; return 0; fi; local RULES_ONLY=\"\$MG_ESTATE_LIVE\"; mg_estate_alerts_plan; }"
  if ! declare -F mg_estate_stale_rules >/dev/null; then
    eval "$(declare -f estate_stale_rules | sed '1s/estate_stale_rules/mg_estate_stale_rules/')"
    estate_stale_rules() {  # in a migration the guard reports, never refuses and never deletes
      local REMOVE_STALE=0
      mg_estate_stale_rules
      STALE_PROBLEMS=""; STALE_IDS=""; STALE_NAMES=""
    }
  fi
}

mg_estate_split() {  # MG_ESTATE_LIVE: the existing starter rules whose log reaches the workspace; MG_ESTATE_GONE: the others
  MG_ESTATE_LIVE=""; MG_ESTATE_GONE=""
  estate_alerts_sources
  local r src subs
  if [ -z "$(get ACTIVITY_LOG_IN_WORKSPACE)" ] && [ "${ESTATE_LOGS_RESOLVED:-0}" != 1 ]; then
    # A 3.3.x answers file has no ACTIVITY_LOG_IN_WORKSPACE yet (estate-logs records it in this run): read the exports.
    subs="$(sub_exports)" || subs=""
    ESTATE_EXPORT="$(printf '%s\n' "$subs" | awk -F'\t' -v w="$(lc "$WS_ID")" 'tolower($2) == w {print $1; exit}')"
    if [ -n "$ESTATE_EXPORT" ]; then ESTATE_ACT=yes; fi
  fi
  for r in $(printf '%s' "$MG_ESTATE_RULES" | tr ',' ' '); do
    src="$(estate_rule_source "$r")"
    if { [ "$src" = entra ] && [ "$ESTATE_ENTRA" = no ]; } || { [ "$src" = activity ] && [ "$ESTATE_ACT" = no ]; } \
       || { [ "$r" = w4c-activity-export-changed ] && [ -z "$ESTATE_EXPORT" ]; }; then
      MG_ESTATE_GONE="$MG_ESTATE_GONE alert-$STEM-$r"
    else MG_ESTATE_LIVE="${MG_ESTATE_LIVE:+$MG_ESTATE_LIVE,}$r"; fi
  done
  if [ -n "$MG_ESTATE_GONE" ]; then
    say " migrate: kept as they are, NOT redeployed and without harness-part (their log no longer reaches $WS):$MG_ESTATE_GONE"
    say "    They can never fire. Restore the source (harness/azure/setup.sh estate-logs) and run migrate again, or delete them yourself."
  fi
}

mg_snapshot_base() {  # the snapshot file name without .json: --snapshot, else migrate-<stem> next to setup.env
  local b="${SNAPSHOT:-$(cd "$(dirname "$CONFIG")" && pwd)/migrate-$STEM}"
  printf '%s' "${b%.json}"
}

cmd_migrate() {
  [ -z "${1:-}" ] || die "migrate takes no argument"
  [ "${REMOVE_STALE:-0}" = 0 ] || die "migrate deletes nothing: --remove-stale-rules belongs to estate-alerts, after the migration"
  load_install
  mg_inventory
  if [ -n "$MG_ESTATE_RULES" ]; then
    mg_estate_split
    if [ -z "$MG_ESTATE_LIVE" ]; then MG_STEPS="$(printf '%s\n' $MG_STEPS | grep -vx estate-alerts | tr '\n' ' ')"
    elif ! step_estate_logs_installed; then MG_STEPS="$MG_STEPS estate-logs"; fi
    mg_order
  fi
  local base; base="$(mg_snapshot_base)"
  if [ "$CLEANUP_RECORDS" = 1 ]; then
    step "Migrate --cleanup-records: the 3.3.1 leftovers 3.4.0 retired"
    if [ -z "$MG_RETIRED" ]; then say " nothing left to clean up"; return 0; fi
    printf '%s\n' $MG_RETIRED | sed 's/^dashboard:/    delete dashboard /; s/^record:/    delete deployment record /'
    say " The dashboards were replaced by $DASH_ACTION_NEEDED and $DASH_PRS_ACTIONS (decision D1); records hold no resource."
    if [ -n "$(mg_untagged)" ]; then die "migrate first: resources of this install have no harness-part yet; nothing deleted"; fi
    if [ "$DRY" = 1 ]; then say ""; say "Dry run: nothing deleted."; return 0; fi
    if [ "$YES" = 0 ]; then
      local a; printf '\nDelete these? (yes/no) [no]: ' > "$TTY"; IFS= read -r a < "$TTY" || a=""
      [ "$a" = yes ] || die "not deleted"
    fi
    teardown_retired
    return 0
  fi
  step "Migrate install $STEM in $RG to harness $HARNESS_VERSION (3.3.x to 3.4.0)"
  local untagged; untagged="$(mg_untagged)"
  if [ -z "$untagged" ]; then
    say " Already migrated: every resource of this install carries harness-part${MG_ESTATE_GONE:+ (except the source-gone rules above)}. Nothing to do."
    [ -z "$MG_RETIRED" ] || say " Retired 3.3.1 leftovers remain:$MG_RETIRED. Remove them: harness/azure/setup.sh migrate --cleanup-records"
    say " Next: harness/azure/setup.sh plan upgrade"
    return 0
  fi
  [ -n "$MG_STEPS" ] || die "no installed part found in $RG (no harness-results, harness-monitoring or rule of this install); nothing changed"
  say " Resources of this install without harness-part (they get it from their part's template):"
  printf '%s\n' "$untagged" | awk -F'\t' '{printf "    %-48s %s\n", $1, $2}'
  [ -z "$MG_RETIRED" ] || say " Retired (kept until migrate --cleanup-records):$MG_RETIRED"
  say " Redeployed with the part tags, same names, nothing deleted or recreated (group V: no Tags API): $MG_STEPS"
  [ -z "$MG_ESTATE_RULES" ] || say " estate-alerts: only the starter rules that exist ($MG_ESTATE_RULES), never a new one (add one later: estate-alerts --rule NAME)"
  say " Not the harness's (no harness-install tag): never touched."
  if [ "$DRY" = 0 ]; then
    say ""
    say "Snapshot before (M1):"
    status_snapshot "$base-before.json"
  fi
  mg_estate_rules_only
  # shellcheck disable=SC2086
  ASK=0 run_steps $MG_STEPS
  [ "$DRY" = 0 ] || return 0
  step "Migration check (M4/M7): before and after"
  status_snapshot "$base-after.json"
  local rc=0
  python3 -I "$HERE/lib/snapshot.py" compare "$base-before.json" "$base-after.json" || rc=$?
  MG_ROWS="$(mg_rows)" || die "could not list the resources in $RG after the migration"
  untagged="$(mg_untagged)"
  if [ -n "$untagged" ]; then
    say " STILL WITHOUT harness-part (no 3.4.0 template deploys them; check by hand):"
    printf '%s\n' "$untagged" | awk -F'\t' '{printf "    %-48s %s\n", $1, $2}'
    rc=1
  fi
  say ""
  if [ "$rc" = 0 ]; then say "Migrated: no id, creation time, DCR, client id, credential, export, receiver list or variable changed."
  else say "MIGRATION CHECK FAILED: see the lines above (snapshots $base-before.json and $base-after.json)."; fi
  say "Next: harness/azure/setup.sh plan upgrade (nothing to change, no drift), then migrate --cleanup-records."
  return "$rc"
}
