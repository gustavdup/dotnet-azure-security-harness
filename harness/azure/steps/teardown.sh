# shellcheck shell=bash
# Command teardown (3.4.0, plan 2.6, decision D4): removes one part of this install. Contract in
# steps/_registry.sh; functions only.
#
#   teardown github    the harness alert rules and the three GitHub dashboards (and their deployment and
#                      drift records). Core and the Azure and Entra part stay.
#   teardown harness   the GitHub part and the core part. The workspace, the action groups, the Logic Apps,
#                      the paging-health alerts and the group stay while any Azure and Entra resource, or
#                      any resource without this install's tag, is left (the team's rules page through
#                      those action groups); with nothing else left they go too.
#   teardown all       everything this install created; exports only when it created them. A resource
#                      without this install's tag keeps the group (and the workspace and action groups).
#   teardown           (bare) names the three targets and the plan command, reads nothing and deletes nothing.
#
# Selection: the tags harness-install=<stem> and harness-part, or the exact name this install gives
# the resource (setup.env names, rules.* in setup-questions.json, the dashboard names); never a prefix,
# never a resource that carries another install's tag. A resource of this install without a part is
# listed and kept. Things that cannot carry tags are handled by exact name: deployment and drift
# records, the table, the saved search harness-signin-function, the exports, the VPN forwarder
# association, federated credentials (with their identity), the role assignments at subscription,
# workspace and container scope (ARM keeps them when the identity goes), and the GitHub variables
# (only where they still hold this install's value). The Reader role at /providers/Microsoft.aadiam
# can only be removed by a Global Administrator: the command is printed.
#
# Everything is read before anything is deleted; a listing that fails stops here with nothing deleted.
# Every teardown shows its plan and needs the resource group name typed (--confirm-group with --yes).
# Exit 3 (round 3): an export this install created could not be deleted (the run stops before anything
# else is deleted), or the exports could not be read and were the only reason the workspace and the
# group were kept ("not complete").

T_DASH=Microsoft.Dashboard/dashboards

teardown_parts() {  # teardown_parts TARGET: the parts it removes
  case "$1" in github) printf 'github' ;; harness) printf 'github core' ;; all) printf 'github core estate' ;; esac
}

teardown_retired_names() {  # the harness 3.3 dashboards that 3.4.0 renamed (D1): <base>-action and <base>-activity
  local base; base="$(get DASHBOARD_NAME)"; base="${base:-security-harness}"
  printf '%s %s' "$base-action" "$base-activity"
}

teardown_names() {  # teardown_names PART: the exact names (lower case) this install gives the resources of that part
  local r out=""
  case "$1" in
    github)
      for r in $RULES_GITHUB; do out="$out alert-$STEM-$r"; done
      out="$out $DASH_ACTION_NEEDED $DASH_HEALTH $DASH_PRS_ACTIONS $(teardown_retired_names)" ;;
    core)
      for r in $RULES_CORE; do out="$out alert-$STEM-$r"; done
      [ "$(get WORKSPACE_MODE)" = existing ] || out="$out $WS"
      out="$out $ID_NAME $DCR_NAME $(get AG_PAGE_NAME) $(get AG_PAGE_TEXT_NAME) $(get AG_BACKUP_NAME) $(get AG_NOTIFY_NAME)"
      out="$out $(get LOGIC_TEAMS_NAME) $(get LOGIC_ESCALATION_NAME) $(teardown_reader_name)" ;;
    estate)
      for r in $RULES_ESTATE $RULES_ESTATE_ON_REQUEST $RULES_VPN; do out="$out alert-$STEM-$r"; done
      out="$out $DASH_AZURE_ENTRA dcr-$STEM-vpn-forwarder" ;;
  esac
  lc "$out"
}

teardown_reader_name() { local n; n="$(get ESTATE_READER_IDENTITY_NAME)"; printf '%s' "${n:-id-$STEM-estate-reader}"; }

teardown_read() {  # teardown_read TARGET: TD_ROWS (the selection), TD_GROUP (delete|keep) and its reason; read only
  local t="$1" rows gtags
  # The listing names harness-install: a listing that fails stops teardown with nothing deleted.
  rows="$(az resource list $(S) -g "$RG" --query "[].[name, type, id, tags.\"harness-install\", tags.\"harness-part\"]" -o tsv 2>/dev/null)" \
    || die "could not list the resources in $RG (az resource list failed; needs Reader): nothing deleted"
  gtags="$(az group show $(S) -n "$RG" --query "[tags.\"managed-by\", tags.\"harness-install\"]" -o tsv 2>/dev/null | tr '\t\n' '  ' || true)"
  teardown_read_exports "$t"
  # 3.4.0 round 2 S6: the DCR stays whenever the escalation Logic App exists (it stays with the other
  # held resources and writes its delivery rows through the DCR), whatever ESCALATION says in setup.env.
  local esc_dcr=""
  if printf '%s\n' "$rows" | awk -F'\t' -v n="$(lc "$(get LOGIC_ESCALATION_NAME)")" -v t=microsoft.logic/workflows \
      'tolower($1) == n && tolower($2) == t {f = 1} END {exit !f}'; then esc_dcr="$DCR_NAME"; fi
  TD_ROWS="$(printf '%s\n' "$rows" | TD_STEM="$STEM" TD_PARTS="$(teardown_parts "$t")" TD_WSMODE="$(get WORKSPACE_MODE)" TD_EXPORTS="$TD_EXPORTS" \
    TD_GITHUB="$(teardown_names github)" TD_CORE="$(teardown_names core)" TD_ESTATE="$(teardown_names estate)" \
    TD_HOLD="$(lc "$WS $esc_dcr $(get AG_PAGE_NAME) $(get AG_PAGE_TEXT_NAME) $(get AG_BACKUP_NAME) $(get AG_NOTIFY_NAME) $(get LOGIC_TEAMS_NAME) $(get LOGIC_ESCALATION_NAME) $(for r in $RULES_CORE; do printf ' alert-%s-%s' "$STEM" "$r"; done)")" \
    python3 -I "$HERE/lib/snapshot.py" teardown-select)"
  TD_GROUP=keep
  TD_GROUP_WHY=""
  if [ "$t" = github ]; then TD_GROUP_WHY="teardown github never deletes the group"
  elif [ "$(get WORKSPACE_MODE)" = existing ]; then TD_GROUP_WHY="the workspace is an existing one (WORKSPACE_MODE=existing)"
  elif ! case " $gtags " in *" harness-setup $STEM "*) true ;; *) false ;; esac; then TD_GROUP_WHY="setup did not create it (tags managed-by=harness-setup and harness-install=$STEM missing)"
  elif [ -n "$(teardown_rows keep)" ]; then
    # 3.4.0 round 3 R3-1: resources that stay come first; an export reason is added after it.
    TD_GROUP_WHY="it also holds resources that stay"
    if [ "$TD_EXPORTS" = yes ]; then TD_GROUP_WHY="$TD_GROUP_WHY; also $(teardown_export_why "$t")"; fi
  elif [ "$TD_EXPORTS" = yes ]; then TD_GROUP_WHY="$(teardown_export_why "$t")"
  elif [ -n "$(teardown_rows hold)" ]; then TD_GROUP_WHY="it also holds resources that stay"
  else TD_GROUP=delete; fi
  # Round 3 R3-1/R3-2: the exports that could not be read are the only reason the group stays.
  TD_ONLY_UNREAD=no
  if [ -n "$TD_EXPORT_UNREAD" ] && [ -z "$TD_EXPORT_LEFT" ] && [ -z "$(teardown_rows keep)" ] && [ "$t" != github ] \
      && [ "$(get WORKSPACE_MODE)" != existing ] && case " $gtags " in *" harness-setup $STEM "*) true ;; *) false ;; esac; then
    TD_ONLY_UNREAD=yes
  fi
}

# 3.4.0 round 2 S6/S7: what exists in Azure decides, not the answers in setup.env. teardown harness and
# all read the subscription and Entra diagnostic settings: an export that sends to the workspace and that
# this teardown does not delete (another team's, or this install's when the target keeps the estate part)
# keeps the workspace, the group and what pages from it. A listing that fails keeps them too (it might
# send there), and the plan prints how to check and delete by hand. Nothing is deleted to find out.
teardown_read_exports() {  # teardown_read_exports TARGET: TD_SUB_LIST/TD_ENTRA_LIST, *_READ, TD_EXPORT_LEFT, TD_EXPORT_UNREAD, TD_EXPORTS
  local t="$1"
  TD_SUB_LIST=""; TD_ENTRA_LIST=""; TD_SUB_READ=no; TD_ENTRA_READ=no; TD_EXPORT_LEFT=""; TD_EXPORT_UNREAD=""; TD_EXPORTS=no
  [ "$t" != github ] || return 0
  if TD_SUB_LIST="$(sub_exports)"; then TD_SUB_READ=yes
  else TD_EXPORT_UNREAD="the subscription diagnostic settings (needs Reader on the subscription)"; fi
  if TD_ENTRA_LIST="$(entra_exports)"; then TD_ENTRA_READ=yes
  else TD_EXPORT_UNREAD="${TD_EXPORT_UNREAD:+$TD_EXPORT_UNREAD and }the Entra diagnostic settings (needs Security Administrator, or Reader at /providers/Microsoft.aadiam)"; fi
  TD_EXPORT_LEFT="$(teardown_exports_left "$t" activity "$TD_SUB_LIST"; teardown_exports_left "$t" entra "$TD_ENTRA_LIST")"
  TD_EXPORT_LEFT="$(printf '%s\n' "$TD_EXPORT_LEFT" | awk 'NF' | paste -sd, - | sed 's/,/, /g')"
  if [ -n "$TD_EXPORT_LEFT$TD_EXPORT_UNREAD" ]; then TD_EXPORTS=yes; fi
}

teardown_to_ws() {  # teardown_to_ws LISTING: the names of the settings in it that send to $WS
  printf '%s\n' "$1" | awk -F'\t' -v w="$(lc "$WS_ID")" 'NF && tolower($2) == w {print $1}'
}

teardown_exports_left() {  # teardown_exports_left TARGET KIND LISTING: "<kind> export NAME" for each one to $WS that stays
  local n what
  if [ "$2" = activity ]; then what="Activity Log export"; else what="Entra export"; fi
  while IFS= read -r n; do
    [ -n "$n" ] || continue
    if teardown_has "$1" estate && teardown_created_export "$2" "$n"; then continue; fi
    printf '%s %s\n' "$what" "$n"
  done < <(teardown_to_ws "$3")
}

teardown_export_why() {  # teardown_export_why TARGET: why the workspace and the group stay, in words
  local why=""
  if [ -n "$TD_EXPORT_LEFT" ]; then
    why="$TD_EXPORT_LEFT still send$( [ "${TD_EXPORT_LEFT#*, }" = "$TD_EXPORT_LEFT" ] && printf 's') to $WS"
    if teardown_has "$1" estate; then
      why="$why (this install did not create $( [ "${TD_EXPORT_LEFT#*, }" = "$TD_EXPORT_LEFT" ] && printf it || printf them))"
    else why="$why; teardown all removes the ones this install created"; fi
  fi
  if [ -n "$TD_EXPORT_UNREAD" ]; then why="${why:+$why; }could not read $TD_EXPORT_UNREAD, so an export may still send to $WS"; fi
  printf '%s' "$why"
}

teardown_dcr_held() { [ -n "$(teardown_rows hold core | awk -F'\t' -v n="$(lc "$DCR_NAME")" 'tolower($2) == n')" ]; }

teardown_rows() {  # teardown_rows ACTION [PART]: "part<TAB>name<TAB>type<TAB>id" of the selection
  printf '%s\n' "$TD_ROWS" | awk -F'\t' -v a="$1" -v p="${2:-}" 'NF && $1 == a && (p == "" || $2 == p) {print $2 "\t" $3 "\t" $4 "\t" $5}'
}

teardown_has() { case " $(teardown_parts "$1") " in *" $2 "*) return 0 ;; esac; return 1; }  # teardown_has TARGET PART

teardown_records() {  # teardown_records PART: the deployment records of that part's steps (records, not resources)
  case "$1" in
    github) printf '%s ' "$(kv SDEPLOY github_alerts)" "$(kv SDEPLOY github_dashboards)" "$(drift_record_name github-alerts)" "$(drift_record_name github-dashboards)" ;;
    core)
      # Round 3 N4: while core resources are held, their core and notify records stay (status reads them).
      [ -n "$(teardown_rows hold core)" ] || printf '%s ' "$(kv SDEPLOY core)" "$(kv SDEPLOY notify)" "$(drift_record_name notify)"
      printf '%s ' "${SDEPLOY_core_reader:-harness-core-reader}" "harness-core-reader-$STEM-ws" ;;
    estate) printf '%s ' "$(kv SDEPLOY estate_alerts)" "$(kv SDEPLOY estate_dashboard)" "$(kv SDEPLOY estate_vpn)" ;;
  esac
}

teardown_plan() {  # teardown_plan TARGET: read only, after teardown_read
  local t="$1" p
  step "Teardown $t: plan (resource group $RG, install $STEM)$( [ "$DRY" = 1 ] && echo ', dry run: nothing is deleted')"
  case "$t" in
    github) say " Removes the GitHub part. Kept: the core part and the Azure and Entra part." ;;
    harness) say " Removes the GitHub part and the core part. Kept: the Azure and Entra part." ;;
    all) say " Removes everything this install created." ;;
  esac
  say " Delete (selected by the tags harness-install=$STEM and harness-part, or by exact name):"
  for p in github core estate; do
    teardown_has "$t" "$p" || continue
    teardown_rows delete "$p" | awk -F'\t' '{printf "    %-7s %-48s %s\n", $1, $2, $3}'
  done
  [ -n "$(teardown_rows delete)" ] || say "    (no resource of these parts found)"
  if [ -n "$(teardown_rows hold)" ]; then
    if [ "$TD_EXPORTS" = yes ]; then
      say " Kept: $(teardown_export_why "$t"). So the workspace and what pages from it stay:"
    else
      say " Kept while other resources stay in the group (the team's rules page through the action groups):"
    fi
    teardown_rows hold | awk -F'\t' '{printf "    %-7s %-48s %s\n", $1, $2, $3}'
    if teardown_dcr_held; then
      say "    (the DCR and table HarnessResults_CL stay with the escalation: its delivery rows go there and"
      say "     page-not-acknowledged reads them, so a page nobody acknowledges still escalates)"
    fi
  fi
  if [ -n "$(teardown_rows keep)" ]; then
    say " Kept:"
    teardown_rows keep | awk -F'\t' '{
      w = $1; if (w == "untagged") w = "not the harness'"'"'s (no harness-install tag)"; else if (w == "other") w = "another install"
      else if (w == "nopart") w = "this install, no harness-part (from before 3.4.0: kept, delete by hand)"
      else if (w == "existing") w = "the existing workspace (WORKSPACE_MODE=existing)"; else w = "part " w
      printf "    %-48s %s\n", $2, w}'
  fi
  say " Also, by exact name (no tags):"
  say "    deployment records: $(for p in github core estate; do teardown_has "$t" "$p" && teardown_records "$p"; done)"
  if teardown_has "$t" core; then
    say "    role assignments: the escalation Logic App's at subscription scope; the estate reader's ($(teardown_reader_name))"
    say "       at subscription, workspace and backup-container scope (ARM keeps them when the identity goes)"
    if teardown_dcr_held; then say "    federated credentials: with their identities (table HarnessResults_CL stays, see above)"
    else say "    federated credentials: with their identities; table HarnessResults_CL$( [ -n "$(teardown_rows hold)" ] && echo " in $WS (its rows are lost)")"; fi
    if [ "$KEEP_GITHUB" = 1 ]; then say "    GitHub variables: kept (--keep-github)"
    else
      say "    GitHub variables HARNESS_AZURE_*, AZURE_MONITOR_DCR_* and HARNESS_AZURE_SCHEMA on $(teardown_repos | tr '\n' ' '): each only where it holds this install's value"
      say "    GitHub variables AZURE_ESTATE_CLIENT_ID, HARNESS_AZURE_TENANT_ID, HARNESS_AZURE_SUBSCRIPTION_ID of environment $(teardown_estate_env) on $(teardown_estate_repo): the same rule"
    fi
    say "    By hand: a Global Administrator removes the estate reader's Reader role at /providers/Microsoft.aadiam (command printed after the run)."
  fi
  if teardown_has "$t" estate; then
    say "    Activity Log and Entra exports: every one that sends to $WS and that this install created (its names"
    say "       $(export_name activity) and $(export_name entra), or the recorded name it created); any other is kept"
    say "    saved search $WS/harness-signin-function (VPN function, no ARM tags)$(teardown_assoc_text)"
  fi
  if [ "$TD_GROUP" = delete ]; then say " Group $RG: deleted with the workspace $WS (permanently, no 14-day soft delete): setup created it and nothing else is in it"
  else say " Group $RG: kept ($TD_GROUP_WHY)"; fi
  if [ -n "$TD_EXPORT_UNREAD" ]; then
    say "   To check by hand: az monitor diagnostic-settings subscription list -o table"
    if [ "$TD_ONLY_UNREAD" = yes ] && [ "$t" = all ]; then
      # Round 3 R3-1: only for all, and only when nothing else keeps the group.
      say "   and az rest --method get --url \"$ENTRA_LIST_URL\"; when nothing sends to $WS, delete the group by hand:"
      say "   az group delete -n $RG (deletes the workspace and everything left in it)"
    else
      say "   and az rest --method get --url \"$ENTRA_LIST_URL\"; to remove what was kept, run this teardown again as"
      say "   someone who can read them (Reader on the subscription; Security Administrator in Entra, or Reader at"
      say "   /providers/Microsoft.aadiam)"
    fi
  fi
  if [ -n "$(teardown_rows hold core)" ]; then
    say "   Deployment records of core and notify: kept with the held resources (status still shows them installed)"
  fi
  say " Side effect: deleting alert rules and action groups is an operation W-4 watches. Unless W-4 goes in the same run, it pages once: tell the on-call person."
}

teardown_assoc_text() { local a; a="$(get VPN_FORWARDER_ASSOCIATED)"; [ -z "$a" ] || printf '; the VPN forwarder association on %s' "${a##*/}"; }

teardown_repos() {  # GITHUB_REPO and every repo with a federated credential on the identity (read before it is deleted)
  { printf '%s\n' "$REPO"; connected_repos; } | awk 'NF && !seen[tolower($0)]++'
}
teardown_estate_repo() { local r; r="$(estate_repo)"; printf '%s' "${r:-$REPO}"; }
teardown_estate_env() { local e; e="$(get ESTATE_ENVIRONMENT)"; printf '%s' "${e:-harness-estate}"; }

teardown_created_export() {  # teardown_created_export activity|entra [NAME]: this install created that export (recorded, or its own per-install name)
  local n
  if [ "$1" = activity ]; then n="${2:-$ACT_NAME}"
    [ "$n" = "$(export_name activity)" ] || { [ "$n" = "$ACT_NAME" ] && [ "$(get ACTIVITY_LOG_SETTING_CREATED)" = yes ]; }
  else n="${2:-$ENTRA_NAME}"
    [ "$n" = "$(export_name entra)" ] || { [ "$n" = "$ENTRA_NAME" ] && [ "$(get ENTRA_SETTING_CREATED)" = yes ]; }
  fi
}
teardown_export() {  # teardown_export activity|entra NAME LISTING: delete NAME when this install created it and it sends to $WS
  local t; t="$(export_target "$3" "$2")"
  if [ -z "$t" ]; then say "$2: not found"; return 0; fi
  if [ "$(lc "$t")" != "$(lc "$WS_ID")" ]; then say "$2: kept, it sends to another workspace ($t)"; return 0; fi
  if ! teardown_created_export "$1" "$2"; then say "$2: kept, this install did not create it"; return 0; fi
  if [ "$1" = activity ]; then
    if az monitor diagnostic-settings subscription delete $(S) -n "$2" --yes -o none; then say "deleted $2"; else say "$2: not deleted"; return 1; fi
  else
    if az rest --method delete --url "https://management.azure.com/providers/microsoft.aadiam/diagnosticSettings/$2?api-version=2017-04-01" -o none; then
      say "deleted $2"; else say "$2: not deleted (needs Security Administrator)"; return 1; fi
  fi
}

teardown_record_delete() {  # teardown_record_delete NAME...: deployment records in $RG (a record, not a resource)
  local n
  for n in "$@"; do
    [ -n "$n" ] || continue
    if az deployment group delete $(S) -g "$RG" -n "$n" -o none 2>/dev/null; then say "deleted deployment record $n"; fi
  done
}

teardown_vars() {  # the GitHub variables on every connected repo, only where they hold this install's value (3.3.0 final, R3-6)
  local r v cur want ours
  local owned
  for r in $TD_REPOS; do
    ours=no
    # The tenant and subscription ids are the same for every install in the subscription: equal value is
    # not ownership. Those two go only when the repo's client id or DCR id is this install's (SETUP-7).
    owned=no
    for v in HARNESS_AZURE_CLIENT_ID AZURE_MONITOR_DCR_ID; do
      cur="$(var_get "$r" "$v")" || continue
      eval "want=\${VAL_$v:-}"
      if [ -n "$want" ] && [ "$cur" = "$want" ]; then owned=yes; fi
    done
    for v in $HARNESS_VARS; do
      cur="$(var_get "$r" "$v")" || continue
      eval "want=\${VAL_$v:-}"
      case "$v" in HARNESS_AZURE_TENANT_ID|HARNESS_AZURE_SUBSCRIPTION_ID)
        if [ "$owned" != yes ]; then say "$v on $r: kept (its client id and DCR id are not this install's)"; continue; fi ;;
      esac
      if [ -n "$want" ] && [ "$cur" = "$want" ]; then
        if gh variable delete "$v" --repo "$r" 2>/dev/null; then say "deleted $v on $r"; else say "$v on $r: not deleted"; fi
        if [ "$v" = AZURE_MONITOR_DCR_ID ]; then ours=yes; fi
      else say "$v on $r: kept, it does not hold this install's value"; fi
    done
    if [ "$ours" = yes ]; then gh variable delete HARNESS_AZURE_SCHEMA --repo "$r" 2>/dev/null || true
    else say "HARNESS_AZURE_SCHEMA on $r: kept (its AZURE_MONITOR_DCR_ID is not this install's)"; fi
  done
  # The estate reader's variables live on an environment of ESTATE_REPO (core-reader).
  local er ee
  er="$(teardown_estate_repo)"; ee="$(teardown_estate_env)"
  [ -n "$TD_READER_CLIENT" ] || return 0
  for v in AZURE_ESTATE_CLIENT_ID HARNESS_AZURE_TENANT_ID HARNESS_AZURE_SUBSCRIPTION_ID; do
    case "$v" in AZURE_ESTATE_CLIENT_ID) want="$TD_READER_CLIENT" ;; HARNESS_AZURE_TENANT_ID) want="$(get TENANT_ID)" ;; *) want="$SUB" ;; esac
    cur="$(gh variable get "$v" --env "$ee" --repo "$er" 2>/dev/null)" || continue
    if [ "$cur" = "$want" ]; then
      if gh variable delete "$v" --env "$ee" --repo "$er" 2>/dev/null; then say "deleted $v on environment $ee of $er"; fi
    else say "$v on environment $ee of $er: kept, it does not hold this install's value"; fi
  done
}

teardown_roles() {  # the role assignments ARM keeps when an identity goes (read in teardown_apply before anything is deleted)
  local scope
  if [ -n "$TD_ESC_PID" ]; then
    if az role assignment delete $(S) --assignee "$TD_ESC_PID" --scope "/subscriptions/$SUB" -o none 2>/dev/null; then
      say "deleted the escalation Logic App's role at subscription scope"; fi
  fi
  [ -n "$TD_READER_PID" ] || return 0
  while IFS= read -r scope; do
    [ -n "$scope" ] || continue
    if az role assignment delete $(S) --assignee "$TD_READER_PID" --scope "$scope" -o none 2>/dev/null; then
      say "deleted the estate reader's role at $scope"; fi
  done < <(printf '%s\n' "$TD_READER_SCOPES")
}

teardown_apply() {  # teardown_apply TARGET: after teardown_read, teardown_plan and the typed group name
  local t="$1" ids ws_del=no n
  # Read first (3.3.0 final, R3-6 and R3-18): the variable values, the repos, the principals and scopes.
  TD_REPOS=""; TD_ESC_PID=""; TD_READER_PID=""; TD_READER_CLIENT=""; TD_READER_SCOPES=""
  if teardown_has "$t" core; then
    TD_REPOS="$(teardown_repos)"
    install_values
    TD_ESC_PID="$(az resource show $(S) -g "$RG" -n "$(get LOGIC_ESCALATION_NAME)" --resource-type Microsoft.Logic/workflows --query identity.principalId -o tsv 2>/dev/null || true)"
    TD_READER_PID="$(az identity show $(S) -g "$RG" -n "$(teardown_reader_name)" --query principalId -o tsv 2>/dev/null || true)"
    TD_READER_CLIENT="$(az identity show $(S) -g "$RG" -n "$(teardown_reader_name)" --query clientId -o tsv 2>/dev/null || true)"
    if [ -n "$TD_READER_PID" ] && declare -F step_core_reader_access >/dev/null; then
      TD_READER_SCOPES="$(step_core_reader_access | awk -F'\t' '$2 != "/providers/Microsoft.aadiam" {print $2}')"
    fi
    # The escalation's role only goes when its Logic App goes.
    if [ -n "$(teardown_rows hold core | awk -F'\t' -v n="$(lc "$(get LOGIC_ESCALATION_NAME)")" 'tolower($2) == n')" ]; then TD_ESC_PID=""; fi
  fi
  ids="$(teardown_rows delete | awk -F'\t' 'tolower($3) != "microsoft.operationalinsights/workspaces" {print $4}')"
  if [ -n "$(teardown_rows delete | awk -F'\t' 'tolower($3) == "microsoft.operationalinsights/workspaces"')" ]; then ws_del=yes; fi

  if teardown_has "$t" estate; then
    # Read in teardown_read (round 2 S6/S7): every export that sends to $WS, plus the recorded name.
    # Round 3 R3-3: the exports go first. One this install created that could not be deleted stops the
    # teardown here (nothing else deleted yet): the workspace and the group would otherwise go while the
    # export still points at them. Round 3 N3: one name per line, so a name with a space stays whole.
    TD_EXPORT_FAILED=""
    if [ "$TD_ENTRA_READ" = yes ]; then
      while IFS= read -r n <&3; do
        teardown_export entra "$n" "$TD_ENTRA_LIST" || TD_EXPORT_FAILED="$TD_EXPORT_FAILED
   az rest --method delete --url \"https://management.azure.com/providers/microsoft.aadiam/diagnosticSettings/$n?api-version=2017-04-01\""
      done 3< <( { [ "$(get ENTRA_EXPORT)" != yes ] || printf '%s\n' "$ENTRA_NAME"; teardown_to_ws "$TD_ENTRA_LIST"; } | awk 'NF && !s[$0]++')
    else say "Entra exports: kept, the Entra settings could not be read (needs Security Administrator)"; fi
    if [ "$TD_SUB_READ" = yes ]; then
      while IFS= read -r n <&3; do
        teardown_export activity "$n" "$TD_SUB_LIST" || TD_EXPORT_FAILED="$TD_EXPORT_FAILED
   az monitor diagnostic-settings subscription delete --subscription $SUB -n \"$n\" --yes"
      done 3< <( { [ "$(get ACTIVITY_LOG_EXPORT)" != yes ] || printf '%s\n' "$ACT_NAME"; teardown_to_ws "$TD_SUB_LIST"; } | awk 'NF && !s[$0]++')
    else say "Activity Log exports: kept, the subscription settings could not be read (needs Reader)"; fi
    if [ -n "$TD_EXPORT_FAILED" ]; then
      say "Teardown $t: STOPPED. An export this install created still sends to $WS and could not be deleted"
      say "   (needs Monitoring Contributor on the subscription; for Entra, Security Administrator). Nothing but the"
      say "   exports listed above was deleted."
      say "   Delete it by hand, then run this teardown again:$TD_EXPORT_FAILED"
      exit 3
    fi
    if [ -n "$(get VPN_FORWARDER_ASSOCIATED)" ]; then
      if az monitor data-collection rule association delete $(S) --name harness-vpn-forwarder --resource "$(get VPN_FORWARDER_ASSOCIATED)" --yes -o none 2>/dev/null; then
        say "deleted the VPN forwarder association"; put VPN_FORWARDER_ASSOCIATED ""; save_config; fi
    fi
    if [ "$ws_del" = no ] && [ "$TD_GROUP" != delete ]; then
      if az monitor log-analytics workspace saved-search delete $(S) -g "$RG" --workspace-name "$WS" -n harness-signin-function --yes -o none 2>/dev/null; then
        say "deleted saved search harness-signin-function"; fi
    fi
  fi
  if teardown_has "$t" core; then teardown_roles; fi

  if [ "$TD_GROUP" = delete ]; then
    az monitor log-analytics workspace delete $(S) -g "$RG" -n "$WS" --force true --yes -o none 2>/dev/null || true
    az group delete $(S) -n "$RG" --yes
    say "deleted resource group $RG"
  else
    if [ -n "$ids" ]; then
      local idlist=()   # round 2 N22: one argument per id, so a name with a space is not split
      while IFS= read -r n; do [ -z "$n" ] || idlist+=("$n"); done <<< "$ids"
      az resource delete $(S) --ids "${idlist[@]}" -o none; say "deleted ${#idlist[@]} resources"
    fi
    if [ "$ws_del" = yes ]; then az monitor log-analytics workspace delete $(S) -g "$RG" -n "$WS" --force true --yes -o none; say "deleted workspace $WS"
    elif teardown_has "$t" core && ! teardown_dcr_held; then
      az monitor log-analytics workspace table delete $(S) -g "$RG" --workspace-name "$WS" -n HarnessResults_CL --yes -o none 2>/dev/null || true
    fi
    local p
    for p in github core estate; do
      if teardown_has "$t" "$p"; then
        # shellcheck disable=SC2046
        teardown_record_delete $(teardown_records "$p")
      fi
    done
  fi
  if teardown_has "$t" core; then
    az deployment sub delete $(S) -n "harness-core-reader-$STEM-sub" -o none 2>/dev/null || true
    if [ "$KEEP_GITHUB" = 0 ]; then teardown_vars; fi
    if [ -n "$TD_READER_PID" ]; then
      say "By hand (a Global Administrator, after elevating access; then remove the elevation):"
      say "   az role assignment delete --assignee $TD_READER_PID --role Reader --scope /providers/Microsoft.aadiam"
    fi
  fi
  if [ "$TD_ONLY_UNREAD" = yes ]; then
    # Round 3 R3-2: the exports could not be read, so the workspace and the group stayed.
    say "Teardown $t: not complete, the workspace $WS and the group $RG were kept (the exports could not be read;"
    say "   see the plan above). The answers file $CONFIG is kept."
    exit 3
  fi
  say "Teardown $t done. The answers file $CONFIG is kept."
}

teardown_confirm() {
  # 3.3.0 (M25): --yes does not skip this; unattended, the group name comes from --confirm-group.
  if [ "$YES" = 1 ]; then
    [ "$CONFIRM_GROUP" = "$RG" ] || die "teardown with --yes needs --confirm-group $RG (the resource group name); nothing deleted"
  else
    local ans; printf '%s [%s]: ' "Delete these? Type the resource group name to confirm" "" > "$TTY"; IFS= read -r ans < "$TTY" || ans=""
    [ "$ans" = "$RG" ] || die "not confirmed; nothing deleted"
  fi
}

cmd_teardown() {  # cmd_teardown github|harness|all|"": "" deletes nothing and reads no file (D4)
  local t="${1:-}"
  if [ -z "$t" ]; then
    say "What each deletes, read only: harness/azure/setup.sh plan teardown github|harness|all"
    say "Nothing deleted."
    return 0
  fi
  load_install
  teardown_read "$t"
  teardown_plan "$t"
  if [ "$DRY" = 1 ]; then say ""; say "Dry run: nothing deleted."; return 0; fi
  teardown_confirm
  teardown_apply "$t"
}
