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
#   teardown           (bare) prints the three plans and deletes nothing.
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

T_DASH=Microsoft.Dashboard/dashboards

teardown_parts() {  # teardown_parts TARGET: the parts it removes
  case "$1" in github) printf 'github' ;; harness) printf 'github core' ;; all) printf 'github core estate' ;; esac
}

teardown_retired_names() {  # the 3.3.1 dashboards that 3.4.0 renamed (D1): <base>-action and <base>-activity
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
      out="$out $ID_NAME $DCR_NAME $(get AG_PAGE_NAME) $(get AG_BACKUP_NAME) $(get AG_NOTIFY_NAME)"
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
  TD_ROWS="$(printf '%s\n' "$rows" | TD_STEM="$STEM" TD_PARTS="$(teardown_parts "$t")" TD_WSMODE="$(get WORKSPACE_MODE)" \
    TD_GITHUB="$(teardown_names github)" TD_CORE="$(teardown_names core)" TD_ESTATE="$(teardown_names estate)" \
    TD_HOLD="$(lc "$WS $(get AG_PAGE_NAME) $(get AG_BACKUP_NAME) $(get AG_NOTIFY_NAME) $(get LOGIC_TEAMS_NAME) $(get LOGIC_ESCALATION_NAME) $(for r in $RULES_CORE; do printf ' alert-%s-%s' "$STEM" "$r"; done)")" \
    python3 -I -c '
import os, sys
E = os.environ
stem, parts = E["TD_STEM"], E["TD_PARTS"].split()
names = {p: set(E["TD_" + p.upper()].split()) for p in ("github", "core", "estate")}
hold_names = set(E["TD_HOLD"].split())
rows, out = [], []
for line in sys.stdin.read().splitlines():
    f = (line.split("\t") + ["", "", "", "", ""])[:5]
    if not f[0]:
        continue
    f = ["" if x == "None" else x for x in f]
    rows.append(f)
def part_of(r):
    name, typ, rid, inst, part = r
    if inst and inst != stem:
        return "other"                       # another install: never touched
    if inst == stem and part in ("github", "core", "estate"):
        return part
    for p in ("github", "core", "estate"):  # by exact name: an untagged resource, or one of this install without a part
        if name.lower() in names[p]:
            return p
    return "nopart" if inst == stem else "untagged"
sel = []
for r in rows:
    p = part_of(r)
    if p == "core" and E["TD_WSMODE"] == "existing" and r[1].lower() == "microsoft.operationalinsights/workspaces":
        p = "existing"                       # a workspace the install did not create
    sel.append([p in parts and "delete" or "keep", p] + r[:3])
left = [s for s in sel if s[0] == "keep"]
if left and "core" in parts:
    for s in sel:
        if s[0] == "delete" and s[1] == "core" and s[2].lower() in hold_names:
            s[0] = "hold"
for s in sel:
    print("\t".join(s))
')"
  TD_GROUP=keep
  TD_GROUP_WHY=""
  if [ "$t" = github ]; then TD_GROUP_WHY="teardown github never deletes the group"
  elif [ "$(get WORKSPACE_MODE)" = existing ]; then TD_GROUP_WHY="the workspace is an existing one (WORKSPACE_MODE=existing)"
  elif ! case " $gtags " in *" harness-setup $STEM "*) true ;; *) false ;; esac; then TD_GROUP_WHY="setup did not create it (tags managed-by=harness-setup and harness-install=$STEM missing)"
  elif [ -n "$(teardown_rows keep)$(teardown_rows hold)" ]; then TD_GROUP_WHY="it also holds resources that stay"
  else TD_GROUP=delete; fi
}

teardown_rows() {  # teardown_rows ACTION [PART]: "part<TAB>name<TAB>type<TAB>id" of the selection
  printf '%s\n' "$TD_ROWS" | awk -F'\t' -v a="$1" -v p="${2:-}" 'NF && $1 == a && (p == "" || $2 == p) {print $2 "\t" $3 "\t" $4 "\t" $5}'
}

teardown_has() { case " $(teardown_parts "$1") " in *" $2 "*) return 0 ;; esac; return 1; }  # teardown_has TARGET PART

teardown_records() {  # teardown_records PART: the deployment records of that part's steps (records, not resources)
  case "$1" in
    github) printf '%s ' "$(kv SDEPLOY github_alerts)" "$(kv SDEPLOY github_dashboards)" "$(drift_record_name github-alerts)" "$(drift_record_name github-dashboards)" ;;
    core) printf '%s ' "$(kv SDEPLOY core)" "$(kv SDEPLOY notify)" "$(drift_record_name notify)" "${SDEPLOY_core_reader:-harness-core-reader}" "harness-core-reader-$STEM-ws" ;;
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
    say " Kept while other resources stay in the group (the team's rules page through the action groups):"
    teardown_rows hold | awk -F'\t' '{printf "    %-7s %-48s %s\n", $1, $2, $3}'
  fi
  if [ -n "$(teardown_rows keep)" ]; then
    say " Kept:"
    teardown_rows keep | awk -F'\t' '{
      w = $1; if (w == "untagged") w = "not the harness'"'"'s (no harness-install tag)"; else if (w == "other") w = "another install"
      else if (w == "nopart") w = "this install, no harness-part (from before 3.4.0: run setup.sh migrate)"
      else if (w == "existing") w = "the existing workspace (WORKSPACE_MODE=existing)"; else w = "part " w
      printf "    %-48s %s\n", $2, w}'
  fi
  say " Also, by exact name (no tags):"
  say "    deployment records: $(for p in github core estate; do teardown_has "$t" "$p" && teardown_records "$p"; done)"
  if teardown_has "$t" core; then
    say "    role assignments: the escalation Logic App's at subscription scope; the estate reader's ($(teardown_reader_name))"
    say "       at subscription, workspace and backup-container scope (ARM keeps them when the identity goes)"
    say "    federated credentials: with their identities; table HarnessResults_CL$( [ -n "$(teardown_rows hold)" ] && echo " in $WS (its rows are lost)")"
    if [ "$KEEP_GITHUB" = 1 ]; then say "    GitHub variables: kept (--keep-github)"
    else
      say "    GitHub variables AZURE_* and HARNESS_AZURE_SCHEMA on $(teardown_repos | tr '\n' ' '): each only where it holds this install's value"
      say "    GitHub variables AZURE_ESTATE_CLIENT_ID, AZURE_TENANT_ID, AZURE_SUBSCRIPTION_ID of environment $(teardown_estate_env) on $(teardown_estate_repo): the same rule"
    fi
    say "    By hand: a Global Administrator removes the estate reader's Reader role at /providers/Microsoft.aadiam (command printed after the run)."
  fi
  if teardown_has "$t" estate; then
    say "    Activity Log export $ACT_NAME and Entra export $ENTRA_NAME: only when this install created them and they send to $WS"
    say "    saved search $WS/harness-signin-function (VPN function, no ARM tags)$(teardown_assoc_text)"
  fi
  if [ "$TD_GROUP" = delete ]; then say " Group $RG: deleted with the workspace $WS (permanently, no 14-day soft delete): setup created it and nothing else is in it"
  else say " Group $RG: kept ($TD_GROUP_WHY)"; fi
  say " Side effect: deleting alert rules and action groups is an operation W-4 watches. Unless W-4 goes in the same run, it pages once: tell the on-call person."
}

teardown_assoc_text() { local a; a="$(get VPN_FORWARDER_ASSOCIATED)"; [ -z "$a" ] || printf '; the VPN forwarder association on %s' "${a##*/}"; }

teardown_repos() {  # GITHUB_REPO and every repo with a federated credential on the identity (read before it is deleted)
  { printf '%s\n' "$REPO"; connected_repos; } | awk 'NF && !seen[tolower($0)]++'
}
teardown_estate_repo() { local r; r="$(get ESTATE_REPO)"; printf '%s' "${r:-$REPO}"; }
teardown_estate_env() { local e; e="$(get ESTATE_ENVIRONMENT)"; printf '%s' "${e:-harness-estate}"; }

teardown_created_export() {  # teardown_created_export activity|entra: this install created that export (recorded, or its own per-install name)
  if [ "$1" = activity ]; then [ "$(get ACTIVITY_LOG_SETTING_CREATED)" = yes ] || [ "$ACT_NAME" = "$(export_name activity)" ]
  else [ "$(get ENTRA_SETTING_CREATED)" = yes ] || [ "$ENTRA_NAME" = "$(export_name entra)" ]; fi
}
teardown_export() {  # teardown_export activity|entra NAME LISTING: delete NAME when this install created it and it sends to $WS
  local t; t="$(export_target "$3" "$2")"
  if [ -z "$t" ]; then say "$2: not found"; return 0; fi
  if [ "$(lc "$t")" != "$(lc "$WS_ID")" ]; then say "$2: kept, it sends to another workspace ($t)"; return 0; fi
  if ! teardown_created_export "$1"; then say "$2: kept, this install did not create it"; return 0; fi
  if [ "$1" = activity ]; then
    if az monitor diagnostic-settings subscription delete $(S) -n "$2" --yes -o none; then say "deleted $2"; else say "$2: not deleted"; fi
  else
    if az rest --method delete --url "https://management.azure.com/providers/microsoft.aadiam/diagnosticSettings/$2?api-version=2017-04-01" -o none; then
      say "deleted $2"; else say "$2: not deleted (needs Security Administrator)"; fi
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
  for r in $TD_REPOS; do
    ours=no
    for v in $GENERIC_VARS $HARNESS_VARS; do
      cur="$(var_get "$r" "$v")" || continue
      eval "want=\${VAL_$v:-}"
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
  for v in AZURE_ESTATE_CLIENT_ID AZURE_TENANT_ID AZURE_SUBSCRIPTION_ID; do
    case "$v" in AZURE_ESTATE_CLIENT_ID) want="$TD_READER_CLIENT" ;; AZURE_TENANT_ID) want="$(get TENANT_ID)" ;; *) want="$SUB" ;; esac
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
  local t="$1" ids ws_del=no list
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
    if list="$(entra_exports)"; then
      if [ "$(get ENTRA_EXPORT)" = yes ]; then teardown_export entra "$ENTRA_NAME" "$list"; fi
    elif [ "$(get ENTRA_EXPORT)" = yes ]; then say "$ENTRA_NAME: kept, the Entra settings could not be read (needs Security Administrator)"; fi
    if list="$(sub_exports)"; then
      if [ "$(get ACTIVITY_LOG_EXPORT)" = yes ]; then teardown_export activity "$ACT_NAME" "$list"; fi
    elif [ "$(get ACTIVITY_LOG_EXPORT)" = yes ]; then say "$ACT_NAME: kept, the subscription settings could not be read (needs Reader)"; fi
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
    # shellcheck disable=SC2086
    if [ -n "$ids" ]; then az resource delete $(S) --ids $ids -o none; say "deleted $(printf '%s\n' "$ids" | grep -c .) resources"; fi
    if [ "$ws_del" = yes ]; then az monitor log-analytics workspace delete $(S) -g "$RG" -n "$WS" --force true --yes -o none; say "deleted workspace $WS"
    elif teardown_has "$t" core; then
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

cmd_teardown() {  # cmd_teardown github|harness|all|"": "" prints the three plans and deletes nothing (D4)
  local t="${1:-}"
  if [ -z "$t" ]; then
    if [ ! -f "$CONFIG" ]; then say "(no answers file $CONFIG: the plans need it)"; return 0; fi
    load_install
    local x DRY=1
    for x in github harness all; do teardown_read "$x"; teardown_plan "$x"; done
    say ""; say "Nothing deleted."
    return 0
  fi
  load_install
  teardown_read "$t"
  teardown_plan "$t"
  if [ "$DRY" = 1 ]; then say ""; say "Dry run: nothing deleted."; return 0; fi
  teardown_confirm
  teardown_apply "$t"
}

# ------------------------------------------------------------------------------- migrate --cleanup-records
# The 3.3.1 leftovers migrate retires (no compatibility, owner 21 Dec): the dashboards <base>-action and
# <base>-activity (D1 renamed them) and the deployment records harness-results, harness-monitoring and
# harness-dashboard. Here, so every resource delete stays in this file (test_340_parts.py).
teardown_retired() {  # teardown_retired: delete the retired dashboards by exact name and the retired records
  local n id
  for n in $(teardown_retired_names); do
    id="$(az resource list $(S) -g "$RG" --resource-type "$T_DASH" --query "[?name=='$n'].id | [0]" -o tsv 2>/dev/null || true)"
    if [ -n "$id" ]; then az resource delete $(S) --ids "$id" -o none; say "deleted the 3.3.1 dashboard $n"; fi
  done
  teardown_record_delete harness-results harness-monitoring harness-dashboard
}
