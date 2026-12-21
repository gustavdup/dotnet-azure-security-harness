# shellcheck shell=bash
# Commands status, doctor and access (3.4.0, plan 2.3 and 2.12, decision D15). All read only: no
# Azure or GitHub write anywhere in this file. Contract in steps/_registry.sh; functions only.
#
#   status [--snapshot F]  each step installed or not (resumable progress: the next step to run), the
#                          version per part, drift of the harness-owned part, what is the team's, what
#                          is not the harness's, the federated credentials, the dashboard links and the
#                          estate reader's object id. --snapshot F also writes the install's ids,
#                          creation times, DCR, client ids, credentials, exports and GitHub variable
#                          hashes to F (mode 600; lib/snapshot.py; no contact, no variable value).
#   doctor                 tools, sign-in, subscription, providers, and which steps the signed-in account
#                          has the rights for.
#   access snapshot|check  snapshot: the signed-in account's role assignments, kept next to setup.env;
#                          check: every role setup added to its identities (role and scope, OK or
#                          MISSING, core-reader's included), and the person's roles added since the
#                          snapshot with the command for the admin who granted one to remove it.
#                          Setup never removes a role itself.

status_tool() {  # status_tool NAME: one line, status 0 when the tool is there
  if command -v "$1" >/dev/null 2>&1; then printf '   %-8s ok\n' "$1"; return 0; fi
  printf '   %-8s MISSING (harness/docs/SETUP-GUIDE.md 0.4)\n' "$1"; return 1
}

status_signed_in() {  # status 0 when az is there and signed in; says what to do otherwise
  command -v az >/dev/null 2>&1 || { say "Not available: az is not installed."; return 1; }
  az account show -o none >/dev/null 2>&1 || { say "Not signed in to Azure: run az login (in your own terminal), then status again."; return 1; }
}

status_step_state() {  # status_step_state STEP: installed | not installed | unknown (never dies)
  local s="$1" f d st rc
  f="$(fn "$s")"
  if declare -F "step_${f}_installed" >/dev/null; then
    rc=0; ( "step_${f}_installed" ) >/dev/null 2>&1 || rc=$?
    case "$rc" in 0) printf installed ;; 1) printf 'not installed' ;; *) printf unknown ;; esac
    return 0
  fi
  d="$(kv SDEPLOY "$f")"
  [ -n "$d" ] || { printf unknown; return 0; }
  if ! st="$(az deployment group show $(S) -g "$RG" -n "$d" --query properties.provisioningState -o tsv 2>&1)"; then
    case "$st" in *DeploymentNotFound*|*"could not be found"*|*ResourceGroupNotFound*) printf 'not installed' ;; *) printf unknown ;; esac
    return 0
  fi
  if [ "$st" = Succeeded ]; then printf installed; else printf 'not installed (%s)' "$st"; fi
}

status_rows() {  # name<TAB>type<TAB>install<TAB>part<TAB>version<TAB>starter, every resource in the group
  az resource list $(S) -g "$RG" -o tsv \
    --query "[].[name, type, tags.\"harness-install\", tags.\"harness-part\", tags.\"harness-version\", tags.\"harness-starter\"]" 2>/dev/null
}

status_dashboards() {  # the portal links of the installed dashboards (the skill adds them to the guide)
  local gh="$1" est="$2"
  say ""
  say "Dashboards:"
  if [ "$gh" = installed ]; then
    say "   Action needed:             $(dashboard_url "$DASH_ACTION_NEEDED")"
    say "   Harness health:            $(dashboard_url "$DASH_HEALTH")"
    say "   Pull requests and Actions: $(dashboard_url "$DASH_PRS_ACTIONS")"
  else say "   (the GitHub dashboards are not installed: harness/azure/setup.sh github-dashboards)"; fi
  if [ "$est" = installed ]; then say "   Azure and Entra:           $(dashboard_url "$DASH_AZURE_ENTRA")"
  else say "   (Azure and Entra is not installed: harness/azure/setup.sh estate-dashboard)"; fi
}

status_reader() {  # the estate reader identity and its object id (the Global Administrator's card in the guide)
  say ""
  if ! declare -F core_reader_vars >/dev/null; then return 0; fi
  core_reader_vars; core_reader_identity
  if [ -z "$ER_PRINCIPAL" ]; then
    say "Estate reader identity $ER_ID: not installed (optional: harness/azure/setup.sh core-reader)."
    return 0
  fi
  say "Estate reader identity $ER_ID: object id $ER_PRINCIPAL (client id $ER_CLIENT)."
  say "   Entra read (EST-08): a Global Administrator, after elevating access, runs"
  say "   az role assignment create --assignee-object-id $ER_PRINCIPAL --assignee-principal-type ServicePrincipal --role Reader --scope /providers/Microsoft.aadiam"
}

status_credentials() {  # federated credentials of the harness identities (the finish checklist)
  local id
  say ""
  say "Federated credentials (no credential should trust a repo you did not connect):"
  for id in "$ID_NAME" "$(teardown_reader_name)"; do
    az identity federated-credential list $(S) -g "$RG" --identity-name "$id" --query "[].[name, subject]" -o tsv 2>/dev/null \
      | awk -F'\t' -v i="$id" 'NF {printf "   %-28s %s\n", i, $2}' || true
  done
}

cmd_status() {
  [ -z "${1:-}" ] || die "status takes no argument"
  say "Tools:"
  status_tool az || true; status_tool gh || true; status_tool python3 || true
  if ! status_signed_in; then [ -z "$SNAPSHOT" ] || die "no snapshot written"; return 1; fi
  if [ ! -f "$CONFIG" ]; then
    say "No answers file $CONFIG: nothing is set up from this checkout yet."
    say "Next: harness/azure/setup.sh all (or open harness/setup-guide/index.html)"
    [ -z "$SNAPSHOT" ] || die "no snapshot written (no answers file)"
    return 0
  fi
  load_install
  step "Status of install $STEM in $RG (subscription $SUB), harness $HARNESS_VERSION in this checkout"
  local s f state rows next="" done_list="" gh_dash=no est_dash=no
  printf ' %-18s %-7s %s\n' step part state
  for s in $STEPS_ALL; do
    f="$(fn "$s")"
    state="$(status_step_state "$s")"
    case " $STEPS_OPTIONAL " in *" $s "*) [ "$state" = installed ] || state="$state (optional)" ;; esac
    printf ' %-18s %-7s %s\n' "$s" "$(kv SPART "$f")" "$state"
    case "$s" in github-dashboards) gh_dash="$state" ;; estate-dashboard) est_dash="$state" ;; esac
    if [ "$state" = installed ]; then done_list="$done_list $s"; fi
  done
  for s in $(all_steps); do
    case " $done_list " in *" $s "*) continue ;; esac
    next="$s"; break
  done
  say ""
  if [ -n "$next" ]; then say "Progress: done:${done_list:- none}. Next: harness/azure/setup.sh $next ($(kv STITLE "$(fn "$next")"))"
  else say "Progress: every step of 'all' is installed.${done_list:+ Installed:$done_list}"; fi

  rows="$(status_rows)" || rows=""
  say ""
  say "Resources in $RG:"
  printf '%s\n' "$rows" | awk -F'\t' -v stem="$STEM" '
    NF { if ($3 == stem && $4 != "" && $4 != "None") { n[$4]++; if ($5 != "" && $5 != "None") v[$4 " " $5]++; if ($6 != "" && $6 != "None") st[$6]++ }
         else if ($3 == stem) { old++; oldn = oldn " " $1 }
         else if ($3 == "" || $3 == "None") { un++ } else { other++ } }
    END {
      printf "   core (the harness'"'"'s):    %d\n", n["core"]; printf "   github (the harness'"'"'s):  %d\n", n["github"]
      printf "   estate (the team'"'"'s):     %d\n", n["estate"]
      for (k in v) printf "      %s resources at harness %s\n", substr(k, 1, index(k, " ") - 1), substr(k, index(k, " ") + 1)
      for (k in st) printf "      estate starter kit from harness %s: %d\n", k, st[k]
      printf "   not the harness'"'"'s (no harness tag, never touched): %d\n", un
      if (other) printf "   another install'"'"'s tag (never touched): %d\n", other
      if (old) printf "   this install without harness-part (from before 3.4.0: run harness/azure/setup.sh migrate):%s\n", oldn
    }'

  say ""
  say "Drift (harness-owned resources changed outside setup; read only):"
  local DRY=1 OVERWRITE_DRIFT=0 REFUSED=""
  if [ "$(status_step_state github-alerts)" = installed ]; then drift_plan github-alerts rule; fi
  if [ "$(status_step_state github-dashboards)" = installed ]; then drift_plan github-dashboards dashboard; fi
  if [ -n "$REFUSED" ]; then say "   The next upgrade refuses until the drift is kept or set back:$REFUSED"; fi

  status_credentials
  status_dashboards "$gh_dash" "$est_dash"
  status_reader
  if [ -n "$SNAPSHOT" ]; then status_snapshot "$SNAPSHOT"; fi
}

# ------------------------------------------------------------------------------------------- snapshot
status_snapshot() {  # status_snapshot FILE: read only; the raw answers go to a private temp dir, lib/snapshot.py builds FILE
  local out="$1" d r v val n
  d="$(mktemp -d)"; chmod 700 "$d"
  # createdTime comes from the ARM list with $expand (az resource list does not return it).
  az rest --method get --url "https://management.azure.com/subscriptions/$SUB/resourceGroups/$RG/resources?api-version=2021-04-01&\$expand=createdTime,changedTime" \
    -o json > "$d/resources.json" 2>/dev/null || die "snapshot: could not list the resources in $RG (needs Reader)"
  az monitor scheduled-query list $(S) -g "$RG" -o json > "$d/rules.json" 2>/dev/null || printf '[]' > "$d/rules.json"
  az monitor action-group list $(S) -g "$RG" -o json > "$d/actiongroups.json" 2>/dev/null || printf '[]' > "$d/actiongroups.json"
  for n in "$ID_NAME" "$(teardown_reader_name)"; do
    az identity show $(S) -g "$RG" -n "$n" -o json > "$d/identity-$n.json" 2>/dev/null || rm -f "$d/identity-$n.json"
    az identity federated-credential list $(S) -g "$RG" --identity-name "$n" --query "[].[name, subject]" -o tsv > "$d/fics-$n.tsv" 2>/dev/null || true
  done
  az resource show $(S) -g "$RG" -n "$DCR_NAME" --resource-type Microsoft.Insights/dataCollectionRules -o json \
    --query "{id: id, immutableId: properties.immutableId, endpoint: properties.endpoints.logsIngestion}" > "$d/dcr.json" 2>/dev/null || printf '{}' > "$d/dcr.json"
  sub_exports > "$d/sub-exports.tsv" || true
  entra_exports > "$d/entra-exports.tsv" || true
  : > "$d/vars.tsv"
  for r in $(teardown_repos); do
    for v in $GENERIC_VARS $HARNESS_VARS HARNESS_AZURE_SCHEMA; do
      if val="$(var_get "$r" "$v")"; then printf '%s\t%s\t%s\n' "$r" "$v" "$val" >> "$d/vars.tsv"
      else printf '%s\t%s\t\000unset\n' "$r" "$v" >> "$d/vars.tsv"; fi
    done
  done
  python3 -I -c 'import json,sys; json.dump(dict(zip(sys.argv[2::2], sys.argv[3::2])), open(sys.argv[1], "w"))' "$d/meta.json" \
    stem "$STEM" resourceGroup "$RG" subscription "$SUB" harness "$HARNESS_VERSION"
  python3 -I "$HERE/lib/snapshot.py" build "$d" "$out"
  rm -rf "$d"
  say ""
  say "Snapshot written: $out (mode 600; ids, creation times, hashes; no contact and no variable value)"
}

# --------------------------------------------------------------------------------------------- doctor
doctor_roles() {  # doctor_roles WHO: "role<TAB>scope" of the signed-in account (inherited included)
  az role assignment list --all --assignee "$1" --query "[].[roleDefinitionName, scope]" -o tsv 2>/dev/null
}

doctor_me() {  # the signed-in account's object id, else its user name (a service principal or a guest without Graph)
  local me
  me="$(az ad signed-in-user show --query id -o tsv 2>/dev/null || true)"
  [ -n "$me" ] || me="$(az account show --query user.name -o tsv 2>/dev/null || true)"
  printf '%s' "$me"
}

cmd_doctor() {
  [ -z "${1:-}" ] || die "doctor takes no argument"
  local problems=0 sub rg me roles p st
  say "Tools:"
  status_tool az || problems=$((problems + 1))
  status_tool gh || problems=$((problems + 1))
  status_tool python3 || problems=$((problems + 1))
  if command -v az >/dev/null 2>&1; then
    if az bicep version >/dev/null 2>&1; then say "   bicep    ok"; else say "   bicep    MISSING: az bicep install"; problems=$((problems + 1)); fi
  fi
  if command -v gh >/dev/null 2>&1; then
    if gh auth status >/dev/null 2>&1; then say "   gh       signed in"; else say "   gh       NOT signed in: gh auth login (as a repo admin)"; problems=$((problems + 1)); fi
  fi
  say ""
  say "Azure:"
  if ! status_signed_in; then say ""; say "doctor: $((problems + 1)) problem(s); fix them before any step."; return 1; fi
  if [ -f "$CONFIG" ]; then load_config "$CONFIG"; fi
  sub="$(get SUBSCRIPTION_ID)"; sub="${sub:-$(az account show --query id -o tsv 2>/dev/null)}"
  rg="$(get RESOURCE_GROUP)"
  put SUBSCRIPTION_ID "$sub"
  if ! st="$(az account show --subscription "$sub" --query tenantId -o tsv 2>/dev/null)"; then
    say "   subscription $sub: NOT visible to the signed-in account (az login to its tenant)"; problems=$((problems + 1))
  else
    say "   subscription $sub: visible (tenant $st)$( [ -f "$CONFIG" ] || echo ', the current az subscription: no answers file yet')"
    if [ -n "$(get TENANT_ID)" ] && [ "$(lc "$(get TENANT_ID)")" != "$(lc "$st")" ]; then
      say "   TENANT_ID in $CONFIG is $(get TENANT_ID): signed in to another tenant?"; problems=$((problems + 1)); fi
  fi
  say ""
  say "Resource providers:"
  for p in Microsoft.Insights Microsoft.OperationalInsights Microsoft.ManagedIdentity Microsoft.Logic Microsoft.Dashboard Microsoft.AlertsManagement; do
    st="$(az provider show --subscription "$sub" --namespace "$p" --query registrationState -o tsv 2>/dev/null || true)"
    if [ "$st" = Registered ]; then printf '   %-32s registered\n' "$p"
    else printf '   %-32s %s: the step that needs it registers it (needs a subscription right), or: az provider register --namespace %s\n' "$p" "${st:-unknown}" "$p"; fi
  done
  say ""
  me="$(doctor_me)"
  roles="$(doctor_roles "$me")" || roles=""
  say "Rights of the signed-in account (Entra roles such as Security Administrator cannot be read here):"
  printf '%s\n' "$roles" | awk -F'\t' 'NF {printf "   %-34s %s\n", $1, $2}'
  [ -n "$roles" ] || say "   (no role assignment found, or they could not be read)"
  say ""
  say "Steps this account can run (resource group ${rg:-not chosen yet}):"
  printf '%s\n' "$roles" | DOC="$HERE/setup-questions.json" SUBID="$sub" RGN="$rg" ESC="$(get ESCALATION)" python3 -I -c '
import json, os, sys
E = os.environ
sub = "/subscriptions/" + E["SUBID"].lower()
rg = (sub + "/resourcegroups/" + E["RGN"].lower()) if E["RGN"] else None
held = [l.split("\t") for l in sys.stdin.read().splitlines() if "\t" in l]
def has(roles, scope):
    for role, s in held:
        s = s.lower().rstrip("/")
        if role in roles and (s in ("", "/") or s == sub or (scope == "rg" and rg and (s == rg))):
            return True
    return False
owner_sub = has({"Owner"}, "sub")
owner_rg = owner_sub or has({"Owner"}, "rg")
contrib_rg = owner_rg or has({"Contributor"}, "rg") or has({"Contributor"}, "sub")
mon_sub = owner_sub or has({"Contributor", "Monitoring Contributor"}, "sub")
reader_sub = owner_sub or has({"Contributor", "Reader", "Monitoring Reader", "Monitoring Contributor"}, "sub")
need = {
    "core": (owner_rg, "Owner on the resource group (role on the DCR); Contributor on the subscription for a new group"),
    "notify": (owner_sub if E["ESC"] == "yes" else contrib_rg, "Owner on the subscription (ESCALATION=yes)" if E["ESC"] == "yes" else "Contributor on the resource group"),
    "estate-logs": (mon_sub, "Monitoring Contributor or Owner on the subscription; Security Administrator in Entra for the Entra export (not checked)"),
    "github-alerts": (contrib_rg, "Contributor on the resource group"),
    "github-dashboards": (contrib_rg, "Contributor on the resource group (Microsoft.Dashboard registered)"),
    "estate-alerts": (contrib_rg and reader_sub, "Contributor on the resource group and Reader on the subscription"),
    "estate-dashboard": (contrib_rg, "Contributor on the resource group"),
    "estate-vpn": (contrib_rg, "Contributor on the resource group"),
    "core-reader": (owner_sub, "Owner on the subscription (role assignments); a Global Administrator once for the Entra read"),
}
doc = json.load(open(E["DOC"]))
for s in doc["steps"]:
    if s["kind"] != "step":
        continue
    ok, text = need.get(s["id"], (None, "; ".join(r if isinstance(r, str) else r.get("role", "") for r in s.get("roles", []))))
    verdict = "OK" if ok else ("CHECK" if ok is None else "MISSING")
    print("   %-18s %-8s needs: %s" % (s["id"], verdict, text))
'
  say ""
  if [ "$problems" = 0 ]; then say "doctor: no problem found. For a step marked MISSING, ask an admin for that role on that scope (temporary)."
  else say "doctor: $problems problem(s) above; fix them before any step."; return 1; fi
}

# --------------------------------------------------------------------------------------------- access
access_file() {  # the snapshot file, next to setup.env (gitignored: access-*.json)
  local sub; sub="$(get SUBSCRIPTION_ID)"
  printf '%s/access-%s.json' "$(cd "$(dirname "$CONFIG")" && pwd)" "${sub:-$(az account show --query id -o tsv 2>/dev/null)}"
}

access_identity_roles() {  # every role setup added to its own identities: "who<TAB>principal<TAB>role<TAB>scope"
  local pid
  pid="$(az identity show $(S) -g "$RG" -n "$ID_NAME" --query principalId -o tsv 2>/dev/null || true)"
  results_outputs
  [ -z "$pid" ] || [ -z "$DCR_RESOURCE_ID" ] || printf '%s\t%s\t%s\t%s\n' "$ID_NAME" "$pid" "Monitoring Metrics Publisher" "$DCR_RESOURCE_ID"
  if [ "$(get ESCALATION)" = yes ]; then
    pid="$(az resource show $(S) -g "$RG" -n "$(get LOGIC_ESCALATION_NAME)" --resource-type Microsoft.Logic/workflows --query identity.principalId -o tsv 2>/dev/null || true)"
    if [ -n "$pid" ]; then
      printf '%s\t%s\t%s\t%s\n' "$(get LOGIC_ESCALATION_NAME)" "$pid" "Monitoring Reader" "/subscriptions/$SUB"
      [ -z "$DCR_RESOURCE_ID" ] || printf '%s\t%s\t%s\t%s\n' "$(get LOGIC_ESCALATION_NAME)" "$pid" "Monitoring Metrics Publisher" "$DCR_RESOURCE_ID"
    fi
  fi
  if declare -F step_core_reader_access >/dev/null; then
    core_reader_vars; core_reader_identity
    if [ -n "$ER_PRINCIPAL" ]; then
      step_core_reader_access | awk -F'\t' -v i="$ER_ID" -v p="$ER_PRINCIPAL" 'NF {print i "\t" p "\t" $1 "\t" $2}'
    fi
  fi
}

cmd_access() {  # cmd_access snapshot|check
  local what="$1" f me now
  if [ -f "$CONFIG" ]; then load_install; fi
  f="$(access_file)"
  me="$(doctor_me)"
  [ -n "$me" ] || die "could not tell who is signed in (az account show)"
  if ! now="$(doctor_roles "$me")"; then die "could not read the role assignments of the signed-in account"; fi
  if [ "$what" = snapshot ]; then
    printf '%s\n' "$now" | python3 -I -c '
import json, os, sys
from datetime import datetime, timezone
rows = sorted({tuple(l.split("\t")[:2]) for l in sys.stdin.read().splitlines() if "\t" in l})
os.umask(0o077)
json.dump({"taken": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "assignee": sys.argv[2],
           "assignments": [list(r) for r in rows]}, open(sys.argv[1], "w"), indent=1)' "$f" "$me"
    say "Access snapshot: $(printf '%s\n' "$now" | grep -c .) role assignment(s) of the signed-in account, written to $f."
    say "After setup: harness/azure/setup.sh access check"
    return 0
  fi
  step "Access check"
  if [ -f "$CONFIG" ]; then
    say " Roles setup added to its identities (role, scope, state):"
    local who pid role scope have n=0
    while IFS=$'\t' read -r who pid role scope; do
      [ -n "$who" ] || continue
      n=$((n + 1))
      if ! have="$(az role assignment list --assignee "$pid" --scope "$scope" --query "[].roleDefinitionName" -o tsv 2>/dev/null)"; then
        printf '   %-30s %-30s %s\n      %s\n' "$who" "$role" "UNREADABLE (WARN: no right to read that scope)" "$scope"
      elif printf '%s\n' "$have" | grep -Fxq "$role"; then printf '   %-30s %-30s OK\n      %s\n' "$who" "$role" "$scope"
      elif [ "$scope" = /providers/Microsoft.aadiam ]; then printf '   %-30s %-30s %s\n      %s\n' "$who" "$role" "WARN: not granted (a Global Administrator's task; EST-08's Entra half reports NOT_CONFIGURED)" "$scope"
      else printf '   %-30s %-30s MISSING (run the step again; assignments can take minutes to show)\n      %s\n' "$who" "$role" "$scope"; fi
    done < <(access_identity_roles)
    [ "$n" != 0 ] || say "   (none yet: no harness identity is installed)"
  fi
  say " Your own role assignments since the snapshot:"
  if [ ! -f "$f" ]; then
    say "   no snapshot ($f): run harness/azure/setup.sh access snapshot before setup. Now:"
    printf '%s\n' "$now" | awk -F'\t' 'NF {printf "   %-34s %s\n", $1, $2}'
    return 0
  fi
  printf '%s\n' "$now" | python3 -I -c '
import json, sys
snap = json.load(open(sys.argv[1]))
me = sys.argv[2]
before = {tuple(r) for r in snap.get("assignments", [])}
now = {tuple(l.split("\t")[:2]) for l in sys.stdin.read().splitlines() if "\t" in l}
added, removed = sorted(now - before), sorted(before - now)
for role, scope in added:
    print("   ADDED    %-30s %s" % (role, scope))
    print("      temporary? the admin who granted it removes it: az role assignment delete --assignee %s --role \"%s\" --scope \"%s\"" % (me, role, scope))
for role, scope in removed:
    print("   REMOVED  %-30s %s" % (role, scope))
if not added and not removed:
    print("   none added or removed since the snapshot of %s: nothing to remove" % snap.get("taken", "?"))
' "$f" "$me"
  say " Setup never removes a role itself. A Global Administrator who elevated access lowers it again (Entra admin center,"
  say " Properties, Access management for Azure resources: No)."
}
