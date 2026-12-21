# shellcheck shell=bash
# Sourced by harness/azure/setup.sh (3.4.0). Names: install stem, resource names, rule names, dashboard names, tags.
# Moved from setup.sh byte for byte unless a comment says otherwise; no code runs at source time
# except plain assignments.

# ------------------------------------------------------------------------------------- names
# One input, the resource group; every other name is derived from it (harness/docs/SETUP-GUIDE.md
# 2.1): stem = the group name in lower case without a leading rg-, other characters turned into -,
# with harness- in front when it has no "harness". <type>-<stem>-<purpose> with the Cloud Adoption
# Framework abbreviation as <type>. A stem longer than 26 characters (the Logic App limit is 43) is
# cut and gets 4 characters of a hash of the subscription and group.
#
# Existing installs keep their names: a name in setup.env is always used, and a name setup.env does
# not have yet is taken from the resource group when the name an install from before 3.2.0 used is
# there (law-harness, dcr-harness-results, id-harness-github, ag-harness-*, la-harness-*,
# harness-* rules). Those resources are updated in place (display names, short names, tags); none is
# recreated. --adopt does the same and writes the names to setup.env without deploying.
# 3.3.1 (AZ-5): only those exact names. A workspace or identity of another name is never taken
# because it is the only one in the group: it may be the app's own (a deploy identity).
install_stem() {  # install_stem SUBSCRIPTION RESOURCE_GROUP
  python3 -I - "$1" "$2" <<'PY'
import hashlib, re, sys
sub, rg = sys.argv[1], sys.argv[2]
s = rg.lower()
s = s[3:] if s.startswith("rg-") else s
s = re.sub(r"-{2,}", "-", re.sub(r"[^a-z0-9-]", "-", s)).strip("-")
if "harness" not in s:
    s = ("harness-" + s).strip("-")
if len(s) > 26:
    s = s[:21].rstrip("-") + "-" + hashlib.sha256(f"{sub}/{rg}".lower().encode()).hexdigest()[:4]
print(s)
PY
}

LEGACY_RULES="harness-w1-priv-role-added harness-w2-sp-credential-added harness-w3-app-change-outside-pipeline
harness-w4-diagnostic-settings-changed harness-n4-new-user-or-guest harness-n8-app-or-consent harness-n5-role-assignment
harness-n6-key-vault-access harness-escalate-to-backup harness-w6-kev-page harness-watch-missed harness-nightly-missed
harness-verdict-failed-main harness-alert-open harness-overdue harness-overdue-kev harness-gate-result-missing
harness-w4b-audit-logs-silent harness-w4c-activity-log-silent harness-escalation-run-failed
harness-teams-run-failed harness-collector-missed"
T_WS=Microsoft.OperationalInsights/workspaces; T_ID=Microsoft.ManagedIdentity/userAssignedIdentities
T_DCR=Microsoft.Insights/dataCollectionRules; T_AG=Microsoft.Insights/actionGroups; T_LA=Microsoft.Logic/workflows
T_RULE=Microsoft.Insights/scheduledQueryRules

rg_resources() {  # "name<TAB>type<TAB>id" per resource in $RG; fails when it cannot be read (or no group)
  az resource list $(S) -g "$RG" --query "[].[name, type, id]" -o tsv 2>/dev/null
}
rg_has() {  # rg_has NAME TYPE
  printf '%s\n' "$RG_RESOURCES" | awk -F'\t' -v n="$(lc "$1")" -v t="$(lc "$2")" 'tolower($1) == n && tolower($2) == t {f = 1} END {exit !f}'
}

pick_name() {  # pick_name KEY TYPE DERIVED LEGACY: setup.env, else the old name when it exists, else derived
  local key="$1" type="$2" derived="$3" legacy="$4" cur
  cur="$(get "$key")"
  if [ -n "$cur" ]; then NAME_SRC="$NAME_SRC $key=setup.env"; return; fi
  if [ -n "$legacy" ] && rg_has "$legacy" "$type"; then
    put "$key" "$legacy"; NAME_SRC="$NAME_SRC $key=kept"; ADOPTED="$ADOPTED $legacy"; return
  fi
  put "$key" "$derived"; NAME_SRC="$NAME_SRC $key=new"
}

resolve_names() {  # sets the name keys that setup.env does not have; never changes one it has
  STEM="$(install_stem "$SUB" "$RG")"
  ADOPTED=""; NAME_SRC=""; NAME_PROBLEMS=""
  RG_EXISTS="$(az group show $(S) -n "$RG" --query name -o tsv 2>/dev/null || true)"
  if ! RG_RESOURCES="$(rg_resources)"; then
    RG_RESOURCES=""
    # Fail closed: an existing group whose resources cannot be listed might hold an older install,
    # and derived names would create a second DCR, action groups and rules next to it.
    if [ -n "$RG_EXISTS" ]; then
      NAME_PROBLEMS="$NAME_PROBLEMS
   Could not list the resources in $RG (az resource list failed), so it is unknown whether an install
   from before 3.2.0 (or an earlier run's rules) is there. Needs Reader on the group (Owner, which the deploy needs, includes it)."
      WS="$(get WORKSPACE_NAME)"; ID_NAME="$(get IDENTITY_NAME)"; DCR_NAME="$(get DCR_NAME)"; dashboard_names
      WS_ID="/subscriptions/$SUB/resourceGroups/$RG/providers/Microsoft.OperationalInsights/workspaces/$WS"
      LA_ESC="$(get LOGIC_ESCALATION_NAME)"; TAGS_CLI="workload=security-harness harness-install=$STEM managed-by=harness-setup"
      return
    fi
  fi
  local r
  if [ "$(get WORKSPACE_MODE)" != existing ]; then pick_name WORKSPACE_NAME "$T_WS" "log-$STEM" law-harness; fi
  pick_name IDENTITY_NAME "$T_ID" "id-$STEM-github" id-harness-github
  pick_name DCR_NAME "$T_DCR" "dcr-$STEM-results" dcr-harness-results
  pick_name AG_PAGE_NAME "$T_AG" "ag-$STEM-page" ag-harness-page
  pick_name AG_BACKUP_NAME "$T_AG" "ag-$STEM-page-backup" ag-harness-page-backup
  pick_name AG_NOTIFY_NAME "$T_AG" "ag-$STEM-notify" ag-harness-notify
  pick_name LOGIC_TEAMS_NAME "$T_LA" "logic-$STEM-teams" la-harness-teams
  pick_name LOGIC_ESCALATION_NAME "$T_LA" "logic-$STEM-escalation" la-harness-escalation
  if [ -z "$(get RULE_NAMES)" ]; then
    local style=caf
    for r in $LEGACY_RULES; do rg_has "$r" "$T_RULE" && { style=legacy; break; }; done
    put RULE_NAMES "$style"
    [ "$style" = legacy ] && { NAME_SRC="$NAME_SRC RULE_NAMES=kept"; ADOPTED="$ADOPTED harness-*-rules"; } || NAME_SRC="$NAME_SRC RULE_NAMES=new"
  fi
  put_default DASHBOARD_NAME security-harness; NAME_SRC="$NAME_SRC DASHBOARD_NAME=fixed"
  case "$(get RULE_NAMES)" in legacy|caf) ;; *) die "RULE_NAMES must be legacy or caf" ;; esac
  WS="$(get WORKSPACE_NAME)"; ID_NAME="$(get IDENTITY_NAME)"
  WS_ID="/subscriptions/$SUB/resourceGroups/$RG/providers/Microsoft.OperationalInsights/workspaces/$WS"
  DCR_NAME="$(get DCR_NAME)"; dashboard_names
  LA_ESC="$(get LOGIC_ESCALATION_NAME)"
  TAGS_CLI="workload=security-harness harness-install=$STEM managed-by=harness-setup"
  validate_keys
}

src_of() { printf '%s\n' $NAME_SRC | awk -F= -v k="$1" '$1 == k {print $2; exit}'; }

rule_name() {  # rule_name LEGACY CAF-SUFFIX: the name of that rule in this install
  if [ "$(get RULE_NAMES)" = legacy ]; then printf '%s' "$1"; else printf 'alert-%s-%s' "$STEM" "$2"; fi
}

print_names() {
  say " Names (resource group $RG, stem $STEM; kept: an existing install's name, new: created by this run):"
  local k label
  for k in WORKSPACE_NAME IDENTITY_NAME DCR_NAME AG_PAGE_NAME AG_BACKUP_NAME AG_NOTIFY_NAME LOGIC_TEAMS_NAME LOGIC_ESCALATION_NAME DASHBOARD_NAME; do
    case "$k" in WORKSPACE_NAME) label=workspace ;; IDENTITY_NAME) label=identity ;; DCR_NAME) label="data collection rule" ;;
      AG_PAGE_NAME) label="action group, page" ;; AG_BACKUP_NAME) label="action group, backup" ;; AG_NOTIFY_NAME) label="action group, notify" ;;
      LOGIC_TEAMS_NAME) label="Logic App, Teams" ;; LOGIC_ESCALATION_NAME) label="Logic App, escalation" ;; DASHBOARD_NAME) label=dashboards ;; esac
    if [ "$k" = DASHBOARD_NAME ]; then printf '    %-24s %-44s %s\n' "$label" "$DASH_ACTION_NEEDED, -health, -prs-actions, -azure-entra" "$(src_of "$k")"
    else printf '    %-24s %-44s %s\n' "$label" "$(get "$k")" "$(src_of "$k")"; fi
  done
  printf '    %-24s %-44s %s\n' "alert rules" "$( [ "$(get RULE_NAMES)" = legacy ] && echo 'harness-w1-priv-role-added, ...' || echo "alert-$STEM-w1-privileged-role-added, ...")" "$(src_of RULE_NAMES)"
  printf '    %-24s %s\n' "tags" "$TAGS_CLI"
  if [ -n "${ADOPTED// /}" ]; then
    say "    Existing install: names kept, saved to $CONFIG. Display names, short names, titles and tags change"
    say "    in place; nothing is recreated."
  fi
}

# ------------------------------------------------------------------------------------- derived
derive() {
  SUB="$(get SUBSCRIPTION_ID)"; RG="$(get RESOURCE_GROUP)"; LOC="$(get LOCATION)"
  put_default GITHUB_ENVIRONMENT harness-main
  REPO="$(get GITHUB_REPO)"; ENVN="$(get GITHUB_ENVIRONMENT)"
  resolve_names
  # The full run and --adopt show unclear names in their plan and stop there; every other path stops now.
  [ -z "$NAME_PROBLEMS" ] || [ "${NAMES_IN_PLAN:-0}" = 1 ] || die "names of the existing install are not clear:$NAME_PROBLEMS"
  # Export names from setup.env; without one (teardown, answers from before 3.1.3) the old fixed
  # names. resolve_exports picks the per-install default for a new install.
  ACT_NAME="$(get ACTIVITY_LOG_SETTING)"; ACT_NAME="${ACT_NAME:-harness-activity-log}"
  ENTRA_NAME="$(get ENTRA_SETTING)"; ENTRA_NAME="${ENTRA_NAME:-harness-entra}"
  entra_url
}

register_dashboard_provider() {  # Azure Monitor dashboards with Grafana are Microsoft.Dashboard/dashboards resources
  # 3.4.0 (group V): only when not registered yet. Registering needs a subscription right that Owner on
  # the resource group alone does not have, so an install with the provider already registered never asks.
  register_provider Microsoft.Dashboard
}
register_provider() {  # register_provider NAMESPACE: register it only when it is not registered yet
  local state; state="$(az provider show $(S) --namespace "$1" --query registrationState -o tsv 2>/dev/null || true)"
  [ "$state" = Registered ] && return 0
  az provider register $(S) --namespace "$1" --wait -o none
}

# Four dashboards (3.4.0, decision D1), each named by what it shows: <DASHBOARD_NAME>-<suffix>, the
# suffixes from setup-questions.json "dashboards". DASHBOARD_NAME is 2 to 16 characters, so every
# name fits Azure's 30. The old <name>-action and <name>-activity (3.3.1) go on upgrade.
dashboard_names() {
  local base; base="$(get DASHBOARD_NAME)"
  DASH_ACTION_NEEDED="${base:+$base-${DASH_SUFFIX_ACTION_NEEDED:-action-needed}}"
  DASH_HEALTH="${base:+$base-${DASH_SUFFIX_HEALTH:-health}}"
  DASH_PRS_ACTIONS="${base:+$base-${DASH_SUFFIX_PRS_ACTIONS:-prs-actions}}"
  DASH_AZURE_ENTRA="${base:+$base-${DASH_SUFFIX_AZURE_ENTRA:-azure-entra}}"
  if [ "${#DASH_ACTION_NEEDED}" -gt 30 ] || [ "${#DASH_PRS_ACTIONS}" -gt 30 ] || [ "${#DASH_AZURE_ENTRA}" -gt 30 ]; then
    die "DASHBOARD_NAME '$base' is too long: the derived dashboard $DASH_ACTION_NEEDED is over 30 characters (use 16 or fewer)"
  fi
}

dashboard_url() {  # dashboard_url [NAME]: the portal URL of one dashboard (default: Action needed)
  printf 'https://portal.azure.com/#@%s/resource/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Dashboard/dashboards/%s' \
    "$(get TENANT_ID)" "$SUB" "$RG" "${1:-$DASH_ACTION_NEEDED}"
}
dashboard_urls() {
  say "   Action needed:             $(dashboard_url "$DASH_ACTION_NEEDED")"
  say "   Harness health:            $(dashboard_url "$DASH_HEALTH")"
  say "   Pull requests and Actions: $(dashboard_url "$DASH_PRS_ACTIONS")"
}


# ------------------------------------------------------------------------------------- tags (3.4.0)
# Every resource carries its part (plan 2.5): core and github are the harness's (managed-by
# harness-setup, harness-version = the release that last deployed it); estate is the team's
# (managed-by team, harness-starter = the release that created it, never updated).
tags_cli() {  # tags_cli PART: "key=value ..." for az --tags
  local part="$1" managed=harness-setup stamp
  case "$part" in
    core|github) stamp="harness-version=$HARNESS_VERSION" ;;
    estate) managed=team; stamp="harness-starter=$HARNESS_VERSION" ;;
    *) die "tags_cli: unknown part '$part' (core, github or estate)" ;;
  esac
  [ -n "${STEM:-}" ] || die "tags_cli: no install stem yet (derive first)"
  printf 'workload=security-harness harness-install=%s harness-part=%s managed-by=%s %s' "$STEM" "$part" "$managed" "$stamp"
}
# Group V (binding): tags are set INSIDE the Bicep deployments (pass tags_json PART as the template's
# tags parameter), never with a separate az tag update / Tags API call: a tags write also logs the
# resource's own write and pages W-4. migrate therefore redeploys with the tags, it does not tag.
tags_json() {  # tags_json PART: the same as a JSON object, for a Bicep tags parameter
  # Never put a function that can die inside $(...) used as an argument: its die only ends the subshell.
  local t; t="$(tags_cli "$1")" || exit 1
  # shellcheck disable=SC2086
  python3 -I -c 'import json,sys; print(json.dumps(dict(a.split("=", 1) for a in sys.argv[1:]), sort_keys=True))' $t
}
