#!/usr/bin/env bash
# Security harness: Azure setup in one go (harness/docs/SETUP-GUIDE.md part 2 to 4, stages A to E).
#
#   harness/azure/setup.sh                      ask, show the plan, then apply (after a "yes")
#   harness/azure/setup.sh --dry-run            ask, show the plan, change nothing
#   harness/azure/setup.sh --config F --yes     no questions: answers from F (a pipeline, a re-run)
#   harness/azure/setup.sh --teardown           remove what this script created (asks first)
#   harness/azure/setup.sh --only dashboard     deploy only the Grafana dashboard (with --config F --yes:
#                                               no questions); changes no rule, action group or GitHub setting
#
# Answers are saved to harness/azure/setup.env (gitignored; copy setup.env.example to start
# from a file). A re-run offers them as defaults. Phone numbers and e-mail addresses stay in that
# file and in a temporary parameters file that is deleted on exit; they are never printed in full.
# The Teams webhook URL is never saved: it is read from TEAMS_WEBHOOK_URL or asked for (hidden).
#
# Every Azure command names the subscription (--subscription). The one exception is the Entra
# diagnostic setting, a tenant-level resource set with az rest (no subscription involved).
# Idempotent: running it again changes only what differs.
#
# Needs: az (2.60+) with Bicep (az bicep install), gh signed in as a repo admin, python3.12 (repo-baseline), bash.
# Roles for the person running it: Owner on the subscription (role assignments at subscription
# scope for the escalation Logic App, the Activity Log export, and on the DCR), plus Security
# Administrator or Global Administrator in Entra ID for the Entra export (stage B2).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
CONFIG="$HERE/setup.env"
YES=0; DRY=0; TEARDOWN=0; KEEP_GITHUB=0; ONLY=""

usage() { sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
while [ $# -gt 0 ]; do
  case "$1" in
    --config) CONFIG="$2"; shift 2 ;;
    --yes|-y) YES=1; shift ;;
    --dry-run) DRY=1; shift ;;
    --teardown) TEARDOWN=1; shift ;;
    --keep-github) KEEP_GITHUB=1; shift ;;
    --only) ONLY="$2"; shift 2; [ "$ONLY" = dashboard ] || { echo "--only takes: dashboard" >&2; exit 2; } ;;
    -h|--help) usage 0 ;;
    *) echo "unknown option: $1" >&2; usage 2 ;;
  esac
done

say()  { printf '%s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
for t in az gh python3; do command -v "$t" >/dev/null 2>&1 || die "$t is not installed (see harness/docs/SETUP-GUIDE.md 0.4)"; done

# ------------------------------------------------------------------------------------- answers
KEYS="SUBSCRIPTION_ID TENANT_ID LOCATION RESOURCE_GROUP WORKSPACE_MODE WORKSPACE_NAME WORKSPACE_ID RETENTION_DAYS
FREQUENCY_MINUTES EMAILS PAGE_SMS PAGE_VOICE BACKUP_SMS BACKUP_VOICE USE_TEAMS PIPELINE_CALLER_IDS GITHUB_REPO
GITHUB_ENVIRONMENT IDENTITY_NAME ACTIVITY_LOG_EXPORT ENTRA_EXPORT ENTRA_SIGNIN_LOGS ESCALATION ESCALATION_WAIT_MINUTES
MISSED_RUN_RULES"

get() { eval "printf '%s' \"\${CFG_$1:-}\""; }
put() { eval "CFG_$1=\$2"; }

load_config() {  # KEY='value' lines; never executed as shell code
  [ -f "$1" ] || return 0
  local line k v
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue ;; esac
    k="${line%%=*}"; v="${line#*=}"
    case " $(echo $KEYS) " in *" $k "*) ;; *) continue ;; esac
    v="${v#\'}"; v="${v%\'}"; v="${v#\"}"; v="${v%\"}"
    put "$k" "$v"
  done < "$1"
}

save_config() {
  local k
  umask 077
  { echo "# harness/azure/setup.sh answers. Gitignored: holds e-mail addresses and phone numbers."
    for k in $KEYS; do printf "%s='%s'\n" "$k" "$(get "$k" | sed "s/'//g")"; done; } > "$CONFIG"
}

TTY=/dev/tty
ask() {  # ask KEY "question" default [validator-regex] [help]
  local key="$1" q="$2" def cur ans re="${4:-}"
  cur="$(get "$key")"; def="${cur:-$3}"
  if [ "$YES" = 1 ]; then put "$key" "$def"; return; fi
  [ -n "${5:-}" ] && printf '   %s\n' "$5" > "$TTY"
  while :; do
    printf '%s [%s]: ' "$q" "$def" > "$TTY"
    IFS= read -r ans < "$TTY" || die "no answer (end of input); use --config FILE --yes to run without a terminal"
    [ -z "$ans" ] && ans="$def"
    [ "$ans" = "-" ] && ans=""
    if [ -n "$re" ] && ! printf '%s\n' "$ans" | grep -Eq "$re"; then printf '   not valid, try again\n' > "$TTY"; continue; fi
    put "$key" "$ans"; return
  done
}
yesno='^(yes|no)$'
mask() { printf '%s' "$1" | sed -E 's/[0-9]{4}(,|$)/****\1/g; s/[^ ,@]+@/***@/g'; }

S() { printf -- '--subscription %s' "$(get SUBSCRIPTION_ID)"; }

collect() {
  load_config "$CONFIG"
  if [ "$YES" = 1 ] && [ ! -f "$CONFIG" ]; then die "--yes needs answers: $CONFIG not found (copy setup.env.example)"; fi
  if [ "$YES" = 0 ]; then
    say "Answers are saved to $CONFIG. Press Enter to keep the value in brackets, '-' for empty."
    say "Subscriptions you can use:"
    az account list --query "[?state=='Enabled'].{name:name, id:id}" -o tsv | sed 's/^/   /' > "$TTY"
  fi
  ask SUBSCRIPTION_ID "Subscription id" "$(az account show --query id -o tsv 2>/dev/null)" '^[0-9a-f-]{36}$'
  put TENANT_ID "$(az account show --subscription "$(get SUBSCRIPTION_ID)" --query tenantId -o tsv)"
  ask WORKSPACE_MODE "Log Analytics workspace: new or existing" "new" '^(new|existing)$'
  if [ "$(get WORKSPACE_MODE)" = existing ]; then
    ask WORKSPACE_ID "Existing workspace resource id" "" '^/subscriptions/.+/resourceGroups/.+/providers/Microsoft.OperationalInsights/workspaces/.+$'
    local wid; wid="$(get WORKSPACE_ID)"
    put RESOURCE_GROUP "$(printf '%s' "$wid" | awk -F/ '{print $5}')"
    put WORKSPACE_NAME "${wid##*/}"
    put LOCATION "$(az monitor log-analytics workspace show $(S) --ids "$wid" --query location -o tsv)"
  else
    ask LOCATION "Region (all resources)" "southafricanorth" '^[a-z0-9]+$'
    ask RESOURCE_GROUP "Resource group (created if missing)" "rg-harness" '^[-A-Za-z0-9_.()]{1,90}$'
    ask WORKSPACE_NAME "Workspace name" "law-harness" '^[A-Za-z0-9][-A-Za-z0-9]{2,62}$'
  fi
  ask RETENTION_DAYS "Days to keep harness rows (30 included in the price)" "30" '^([3-9][0-9]|[1-6][0-9]{2}|7[0-2][0-9]|730)$'
  ask FREQUENCY_MINUTES "Alert rule frequency in minutes: 5 (about USD 16 a month for 12 rules), 10, or 15 (about USD 6)" "15" '^(5|10|15)$' \
      "Each rule costs about USD 1.50/month at 5 minutes, USD 0.50 at 15. 15 means an alert can arrive up to 15 minutes later."
  ask EMAILS "Alert e-mail addresses, comma separated (all three action groups)" "" '^$|^[^ ,@]+@[^ ,@]+(,[^ ,@]+@[^ ,@]+)*$'
  ask PAGE_SMS "On-call SMS numbers, countrycode:number, comma separated (e.g. 27:XXXXXXXXX for 0XX XXX XXXX)" "" '^$|^[0-9]{1,3}:[0-9]{6,14}(,[0-9]{1,3}:[0-9]{6,14})*$' \
      "Number without the leading 0. Azure sends an SMS at most once every 5 minutes per number."
  ask PAGE_VOICE "On-call voice numbers (same format)" "$(get PAGE_SMS)" '^$|^[0-9]{1,3}:[0-9]{6,14}(,[0-9]{1,3}:[0-9]{6,14})*$'
  ask BACKUP_SMS "Backup SMS numbers (paged by the escalation only)" "" '^$|^[0-9]{1,3}:[0-9]{6,14}(,[0-9]{1,3}:[0-9]{6,14})*$'
  ask BACKUP_VOICE "Backup voice numbers" "$(get BACKUP_SMS)" '^$|^[0-9]{1,3}:[0-9]{6,14}(,[0-9]{1,3}:[0-9]{6,14})*$'
  ask USE_TEAMS "Post alerts to Teams through a Logic App (needs a Teams Workflows webhook URL)" "no" "$yesno"
  ask PIPELINE_CALLER_IDS "Deploy pipeline identities for W-3 (object or app ids, comma separated)" "" '^$|^[-0-9a-fA-F,]+$' \
      "Deploys by any other identity page (W-3). Empty: every App Service deploy pages. See harness/azure/alerts/README.md."
  ask GITHUB_REPO "GitHub repository (owner/name)" "$(gh repo view --json nameWithOwner -q .nameWithOwner 2>/dev/null || true)" '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'
  ask GITHUB_ENVIRONMENT "GitHub environment for the Azure login (main only)" "harness-main" '^[A-Za-z0-9_.-]+$'
  ask IDENTITY_NAME "Managed identity GitHub Actions logs in as" "id-harness-github" '^[A-Za-z0-9][-A-Za-z0-9_]{2,127}$'
  ask ACTIVITY_LOG_EXPORT "Export the subscription Activity Log to the workspace" "yes" "$yesno"
  ask ENTRA_EXPORT "Export Entra audit logs (needs Security Administrator or Global Administrator)" "yes" "$yesno" \
      "AuditLogs export works on Entra ID Free. Without it, rules W-1, W-2, N-4 and N-8 are not created."
  if [ "$(get ENTRA_EXPORT)" = yes ]; then
    ask ENTRA_SIGNIN_LOGS "Also export SignInLogs (needs Entra ID P1 or P2, more ingestion cost)" "no" "$yesno"
  else put ENTRA_SIGNIN_LOGS no; fi
  ask ESCALATION "Deploy the escalation Logic App (page the backup when nobody acknowledges)" "no" "$yesno"
  [ "$(get ESCALATION)" = yes ] && ask ESCALATION_WAIT_MINUTES "Minutes to wait for an acknowledgement" "15" '^([5-9]|[1-5][0-9]|60)$'
  ask MISSED_RUN_RULES "Turn on the missed-run rules now (they fire once until GitHub sends its first rows)" "yes" "$yesno"
  [ -n "$(get ESCALATION_WAIT_MINUTES)" ] || put ESCALATION_WAIT_MINUTES 15
  if [ "$(get USE_TEAMS)" = yes ] && [ -z "${TEAMS_WEBHOOK_URL:-}" ]; then
    [ "$YES" = 1 ] && die "USE_TEAMS=yes needs TEAMS_WEBHOOK_URL in the environment with --yes"
    printf 'Teams Workflows webhook URL (hidden, not saved): ' > "$TTY"; IFS= read -rs TEAMS_WEBHOOK_URL < "$TTY"; echo > "$TTY"
  fi
  TEAMS_WEBHOOK_URL="${TEAMS_WEBHOOK_URL:-}"
  [ "$(get USE_TEAMS)" = yes ] && [ -z "$TEAMS_WEBHOOK_URL" ] && die "USE_TEAMS=yes but no webhook URL: an empty URL would silently skip the Teams Logic App"
  [ "$DRY" = 1 ] || save_config
}

# ------------------------------------------------------------------------------------- derived
derive() {
  SUB="$(get SUBSCRIPTION_ID)"; RG="$(get RESOURCE_GROUP)"; LOC="$(get LOCATION)"; WS="$(get WORKSPACE_NAME)"
  REPO="$(get GITHUB_REPO)"; ENVN="$(get GITHUB_ENVIRONMENT)"; ID_NAME="$(get IDENTITY_NAME)"
  WS_ID="/subscriptions/$SUB/resourceGroups/$RG/providers/Microsoft.OperationalInsights/workspaces/$WS"
  DASHBOARD=security-harness
  ENTRA_URL="https://management.azure.com/providers/microsoft.aadiam/diagnosticSettings/harness-entra?api-version=2017-04-01"
  # Rules at the chosen frequency: 8 identity rules (4 without the Entra export), W-6, verdict
  # failed on main, and the escalation rule; plus the two hourly missed-run rules at USD 0.50.
  nrules=$(( 10 + $( [ "$(get ESCALATION)" = yes ] && echo 1 || echo 0 ) - $( [ "$(get ENTRA_EXPORT)" = yes ] && echo 0 || echo 4 ) ))
  case "$(get FREQUENCY_MINUTES)" in 5) per=1.50 ;; 10) per=1.00 ;; *) per=0.50 ;; esac
}

plan() {
  step "Plan (subscription $SUB, tenant $(get TENANT_ID))"
  cat <<EOF
 A  Resource group $RG ($LOC) and workspace $WS, $(get RETENTION_DAYS) days retention$( [ "$(get WORKSPACE_MODE)" = existing ] && echo ' (existing workspace, kept)')
 B1 Activity Log export to the workspace (subscription diagnostic setting harness-activity-log): $(get ACTIVITY_LOG_EXPORT)
 B2 Entra export, diagnostic setting harness-entra: $(get ENTRA_EXPORT) (AuditLogs$( [ "$(get ENTRA_SIGNIN_LOGS)" = yes ] && echo ', SignInLogs'))
 C  harness/azure/alerts/main.bicep: action groups ag-harness-page, ag-harness-page-backup, ag-harness-notify,
    identity and control-plane rules every $(get FREQUENCY_MINUTES) minutes, Teams Logic App: $(get USE_TEAMS)
      e-mail: $(mask "$(get EMAILS)")   page SMS: $(mask "$(get PAGE_SMS)")   page voice: $(mask "$(get PAGE_VOICE)")
      backup SMS: $(mask "$(get BACKUP_SMS)")   backup voice: $(mask "$(get BACKUP_VOICE)")
 E1 Managed identity $ID_NAME and its federated credential for environment $ENVN of $REPO
    (subject read from GitHub: $(oidc_subject 2>/dev/null || echo '(could not read)'))
 D  harness/azure/results/main.bicep: table HarnessResults_CL, DCR dcr-harness-results, Grafana dashboard
    "$DASHBOARD" (Azure Monitor dashboards with Grafana, free), harness rules (missed-run rules on: $(get MISSED_RUN_RULES)), Monitoring Metrics Publisher for $ID_NAME on the DCR only
 C2 Escalation Logic App la-harness-escalation (wait $(get ESCALATION_WAIT_MINUTES) min), Monitoring Reader on the
    subscription and Monitoring Metrics Publisher on the DCR for its own identity: $(get ESCALATION)
 E2 GitHub $REPO: environment $ENVN limited to the default branch, variables AZURE_CLIENT_ID, AZURE_TENANT_ID,
    AZURE_SUBSCRIPTION_ID, AZURE_MONITOR_DCR_ENDPOINT, AZURE_MONITOR_DCR_ID
Cost: about $nrules alert rules x USD $per + 2 hourly rules x USD 0.50 = USD $(python3 -c "print(f'{$nrules*$per+1:.2f}')") per month, plus Log Analytics ingestion
(small for the harness; AuditLogs and AzureActivity depend on the tenant) and a few cents for Logic App runs.
Side effects: each action group sends a "you were added" e-mail or SMS to every receiver. Deploying the rules
writes alert rules and action groups, which rule W-4 (sev 0, page) reports once its own rule exists.
EOF
}

oidc_subject() {
  "$ROOT/harness/github/repo-baseline/repo-baseline" oidc --repo "$REPO" --environment "$ENVN" --subject-only
}

csv_json() {  # csv_json "a,b" -> ["a","b"]
  python3 -c 'import json,sys; print(json.dumps([x.strip() for x in sys.argv[1].split(",") if x.strip()]))' "$1"
}

# ------------------------------------------------------------------------------------- stages
stage_a() {
  step "A  resource group and workspace"
  if [ "$(get WORKSPACE_MODE)" = existing ]; then
    az monitor log-analytics workspace show $(S) -g "$RG" -n "$WS" --query provisioningState -o tsv
    return
  fi
  az group create $(S) -n "$RG" -l "$LOC" --tags harness=setup -o none
  az monitor log-analytics workspace create $(S) -g "$RG" -n "$WS" -l "$LOC" --retention-time "$(get RETENTION_DAYS)" \
    --query provisioningState -o tsv
}

stage_b() {
  if [ "$(get ACTIVITY_LOG_EXPORT)" = yes ]; then
    step "B1 Activity Log export"
    az deployment sub create $(S) -n harness-activity-log -l "$LOC" -f "$ROOT/harness/azure/alerts/activity-log.bicep" \
      -p workspaceId="$WS_ID" --query properties.provisioningState -o tsv
  fi
  if [ "$(get ENTRA_EXPORT)" = yes ]; then
    step "B2 Entra export (az rest PUT, tenant level, no elevated access needed)"
    local body; body="$(mktemp)"
    python3 - "$WS_ID" "$(get ENTRA_SIGNIN_LOGS)" > "$body" <<'PY'
import json, sys
print(json.dumps({"properties": {"workspaceId": sys.argv[1], "logs": [
    {"category": "AuditLogs", "enabled": True},
    {"category": "SignInLogs", "enabled": sys.argv[2] == "yes"}]}}))
PY
    if ! az rest --method put --url "$ENTRA_URL" --body @"$body" --query name -o tsv; then
      say "   Entra export failed. Needs Security Administrator or Global Administrator. SignInLogs need Entra ID P1."
      say "   Portal: Entra admin centre > Monitoring and health > Diagnostic settings (harness/docs/SETUP-GUIDE.md 2.3)."
      rm -f "$body"; return 1
    fi
    rm -f "$body"
  fi
}

monitoring_params() {  # $1 = escalation yes|no; writes a temporary parameters file, prints its path
  local f; f="$(mktemp)"; chmod 600 "$f"
  P_EMAILS="$(get EMAILS)" P_PAGE_SMS="$(get PAGE_SMS)" P_PAGE_VOICE="$(get PAGE_VOICE)" P_BACKUP_SMS="$(get BACKUP_SMS)" \
  P_BACKUP_VOICE="$(get BACKUP_VOICE)" P_TEAMS="$(get USE_TEAMS)" P_WAIT="$(get ESCALATION_WAIT_MINUTES)" \
  P_CALLERS="$(get PIPELINE_CALLER_IDS)" P_ENTRA="$(get ENTRA_EXPORT)" P_FREQ="$(get FREQUENCY_MINUTES)" \
  P_WS="$WS" P_LOC="$LOC" P_ESC="$1" P_DCR_EP="${DCR_ENDPOINT:-}" P_DCR_IMM="${DCR_IMMUTABLE_ID:-}" P_DCR_ID="${DCR_RESOURCE_ID:-}" \
  python3 - "$f" <<'PY'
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
    "evaluationFrequencyMinutes": int(E["P_FREQ"]),
}
json.dump({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
           "contentVersion": "1.0.0.0", "parameters": {k: {"value": v} for k, v in p.items()}}, open(sys.argv[1], "w"), indent=1)
PY
  printf '%s' "$f"
}

stage_c() {  # $1 = escalation yes|no
  step "C  action groups and identity rules$( [ "$1" = yes ] && echo ', escalation Logic App')"
  local pf; pf="$(monitoring_params "$1")"; TMPFILES="$TMPFILES $pf"
  local teams=()
  [ "$(get USE_TEAMS)" = yes ] && teams=(-p "teamsWebhookUrl=$TEAMS_WEBHOOK_URL")
  az deployment group create $(S) -g "$RG" -n harness-monitoring -f "$ROOT/harness/azure/alerts/main.bicep" \
    -p @"$pf" ${teams[@]+"${teams[@]}"} --query properties.provisioningState -o tsv
  PAGE_AG="$(az deployment group show $(S) -g "$RG" -n harness-monitoring --query properties.outputs.pageActionGroupId.value -o tsv)"
  NOTIFY_AG="$(az deployment group show $(S) -g "$RG" -n harness-monitoring --query properties.outputs.notifyActionGroupId.value -o tsv)"
}

fic_name() {  # federated credential name for repo $1 (owner/name) and environment $2
  local n; n="github-$(printf '%s-%s' "${1/\//-}" "$2" | tr -c 'A-Za-z0-9_-' '-')"
  printf '%s' "${n:0:120}"
}

stage_e1() {
  step "E1 managed identity and federated credential"
  az identity create $(S) -g "$RG" -n "$ID_NAME" -l "$LOC" -o none
  CLIENT_ID="$(az identity show $(S) -g "$RG" -n "$ID_NAME" --query clientId -o tsv)"
  PRINCIPAL_ID="$(az identity show $(S) -g "$RG" -n "$ID_NAME" --query principalId -o tsv)"
  local subject; subject="$(oidc_subject)" || die "could not read the OIDC subject for $REPO (gh signed in?)"
  say "   subject: $subject"
  # One credential per repo and environment: several product repos can share the identity, and a
  # second repo must not overwrite the first one's credential (names allow letters, digits, - and _).
  local fic; fic="$(fic_name "$REPO" "$ENVN")"
  say "   credential: $fic"
  az identity federated-credential create $(S) -g "$RG" --identity-name "$ID_NAME" --name "$fic" \
    --issuer https://token.actions.githubusercontent.com --subject "$subject" --audiences api://AzureADTokenExchange -o none
}

register_dashboard_provider() {  # Azure Monitor dashboards with Grafana are Microsoft.Dashboard/dashboards resources
  az provider register $(S) --namespace Microsoft.Dashboard --wait -o none
}

dashboard_url() {
  printf 'https://portal.azure.com/#@%s/resource/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Dashboard/dashboards/%s' \
    "$(get TENANT_ID)" "$SUB" "$RG" "$DASHBOARD"
}

stage_dashboard() {  # --only dashboard: the dashboard on its own, nothing else
  step "D  Grafana dashboard $DASHBOARD (harness/azure/grafana/dashboard.bicep)"
  register_dashboard_provider
  az deployment group create $(S) -g "$RG" -n harness-dashboard -f "$ROOT/harness/azure/grafana/dashboard.bicep" \
    -p workspaceName="$WS" dashboardName="$DASHBOARD" --query properties.provisioningState -o tsv
}

stage_d() {
  step "D  table, DCR, Grafana dashboard, harness rules, role on the DCR"
  register_dashboard_provider
  local pf; pf="$(mktemp)"; TMPFILES="$TMPFILES $pf"
  P_WS="$WS" P_LOC="$LOC" P_PAGE="${PAGE_AG:-}" P_NOTIFY="${NOTIFY_AG:-}" P_RET="$(get RETENTION_DAYS)" \
  P_FREQ="$(get FREQUENCY_MINUTES)" P_MISSED="$(get MISSED_RUN_RULES)" python3 - "$pf" <<'PY'
import json, os, sys
E = os.environ
p = {"workspaceName": E["P_WS"], "location": E["P_LOC"], "harnessPrincipalId": "",
     "pageActionGroupId": E["P_PAGE"], "notifyActionGroupId": E["P_NOTIFY"], "retentionDays": int(E["P_RET"]),
     "evaluationFrequencyMinutes": int(E["P_FREQ"]), "missedRunRulesEnabled": E["P_MISSED"] == "yes"}
json.dump({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
           "contentVersion": "1.0.0.0", "parameters": {k: {"value": v} for k, v in p.items()}}, open(sys.argv[1], "w"), indent=1)
PY
  az deployment group create $(S) -g "$RG" -n harness-results -f "$ROOT/harness/azure/results/main.bicep" -p @"$pf" \
    --query properties.provisioningState -o tsv
  DCR_ENDPOINT="$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.dcrEndpoint.value -o tsv)"
  DCR_IMMUTABLE_ID="$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.dcrImmutableId.value -o tsv)"
  DCR_RESOURCE_ID="$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.dcrResourceId.value -o tsv)"
  # The GitHub identity may write to this DCR only (not the workspace, not the group).
  az role assignment create $(S) --assignee-object-id "$PRINCIPAL_ID" --assignee-principal-type ServicePrincipal \
    --role "Monitoring Metrics Publisher" --scope "$DCR_RESOURCE_ID" -o none
  say "   Monitoring Metrics Publisher for $ID_NAME on dcr-harness-results"
}

stage_e2() {
  step "E2 GitHub environment $ENVN and variables on $REPO"
  if gh api "repos/$REPO/environments/$ENVN" >/dev/null 2>&1; then
    say "   environment exists; not changed (repo-baseline manages its settings)"
  else
    printf '{"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}' \
      | gh api --method PUT "repos/$REPO/environments/$ENVN" --input - >/dev/null
    say "   environment created"
  fi
  local branch; branch="$(gh api "repos/$REPO" -q .default_branch)"
  if [ "$(gh api "repos/$REPO/environments/$ENVN" -q '.deployment_branch_policy.custom_branch_policies' 2>/dev/null)" != true ]; then
    say "   WARNING: $ENVN does not use selected branches; limit it to $branch by hand (harness/docs/SETUP-GUIDE.md 1.2)"
  elif ! gh api "repos/$REPO/environments/$ENVN/deployment-branch-policies" -q '.branch_policies[].name' 2>/dev/null | grep -qx "$branch"; then
    gh api --method POST "repos/$REPO/environments/$ENVN/deployment-branch-policies" -f name="$branch" -f type=branch >/dev/null
    say "   deployment branch policy: $branch"
  fi
  gh variable set AZURE_CLIENT_ID --repo "$REPO" --body "$CLIENT_ID"
  gh variable set AZURE_TENANT_ID --repo "$REPO" --body "$(get TENANT_ID)"
  gh variable set AZURE_SUBSCRIPTION_ID --repo "$REPO" --body "$SUB"
  gh variable set AZURE_MONITOR_DCR_ENDPOINT --repo "$REPO" --body "$DCR_ENDPOINT"
  gh variable set AZURE_MONITOR_DCR_ID --repo "$REPO" --body "$DCR_IMMUTABLE_ID"
  say "   variables set: AZURE_CLIENT_ID=$CLIENT_ID AZURE_MONITOR_DCR_ID=$DCR_IMMUTABLE_ID"
}

# ------------------------------------------------------------------------------------- teardown
teardown() {
  step "Teardown plan"
  cat <<EOF
 1 Entra diagnostic setting harness-entra (tenant level): $(get ENTRA_EXPORT)
 2 Subscription diagnostic setting harness-activity-log: $(get ACTIVITY_LOG_EXPORT)
 3 Subscription-scope role assignments of the escalation Logic App identity
 4 $( [ "$(get WORKSPACE_MODE)" = existing ] && echo "Harness resources in $RG (rules, action groups, Logic Apps, DCR, dashboard $DASHBOARD, table, identity); the workspace and group are kept" || echo "Workspace $WS (permanently, no 14-day soft delete) and resource group $RG with everything in it, including identity $ID_NAME")
 5 GitHub variables AZURE_* on $REPO: $( [ "$KEEP_GITHUB" = 1 ] && echo kept || echo deleted) (the environment is kept)
EOF
  confirm "Delete these? Type the resource group name to confirm" "$RG"
  [ "$(get ENTRA_EXPORT)" = yes ] && { az rest --method delete --url "$ENTRA_URL" -o none && say "deleted harness-entra" || say "harness-entra: not deleted (missing or no rights)"; }
  [ "$(get ACTIVITY_LOG_EXPORT)" = yes ] && { az monitor diagnostic-settings subscription delete $(S) -n harness-activity-log --yes -o none 2>/dev/null && say "deleted harness-activity-log" || say "harness-activity-log: not found"; }
  local la_pid
  la_pid="$(az resource show $(S) -g "$RG" -n la-harness-escalation --resource-type Microsoft.Logic/workflows --query identity.principalId -o tsv 2>/dev/null || true)"
  if [ -n "$la_pid" ]; then
    az role assignment delete $(S) --assignee "$la_pid" --scope "/subscriptions/$SUB" -o none 2>/dev/null && say "deleted the escalation identity's subscription role" || true
  fi
  if [ "$(get WORKSPACE_MODE)" = existing ]; then
    local ids
    ids="$(az resource list $(S) -g "$RG" --query "[?starts_with(name,'harness-') || starts_with(name,'ag-harness-') || starts_with(name,'la-harness-') || name=='dcr-harness-results' || name=='$ID_NAME' || (name=='$DASHBOARD' && type=='Microsoft.Dashboard/dashboards')].id" -o tsv)"
    [ -n "$ids" ] && az resource delete $(S) --ids $ids -o none
    az monitor log-analytics workspace table delete $(S) -g "$RG" --workspace-name "$WS" -n HarnessResults_CL --yes -o none 2>/dev/null || true
  else
    az monitor log-analytics workspace delete $(S) -g "$RG" -n "$WS" --force true --yes -o none 2>/dev/null || true
    az group delete $(S) -n "$RG" --yes
  fi
  if [ "$KEEP_GITHUB" = 0 ]; then
    for v in AZURE_CLIENT_ID AZURE_TENANT_ID AZURE_SUBSCRIPTION_ID AZURE_MONITOR_DCR_ENDPOINT AZURE_MONITOR_DCR_ID; do
      gh variable delete "$v" --repo "$REPO" 2>/dev/null || true
    done
  fi
  say "Teardown done. The answers file $CONFIG is kept."
}

confirm() {
  [ "$YES" = 1 ] && return 0
  local ans; printf '%s [%s]: ' "$1" "$2" > "$TTY"; IFS= read -r ans < "$TTY" || ans=""
  [ "$ans" = "$2" ] || die "not confirmed; nothing changed"
}

# ------------------------------------------------------------------------------------- main
TMPFILES=""
trap 'rm -f $TMPFILES' EXIT
az account show -o none 2>/dev/null || die "not signed in to Azure: az login"
collect
derive
if [ "$TEARDOWN" = 1 ]; then teardown; exit 0; fi
if [ "$ONLY" = dashboard ]; then
  step "Plan: only the Grafana dashboard $DASHBOARD in $RG (workspace $WS), subscription $SUB"
  [ "$DRY" = 1 ] && { say "Dry run: nothing changed."; exit 0; }
  stage_dashboard
  say "Dashboard: $(dashboard_url)"
  exit 0
fi
plan
if [ "$DRY" = 1 ]; then say ""; say "Dry run: nothing changed."; exit 0; fi
if [ "$YES" = 0 ]; then
  printf '\nApply this plan? (yes/no) [no]: ' > "$TTY"; IFS= read -r a < "$TTY" || a=""
  [ "$a" = yes ] || die "not applied"
fi
stage_a
stage_b
stage_c no
stage_e1
stage_d
[ "$(get ESCALATION)" = yes ] && stage_c yes
stage_e2
step "Done"
cat <<EOF
Dashboard: portal > Monitor > Dashboards with Grafana > "$DASHBOARD" (resource group $RG), or
  $(dashboard_url)
Viewers need Reader on the dashboard and Monitoring Reader (or Log Analytics Reader) on the workspace
(harness/docs/SETUP-GUIDE.md 3.2).
Next: run the nightly on $(gh api "repos/$REPO" -q .default_branch 2>/dev/null || echo main) (Actions > nightly-estate > Run workflow) and check rows
with: az monitor log-analytics query --subscription $SUB -w $(az monitor log-analytics workspace show $(S) -g "$RG" -n "$WS" --query customerId -o tsv) \\
  --analytics-query 'HarnessResults_CL | summarize count() by RecordType, workflow'
EOF
