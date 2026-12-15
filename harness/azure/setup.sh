#!/usr/bin/env bash
# Security harness: Azure setup in one go (harness/docs/SETUP-GUIDE.md part 2 to 4, stages A to E).
#
#   harness/azure/setup.sh                      ask, show the plan, then apply (after a "yes")
#   harness/azure/setup.sh --dry-run            ask, show the plan, change nothing
#   harness/azure/setup.sh --config F --yes     no questions: answers from F (a pipeline, a re-run)
#   harness/azure/setup.sh --teardown           remove what this script created (asks first)
#   harness/azure/setup.sh --only dashboard     deploy only the Grafana dashboard (with --config F --yes:
#                                               no questions); changes no rule, action group or GitHub setting
#   harness/azure/setup.sh --only missed-run-rules
#                                               turn on the two missed-run rules (after SETUP-GUIDE 2.11 passes):
#                                               redeploys harness/azure/results only, saves MISSED_RUN_RULES=yes
#   harness/azure/setup.sh --add-repo OWNER/REPO
#                                               connect one more repo to this install: a federated credential on
#                                               the existing identity, the GitHub environment and the five
#                                               variables. Nothing in Azure is redeployed (needs setup.env)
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
YES=0; DRY=0; TEARDOWN=0; KEEP_GITHUB=0; ONLY=""; ADD_REPO=""

usage() { sed -n '2,31p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
while [ $# -gt 0 ]; do
  case "$1" in
    --config) CONFIG="$2"; shift 2 ;;
    --yes|-y) YES=1; shift ;;
    --dry-run) DRY=1; shift ;;
    --teardown) TEARDOWN=1; shift ;;
    --keep-github) KEEP_GITHUB=1; shift ;;
    --only) ONLY="${2:-}"; shift 2; case "$ONLY" in dashboard|missed-run-rules) ;; *) echo "--only takes: dashboard, missed-run-rules" >&2; exit 2 ;; esac ;;
    --add-repo) ADD_REPO="${2:-}"; shift 2
      printf '%s\n' "$ADD_REPO" | grep -Eq '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$' || { echo "--add-repo takes OWNER/REPO" >&2; exit 2; } ;;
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
GITHUB_ENVIRONMENT IDENTITY_NAME ACTIVITY_LOG_EXPORT ACTIVITY_LOG_SETTING ENTRA_EXPORT ENTRA_SETTING ENTRA_SIGNIN_LOGS ESCALATION ESCALATION_WAIT_MINUTES
MISSED_RUN_RULES SECURITY_ALERT_RULES HARNESS_TABLE_RETENTION_DAYS HARNESS_ACTIVITY_RETENTION_DAYS"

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
# Harness rows: 365 days, or longer when RETENTION_DAYS (which set the table's retention before
# 3.2.0) asks for more. Shrinking retention deletes rows, so an upgrade never lowers it.
table_days_default() {
  local r; r="$(get RETENTION_DAYS)"
  case "$r" in ''|*[!0-9]*) echo 365 ;; *) [ "$r" -gt 365 ] && echo "$r" || echo 365 ;; esac
}
days30_730='^([3-9][0-9]|[1-6][0-9]{2}|7[0-2][0-9]|730)$'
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
  ask RETENTION_DAYS "Workspace default retention in days (AzureActivity, AuditLogs; 30 included in the price)" "30" "$days30_730"
  ask HARNESS_TABLE_RETENTION_DAYS "Days to keep harness rows (HarnessResults_CL; beyond 31 days about USD 0.10 per GB a month)" "$(table_days_default)" "$days30_730" \
      "Harness rows are small (well under 1 GB a year per repo), so a year costs cents. Trend panels need the history."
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
  ask SECURITY_ALERT_RULES "Rules for open critical or high findings and overdue items (3 rules, about USD 1.50 a month)" "yes" "$yesno"
  # Only from setup.env (not asked): AzureActivity retention; empty leaves the workspace default.
  printf '%s\n' "$(get HARNESS_ACTIVITY_RETENTION_DAYS)" | grep -Eq "^$|$days30_730" || die "HARNESS_ACTIVITY_RETENTION_DAYS must be empty or 30 to 730"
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
  # Export names from setup.env; without one (teardown, answers from before 3.1.3) the old fixed
  # names. resolve_exports picks the per-install default for a new install.
  ACT_NAME="$(get ACTIVITY_LOG_SETTING)"; ACT_NAME="${ACT_NAME:-harness-activity-log}"
  ENTRA_NAME="$(get ENTRA_SETTING)"; ENTRA_NAME="${ENTRA_NAME:-harness-entra}"
  entra_url
}

entra_url() { ENTRA_URL="https://management.azure.com/providers/microsoft.aadiam/diagnosticSettings/$ENTRA_NAME?api-version=2017-04-01"; }
ENTRA_LIST_URL="https://management.azure.com/providers/microsoft.aadiam/diagnosticSettings?api-version=2017-04-01"

lc() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

# Existing exports, one "name<TAB>workspace id" line each (read only). Empty output: there are none.
# A non-zero exit status: they could not be read (no rights); callers must not take that as "none".
sub_exports() {
  az monitor diagnostic-settings subscription list $(S) --query "[].[name, workspaceId] || value[].[name, workspaceId]" -o tsv 2>/dev/null
}
entra_exports() {
  az rest --method get --url "$ENTRA_LIST_URL" --query "value[].[name, properties.workspaceId]" -o tsv 2>/dev/null
}
# Default export name: per install, from the resource group and the workspace, so two installs that
# both keep the default workspace name (law-harness) in different groups still differ. Letters,
# digits, - and _ only, at most 64 characters.
export_name() {  # export_name PREFIX
  local n; n="$(printf '%s-%s-%s' "$1" "$RG" "$WS" | tr -c 'A-Za-z0-9_-' '-')"
  printf '%s' "${n:0:64}"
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
  if [ "$ENTRA_READ" = no ]; then
    EXPORT_PROBLEMS="$EXPORT_PROBLEMS
   Could not list the Entra diagnostic settings (GET microsoft.aadiam/diagnosticSettings failed), so it
   is unknown whether the Entra export would redirect another install's. Needs Security Administrator
   or Global Administrator in Entra ID, or set ENTRA_EXPORT='no'."
  fi
  if [ -z "$(get ACTIVITY_LOG_SETTING)" ]; then
    if [ "$(lc "$(export_target "$SUB_EXPORTS" harness-activity-log)")" = "$(lc "$WS_ID")" ]; then ACT_NAME=harness-activity-log
    else ACT_NAME="$(export_name harness-activity-log)"; fi
    put ACTIVITY_LOG_SETTING "$ACT_NAME"
  fi
  if [ -z "$(get ENTRA_SETTING)" ]; then
    if [ "$(lc "$(export_target "$ENTRA_EXPORTS" harness-entra)")" = "$(lc "$WS_ID")" ]; then ENTRA_NAME=harness-entra
    else ENTRA_NAME="$(export_name harness-entra)"; fi
    put ENTRA_SETTING "$ENTRA_NAME"
  fi
  entra_url
  local t
  if [ "$(get ACTIVITY_LOG_EXPORT)" = yes ]; then
    t="$(export_target "$SUB_EXPORTS" "$ACT_NAME")"
    if [ -n "$t" ] && [ "$(lc "$t")" != "$(lc "$WS_ID")" ]; then
      EXPORT_PROBLEMS="$EXPORT_PROBLEMS
   Subscription diagnostic setting $ACT_NAME already sends the Activity Log to ${t##*/} ($t).
   Deploying would redirect that install's export to $WS. Set ACTIVITY_LOG_SETTING in $CONFIG to a
   new name (for example $(export_name harness-activity-log)-2), or ACTIVITY_LOG_EXPORT='no' to leave it alone."
    fi
  fi
  if [ "$(get ENTRA_EXPORT)" = yes ]; then
    t="$(export_target "$ENTRA_EXPORTS" "$ENTRA_NAME")"
    if [ -n "$t" ] && [ "$(lc "$t")" != "$(lc "$WS_ID")" ]; then
      EXPORT_PROBLEMS="$EXPORT_PROBLEMS
   Entra diagnostic setting $ENTRA_NAME already sends AuditLogs to ${t##*/} ($t).
   Deploying would redirect that install's export to $WS. Set ENTRA_SETTING in $CONFIG to a new
   name (for example $(export_name harness-entra)-2), or ENTRA_EXPORT='no' to leave it alone."
    fi
  fi
  # The AzureActivity rules (W-3, W-4, N-5, N-6) only make sense when the workspace receives the
  # Activity Log: from this install's export, or from another subscription setting that already
  # sends it here.
  ACTIVITY_RULES=no; ACTIVITY_SOURCE=""
  if [ "$(get ACTIVITY_LOG_EXPORT)" = yes ]; then ACTIVITY_RULES=yes; ACTIVITY_SOURCE="$ACT_NAME"
  else
    ACTIVITY_SOURCE="$(printf '%s\n' "$SUB_EXPORTS" | awk -F'\t' -v w="$(lc "$WS_ID")" 'tolower($2) == w {print $1; exit}')"
    [ -n "$ACTIVITY_SOURCE" ] && ACTIVITY_RULES=yes
    [ "$SUB_READ" = no ] && say "WARNING: could not list the subscription diagnostic settings (needs Reader); assuming no Activity Log reaches $WS."
  fi
  # Another harness install in this subscription: its W-4 (subscription-wide AzureActivity, sev 0,
  # pages) fires when this deploy writes diagnostic settings, alert rules or action groups.
  OTHER_W4="$(az resource list $(S) --resource-type Microsoft.Insights/scheduledQueryRules \
    --query "[?name=='harness-w4-diagnostic-settings-changed' && resourceGroup!='$RG'].resourceGroup" -o tsv 2>/dev/null | sort -u | tr '\n' ' ' || true)"
  # Rules at the chosen frequency: W-6 and verdict failed on main (plus the open-finding rule); the 4 Entra rules (W-1, W-2, N-4,
  # N-8) with the Entra export; the 4 AzureActivity rules (W-3, W-4, N-5, N-6) when the workspace
  # receives the Activity Log; the escalation rule. Plus the two hourly missed-run rules at USD 0.50
  # when they are on (otherwise they are created disabled and not counted).
  nrules=$(( 2 + $( [ "$(get ESCALATION)" = yes ] && echo 1 || echo 0 ) + $( [ "$(get ENTRA_EXPORT)" = yes ] && echo 4 || echo 0 ) \
    + $( [ "$ACTIVITY_RULES" = yes ] && echo 4 || echo 0 ) ))
  nmissed=$( [ "$(get MISSED_RUN_RULES)" = yes ] && echo 2 || echo 0 )
  # Security rules (3.2.0): the open-finding rule at the chosen frequency, two hourly overdue rules.
  nsec=0; [ "$(get SECURITY_ALERT_RULES)" = yes ] && { nrules=$((nrules + 1)); nsec=2; }
  TABLE_DAYS="$(get HARNESS_TABLE_RETENTION_DAYS)"; TABLE_DAYS="${TABLE_DAYS:-$(table_days_default)}"
  case "$(get FREQUENCY_MINUTES)" in 5) per=1.50 ;; 10) per=1.00 ;; *) per=0.50 ;; esac
}

plan() {
  step "Plan (subscription $SUB, tenant $(get TENANT_ID))"
  cat <<EOF
 A  Resource group $RG ($LOC) and workspace $WS, $(get RETENTION_DAYS) days default retention$( [ "$(get WORKSPACE_MODE)" = existing ] && echo ' (existing workspace, kept)')
 B1 Activity Log export to the workspace (subscription diagnostic setting $ACT_NAME): $(get ACTIVITY_LOG_EXPORT)
 B2 Entra export, diagnostic setting $ENTRA_NAME: $(get ENTRA_EXPORT) (AuditLogs$( [ "$(get ENTRA_SIGNIN_LOGS)" = yes ] && echo ', SignInLogs'))
 C  harness/azure/alerts/main.bicep: action groups ag-harness-page, ag-harness-page-backup, ag-harness-notify,
    rules every $(get FREQUENCY_MINUTES) minutes: Entra (W-1, W-2, N-4, N-8): $(get ENTRA_EXPORT), AzureActivity (W-3, W-4, N-5, N-6): $ACTIVITY_RULES$( [ -n "$ACTIVITY_SOURCE" ] && [ "$(get ACTIVITY_LOG_EXPORT)" = no ] && echo " (the workspace already receives the Activity Log from setting $ACTIVITY_SOURCE)"),
    Teams Logic App: $(get USE_TEAMS)
      e-mail: $(mask "$(get EMAILS)")   page SMS: $(mask "$(get PAGE_SMS)")   page voice: $(mask "$(get PAGE_VOICE)")
      backup SMS: $(mask "$(get BACKUP_SMS)")   backup voice: $(mask "$(get BACKUP_VOICE)")
 E1 Managed identity $ID_NAME and its federated credential for environment $ENVN of $REPO
    (subject read from GitHub: $(oidc_subject 2>/dev/null || echo '(could not read)'))
 D  harness/azure/results/main.bicep: table HarnessResults_CL (schema 2, kept $TABLE_DAYS days), DCR dcr-harness-results, Grafana dashboard
    "$DASHBOARD" (Azure Monitor dashboards with Grafana, free), harness rules (missed-run rules on: $(get MISSED_RUN_RULES);
    open critical or high finding, overdue item, overdue KEV item: $(get SECURITY_ALERT_RULES)), Monitoring Metrics Publisher for $ID_NAME on the DCR only
    AzureActivity retention: $( [ -n "$(get HARNESS_ACTIVITY_RETENTION_DAYS)" ] && echo "$(get HARNESS_ACTIVITY_RETENTION_DAYS) days" || echo 'not changed (workspace default)')
 C2 Escalation Logic App la-harness-escalation (wait $(get ESCALATION_WAIT_MINUTES) min), Monitoring Reader on the
    subscription and Monitoring Metrics Publisher on the DCR for its own identity: $(get ESCALATION)
 E2 GitHub $REPO: environment $ENVN limited to the default branch, variables AZURE_CLIENT_ID, AZURE_TENANT_ID,
    AZURE_SUBSCRIPTION_ID, AZURE_MONITOR_DCR_ENDPOINT, AZURE_MONITOR_DCR_ID, HARNESS_AZURE_SCHEMA=$SCHEMA_TARGET (after D succeeds)
    HARNESS_AZURE_SCHEMA=$SCHEMA_TARGET also on the other connected repos: $(other_repos_text)
Cost: about $nrules alert rules x USD $per + $nmissed hourly missed-run rules x USD 0.50 + $nsec hourly overdue rules x USD 0.50
= USD $(python3 -c "print(f'{$nrules*$per+($nmissed+$nsec)*0.5:.2f}')") per month, plus Log Analytics ingestion (small for the harness; AuditLogs and AzureActivity
depend on the tenant), harness rows kept $TABLE_DAYS days (beyond 31 days about USD 0.10 per GB a month, cents for the harness)
and a few cents for Logic App runs.
Side effects: each action group sends a "you were added" e-mail or SMS to every receiver. Deploying the rules
writes alert rules and action groups, which rule W-4 (sev 0, page) reports once its own rule exists.
EOF
  if [ "$ACTIVITY_RULES" = no ]; then
    say "WARNING: no Activity Log reaches $WS (ACTIVITY_LOG_EXPORT=no and no subscription setting sends it there):"
    say "   W-3, W-4, N-5 and N-6 are not created; they could never fire. Export later (ACTIVITY_LOG_EXPORT='yes') to add them."
  fi
  if [ -n "${OTHER_W4// /}" ]; then
    say "WARNING: another harness install in this subscription (resource group: $OTHER_W4) has W-4, a"
    say "   subscription-wide AzureActivity rule (sev 0, pages). This deploy writes alert rules, action groups and"
    say "   diagnostic settings, so that install's on-call is paged. Tell them first, or have them disable its"
    say "   harness-w4-diagnostic-settings-changed rule for the deploy and turn it back on after."
  fi
  if [ -n "$EXPORT_PROBLEMS" ]; then
    say "REFUSED: this would redirect another install's export:$EXPORT_PROBLEMS"
  fi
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
    az deployment sub create $(S) -n "$ACT_NAME" -l "$LOC" -f "$ROOT/harness/azure/alerts/activity-log.bicep" \
      -p workspaceId="$WS_ID" settingName="$ACT_NAME" --query properties.provisioningState -o tsv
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
  P_CALLERS="$(get PIPELINE_CALLER_IDS)" P_ENTRA="$(get ENTRA_EXPORT)" P_ACTIVITY="${ACTIVITY_RULES:-yes}" P_FREQ="$(get FREQUENCY_MINUTES)" \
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
    "enableActivityRules": E["P_ACTIVITY"] == "yes",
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
  add_fic
}

add_fic() {  # the federated credential for $REPO and $ENVN on identity $ID_NAME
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
  deploy_results
  DCR_ENDPOINT="$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.dcrEndpoint.value -o tsv)"
  DCR_IMMUTABLE_ID="$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.dcrImmutableId.value -o tsv)"
  DCR_RESOURCE_ID="$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.dcrResourceId.value -o tsv)"
  SCHEMA_LEVEL="$(deployed_schema)"
  # The GitHub identity may write to this DCR only (not the workspace, not the group).
  az role assignment create $(S) --assignee-object-id "$PRINCIPAL_ID" --assignee-principal-type ServicePrincipal \
    --role "Monitoring Metrics Publisher" --scope "$DCR_RESOURCE_ID" -o none
  say "   Monitoring Metrics Publisher for $ID_NAME on dcr-harness-results"
}

deploy_results() {  # harness/azure/results/main.bicep, alerts to the action groups of harness-monitoring
  local pf; pf="$(mktemp)"; TMPFILES="$TMPFILES $pf"
  P_WS="$WS" P_LOC="$LOC" P_PAGE="${PAGE_AG:-}" P_NOTIFY="${NOTIFY_AG:-}" P_RET="$(get HARNESS_TABLE_RETENTION_DAYS)" P_RET_DEFAULT="$(table_days_default)" \
  P_ACT_RET="$(get HARNESS_ACTIVITY_RETENTION_DAYS)" P_SEC="$(get SECURITY_ALERT_RULES)" \
  P_FREQ="$(get FREQUENCY_MINUTES)" P_MISSED="$(get MISSED_RUN_RULES)" python3 - "$pf" <<'PY'
import json, os, sys
E = os.environ
p = {"workspaceName": E["P_WS"], "location": E["P_LOC"], "harnessPrincipalId": "",
     "pageActionGroupId": E["P_PAGE"], "notifyActionGroupId": E["P_NOTIFY"], "retentionDays": int(E["P_RET"] or E["P_RET_DEFAULT"]),
     "activityRetentionDays": int(E["P_ACT_RET"] or 0), "securityRulesEnabled": E["P_SEC"] != "no",
     "evaluationFrequencyMinutes": int(E["P_FREQ"]), "missedRunRulesEnabled": E["P_MISSED"] == "yes"}
json.dump({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
           "contentVersion": "1.0.0.0", "parameters": {k: {"value": v} for k, v in p.items()}}, open(sys.argv[1], "w"), indent=1)
PY
  az deployment group create $(S) -g "$RG" -n harness-results -f "$ROOT/harness/azure/results/main.bicep" -p @"$pf" \
    --query properties.provisioningState -o tsv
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
  set_schema_var "$REPO"
}

# ------------------------------------------------------------------------------------- schema level
# HARNESS_AZURE_SCHEMA tells the workflows which HarnessResults_CL columns and RecordTypes this
# install's DCR accepts (the ingestion API drops fields the stream does not declare). It is set
# only from the deployed template's output, after harness-results deployed successfully, so a repo
# never sends 3.2.0 rows to a 3.1.x table.
SCHEMA_TARGET=2
deployed_schema() {  # schemaVersion output of harness-results; 1 for a template from before 3.2.0
  local v; v="$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.schemaVersion.value -o tsv 2>/dev/null || true)"
  case "$v" in ''|*[!0-9]*) echo 1 ;; *) echo "$v" ;; esac
}
set_schema_var() {  # set_schema_var OWNER/REPO: only when the deployed schema is 2 or more
  if [ "${SCHEMA_LEVEL:-1}" -ge 2 ]; then
    if gh variable set HARNESS_AZURE_SCHEMA --repo "$1" --body "$SCHEMA_LEVEL"; then say "   HARNESS_AZURE_SCHEMA=$SCHEMA_LEVEL on $1"
    else say "   WARNING: could not set HARNESS_AZURE_SCHEMA on $1 (repo admin needed); set it by hand to $SCHEMA_LEVEL"; fi
  else
    say "   HARNESS_AZURE_SCHEMA not set on $1: harness-results is at schema ${SCHEMA_LEVEL:-1} (redeploy harness/azure/results first)"
  fi
}
# Repos connected to this install: one federated credential per repo and environment on the
# identity. The subject names the repo (repo:OWNER/REPO:... or the immutable
# repo:OWNER@id/REPO@id:...); a custom subject that names no repo is skipped with a note.
connected_repos() {
  az identity federated-credential list $(S) -g "$RG" --identity-name "$ID_NAME" --query "[].subject" -o tsv 2>/dev/null \
    | sed -nE 's#^repo:([A-Za-z0-9_.-]+)(@[0-9]+)?/([A-Za-z0-9_.-]+)(@[0-9]+)?:.*#\1/\3#p' | sort -u
}
other_repos_text() {
  local r out=""
  for r in $(connected_repos); do [ "$(lc "$r")" = "$(lc "$REPO")" ] || out="$out $r"; done
  printf '%s' "${out:- none found}" | sed 's/^ //'
}
set_schema_other_repos() {  # every other repo with a credential on the identity
  local r
  for r in $(connected_repos); do [ "$(lc "$r")" = "$(lc "$REPO")" ] || set_schema_var "$r"; done
}

# ------------------------------------------------------------------------------------- more repos
add_repo() {
  # One more product repo on an existing install: its own federated credential on the existing
  # identity, its GitHub environment and the five variables. No Azure resource is (re)deployed, so
  # nothing pages and no action group re-sends its "you were added" message.
  [ -f "$CONFIG" ] || die "--add-repo needs the answers of the existing install: $CONFIG not found (use --config FILE)"
  load_config "$CONFIG"
  derive
  REPO="$ADD_REPO"
  [ -n "$(get TENANT_ID)" ] || put TENANT_ID "$(az account show --subscription "$SUB" --query tenantId -o tsv)"
  step "Plan: add $REPO to the install in $RG (subscription $SUB)"
  CLIENT_ID="$(az identity show $(S) -g "$RG" -n "$ID_NAME" --query clientId -o tsv 2>/dev/null || true)"
  [ -n "$CLIENT_ID" ] || die "identity $ID_NAME not found in $RG: run setup.sh for the first repo first"
  DCR_ENDPOINT="$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.dcrEndpoint.value -o tsv 2>/dev/null || true)"
  DCR_IMMUTABLE_ID="$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.dcrImmutableId.value -o tsv 2>/dev/null || true)"
  { [ -n "$DCR_ENDPOINT" ] && [ -n "$DCR_IMMUTABLE_ID" ]; } || die "deployment harness-results not found in $RG: run setup.sh for the first repo first"
  SCHEMA_LEVEL="$(deployed_schema)"
  cat <<PLAN
 E1 federated credential $(fic_name "$REPO" "$ENVN") on identity $ID_NAME (subject read from GitHub:
    $(oidc_subject 2>/dev/null || echo '(could not read)'))
 E2 GitHub $REPO: environment $ENVN limited to the default branch, variables AZURE_CLIENT_ID, AZURE_TENANT_ID,
    AZURE_SUBSCRIPTION_ID, AZURE_MONITOR_DCR_ENDPOINT, AZURE_MONITOR_DCR_ID (the same values as the first repo),
    HARNESS_AZURE_SCHEMA: $( [ "$SCHEMA_LEVEL" -ge 2 ] && echo "$SCHEMA_LEVEL" || echo "not set (harness-results is at schema $SCHEMA_LEVEL)")
 Not changed: every Azure resource, alert rule and action group, and $CONFIG (GITHUB_REPO stays $(get GITHUB_REPO)).
 The missed-run rules watch the workspace, not each repo: while one repo still sends rows, another that
 stops is not reported by them.
PLAN
  [ "$DRY" = 1 ] && { say ""; say "Dry run: nothing changed."; exit 0; }
  if [ "$YES" = 0 ]; then
    printf '\nApply this plan? (yes/no) [no]: ' > "$TTY"; IFS= read -r a < "$TTY" || a=""
    [ "$a" = yes ] || die "not applied"
  fi
  step "E1 federated credential"
  add_fic
  stage_e2
  step "Done"
  say "Run the nightly on $REPO, then check its rows (harness/docs/SETUP-GUIDE.md 2.11 with repo == \"$REPO\")."
}

only_missed_run_rules() {
  # Redeploys harness/azure/results/main.bicep with the missed-run rules on. It writes alert rules,
  # so this install's W-4 pages once: tell the on-call person first.
  step "Plan: turn on the missed-run rules (harness-watch-missed, harness-nightly-missed) in $RG"
  say "   redeploys harness/azure/results/main.bicep only (table, DCR and dashboard unchanged); W-4 pages once"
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

# ------------------------------------------------------------------------------------- teardown
teardown() {
  step "Teardown plan"
  cat <<EOF
 1 Entra diagnostic setting $ENTRA_NAME (tenant level): $(get ENTRA_EXPORT), only if it sends to $WS
 2 Subscription diagnostic setting $ACT_NAME: $(get ACTIVITY_LOG_EXPORT), only if it sends to $WS
 3 Subscription-scope role assignments of the escalation Logic App identity
 4 $( [ "$(get WORKSPACE_MODE)" = existing ] && echo "Harness resources in $RG (rules, action groups, Logic Apps, DCR, dashboard $DASHBOARD, table, identity); the workspace and group are kept" || echo "Workspace $WS (permanently, no 14-day soft delete) and resource group $RG with everything in it, including identity $ID_NAME")
 5 GitHub variables AZURE_* and HARNESS_AZURE_SCHEMA on $REPO: $( [ "$KEEP_GITHUB" = 1 ] && echo kept || echo deleted) (the environment is kept)
EOF
  confirm "Delete these? Type the resource group name to confirm" "$RG"
  # Only a setting that sends to this install's workspace: never another install's export.
  local t
  if [ "$(get ENTRA_EXPORT)" = yes ]; then
    if ! t="$(entra_exports)"; then say "$ENTRA_NAME: kept, the Entra settings could not be read (needs Security Administrator)"; t="-"
    else t="$(export_target "$t" "$ENTRA_NAME")"; fi
    if [ "$t" = "-" ]; then :
    elif [ -z "$t" ]; then say "$ENTRA_NAME: not found (or no rights to read it)"
    elif [ "$(lc "$t")" != "$(lc "$WS_ID")" ]; then say "$ENTRA_NAME: kept, it sends to another workspace ($t)"
    else az rest --method delete --url "$ENTRA_URL" -o none && say "deleted $ENTRA_NAME" || say "$ENTRA_NAME: not deleted (no rights)"; fi
  fi
  if [ "$(get ACTIVITY_LOG_EXPORT)" = yes ]; then
    if ! t="$(sub_exports)"; then say "$ACT_NAME: kept, the subscription settings could not be read (needs Reader)"; t="-"
    else t="$(export_target "$t" "$ACT_NAME")"; fi
    if [ "$t" = "-" ]; then :
    elif [ -z "$t" ]; then say "$ACT_NAME: not found"
    elif [ "$(lc "$t")" != "$(lc "$WS_ID")" ]; then say "$ACT_NAME: kept, it sends to another workspace ($t)"
    else az monitor diagnostic-settings subscription delete $(S) -n "$ACT_NAME" --yes -o none && say "deleted $ACT_NAME" || say "$ACT_NAME: not deleted"; fi
  fi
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
    for v in AZURE_CLIENT_ID AZURE_TENANT_ID AZURE_SUBSCRIPTION_ID AZURE_MONITOR_DCR_ENDPOINT AZURE_MONITOR_DCR_ID HARNESS_AZURE_SCHEMA; do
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
if [ -n "$ADD_REPO" ]; then add_repo; exit 0; fi
if [ "$ONLY" = missed-run-rules ]; then
  [ -f "$CONFIG" ] || die "--only missed-run-rules needs the install's answers: $CONFIG not found (use --config FILE)"
  load_config "$CONFIG"; derive; only_missed_run_rules; exit 0
fi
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
resolve_exports
[ "$DRY" = 1 ] || save_config
plan
if [ "$DRY" = 1 ]; then say ""; say "Dry run: nothing changed."; exit 0; fi
[ -z "$EXPORT_PROBLEMS" ] || die "refused: an existing export would be redirected (see above); nothing changed"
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
set_schema_other_repos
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
