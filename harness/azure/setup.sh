#!/usr/bin/env bash
# Security harness: Azure setup in one go (harness/docs/SETUP-GUIDE.md part 2 to 4, stages A to E).
#
#   harness/azure/setup.sh                      ask, show the plan, then apply (after a "yes")
#   harness/azure/setup.sh --dry-run            ask, show the plan, change nothing
#   harness/azure/setup.sh --config F --yes     no questions: answers from F (a pipeline, a re-run)
#   harness/azure/setup.sh --teardown           remove what this script created (asks first: type the
#                                               resource group name; with --yes, --confirm-group NAME instead)
#   harness/azure/setup.sh --only dashboard     deploy only the three Grafana dashboards (with --config F --yes:
#                                               no questions); changes no rule, action group or GitHub setting
#   harness/azure/setup.sh --only missed-run-rules
#                                               turn on the four missed-run rules (after SETUP-GUIDE 2.11 passes):
#                                               redeploys the whole harness/azure/core/results.bicep template (table, DCR,
#                                               dashboards and every harness rule at this version), saves
#                                               MISSED_RUN_RULES=yes
#   harness/azure/setup.sh --adopt              existing install (before 3.2.0): read the names in the resource
#                                               group and write them to setup.env, deploy nothing; the next
#                                               run keeps them and changes display names, titles and tags only
#   harness/azure/setup.sh --lower-retention    allow a retention below the current one (deletes older rows)
#   harness/azure/setup.sh --remove-stale-rules allow the deletion of alert rules whose source (the Activity Log or
#                                               AuditLogs export) no longer reaches the workspace; without it such
#                                               a run is refused (W-4c and W-4b report exactly that loss)
#   harness/azure/setup.sh --add-repo OWNER/REPO
#                                               connect one more repo to this install: a federated credential on
#                                               the existing identity, the GitHub environment and the five
#                                               variables, then harness/azure/core/results.bicep is redeployed so the
#                                               missed-run rules list the new repo (needs setup.env)
#
# Alert receivers (3.3.1): the page group needs an SMS or voice number (PAGE_SMS, PAGE_VOICE) and the
# notify group an e-mail address (EMAILS) or Teams (USE_TEAMS=yes); setup refuses an install that
# would alert nobody, and placeholder addresses (example.com, *.invalid, *.test, ...).
#
# GitHub variables AZURE_CLIENT_ID, AZURE_TENANT_ID and AZURE_SUBSCRIPTION_ID are the usual names for
# azure/login, so a repo may already use them for its own deploys. Setup never overwrites one that
# holds another value (it stops and names it), and teardown deletes a variable only when it still
# holds this install's value (3.3.0 final).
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
YES=0; DRY=0; CONFIG_GIVEN=0; LOWER_RETENTION=0; REMOVE_STALE=0; TEARDOWN=0; KEEP_GITHUB=0; ONLY=""; ADD_REPO=""; ADOPT=0; CONFIRM_GROUP=

usage() { sed -n '2,/^set -euo pipefail/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
while [ $# -gt 0 ]; do
  case "$1" in
    --config) CONFIG="$2"; CONFIG_GIVEN=1; shift 2 ;;
    --yes|-y) YES=1; shift ;;
    --dry-run) DRY=1; shift ;;
    --teardown) TEARDOWN=1; shift ;;
    --adopt) ADOPT=1; shift ;;
    --lower-retention) LOWER_RETENTION=1; shift ;;
    --remove-stale-rules) REMOVE_STALE=1; shift ;;
    --keep-github) KEEP_GITHUB=1; shift ;;
    --confirm-group) CONFIRM_GROUP="${2:-}"; shift 2 ;;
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
GITHUB_ENVIRONMENT IDENTITY_NAME ACTIVITY_LOG_EXPORT ACTIVITY_LOG_SETTING ACTIVITY_LOG_SETTING_CREATED ENTRA_EXPORT ENTRA_SETTING
ENTRA_SETTING_CREATED ENTRA_SIGNIN_LOGS ESCALATION ESCALATION_WAIT_MINUTES
MISSED_RUN_RULES SECURITY_ALERT_RULES HARNESS_TABLE_RETENTION_DAYS HARNESS_ACTIVITY_RETENTION_DAYS RECOMMENDED DAILY_WATCH_REPOS
DCR_NAME AG_PAGE_NAME AG_BACKUP_NAME AG_NOTIFY_NAME LOGIC_TEAMS_NAME LOGIC_ESCALATION_NAME RULE_NAMES DASHBOARD_NAME"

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
  validate_keys
}

# Every value that reaches an az command, a --query or a file name is checked on load, in every
# mode: a name such as x' || name!=' would otherwise change what a --query selects. Empty is
# allowed (derived or asked later); derived names match these patterns by construction.
validate_keys() {
  local k re v
  for k in SUBSCRIPTION_ID TENANT_ID LOCATION RESOURCE_GROUP WORKSPACE_MODE WORKSPACE_ID WORKSPACE_NAME IDENTITY_NAME DCR_NAME \
           AG_PAGE_NAME AG_BACKUP_NAME AG_NOTIFY_NAME LOGIC_TEAMS_NAME LOGIC_ESCALATION_NAME DASHBOARD_NAME RULE_NAMES \
           ACTIVITY_LOG_SETTING ENTRA_SETTING ACTIVITY_LOG_SETTING_CREATED ENTRA_SETTING_CREATED GITHUB_REPO GITHUB_ENVIRONMENT \
           DAILY_WATCH_REPOS; do
    v="$(get "$k")"; [ -n "$v" ] || continue
    case "$k" in
      SUBSCRIPTION_ID|TENANT_ID) re='^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' ;;
      LOCATION) re='^[a-z0-9]{1,40}$' ;;
      RESOURCE_GROUP) re='^[-A-Za-z0-9_.()]{1,90}$' ;;
      WORKSPACE_MODE) re='^(new|existing)$' ;;
      WORKSPACE_ID) re='^/subscriptions/[0-9a-fA-F-]{36}/resourceGroups/[-A-Za-z0-9_.()]{1,90}/providers/Microsoft\.OperationalInsights/workspaces/[A-Za-z0-9][-A-Za-z0-9]{2,62}$' ;;
      WORKSPACE_NAME) re='^[A-Za-z0-9][-A-Za-z0-9]{2,62}$' ;;
      IDENTITY_NAME) re='^[A-Za-z0-9][-A-Za-z0-9_]{2,127}$' ;;
      DCR_NAME) re='^[A-Za-z0-9][-A-Za-z0-9_.]{2,63}$' ;;
      AG_*) re='^[A-Za-z0-9][-A-Za-z0-9_.]{0,119}$' ;;
      LOGIC_*) re='^[A-Za-z0-9][-A-Za-z0-9_.]{0,42}$' ;;
      DASHBOARD_NAME) re='^[A-Za-z0-9][-A-Za-z0-9]{1,29}$' ;;
      RULE_NAMES) re='^(legacy|caf)$' ;;
      ACTIVITY_LOG_SETTING|ENTRA_SETTING) re='^[A-Za-z0-9_-]{1,64}$' ;;
      *_CREATED) re='^(yes|no)$' ;;
      GITHUB_REPO) re='^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$' ;;
      GITHUB_ENVIRONMENT) re='^[A-Za-z0-9_.-]{1,255}$' ;;
      DAILY_WATCH_REPOS) re='^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(,[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)*$' ;;
    esac
    printf '%s\n' "$v" | grep -Eq "$re" || die "$k in $CONFIG is not valid: '$v' (allowed: $re)"
  done
}

save_config() {
  local k
  umask 077
  { echo "# harness/azure/setup.sh answers. Gitignored: holds e-mail addresses and phone numbers."
    for k in $KEYS; do printf "%s='%s'\n" "$k" "$(get "$k" | sed "s/'//g")"; done; } > "$CONFIG"
}

TTY=/dev/tty
# No questions: with --yes, with --dry-run --config F (a dry run changes nothing, so the answers in F
# are enough), or when stdin is not a terminal. A required answer that is missing then stops with
# the key to set instead of waiting for input.
NOASK=0
if [ "$YES" = 1 ] || { [ "$DRY" = 1 ] && [ "$CONFIG_GIVEN" = 1 ]; } || [ ! -t 0 ]; then NOASK=1; fi
ask() {  # ask KEY "question" default [validator-regex] [help]
  local key="$1" q="$2" def cur ans re="${4:-}"
  cur="$(get "$key")"; def="${cur:-$3}"
  if [ "$NOASK" = 1 ]; then
    if [ -n "$re" ] && ! printf '%s\n' "$def" | grep -Eq "$re"; then
      die "$key is missing or not valid in $CONFIG (no terminal to ask: ${q})"
    fi
    put "$key" "$def"; return
  fi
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
  if [ "$NOASK" = 1 ] && [ ! -f "$CONFIG" ]; then die "no terminal to ask and no answers: $CONFIG not found (copy setup.env.example)"; fi
  [ "$NOASK" = 0 ] && say "Answers are saved to $CONFIG. Press Enter to keep the value in brackets, '-' for empty."
  collect_place
  ask EMAILS "Alert e-mail addresses, comma separated (all three action groups)" "" '^$|^[^ ,@]+@[^ ,@]+(,[^ ,@]+@[^ ,@]+)*$'
  ask PAGE_SMS "On-call SMS numbers, countrycode:number, comma separated (e.g. 1:XXXXXXXXXX, with your own country code)" "" '^$|^[0-9]{1,3}:[0-9]{6,14}(,[0-9]{1,3}:[0-9]{6,14})*$' \
      "Number without the leading 0. Azure sends an SMS at most once every 5 minutes per number."
  ask PAGE_VOICE "On-call voice numbers (same format)" "$(get PAGE_SMS)" '^$|^[0-9]{1,3}:[0-9]{6,14}(,[0-9]{1,3}:[0-9]{6,14})*$'
  ask BACKUP_SMS "Backup SMS numbers (paged by the escalation only)" "" '^$|^[0-9]{1,3}:[0-9]{6,14}(,[0-9]{1,3}:[0-9]{6,14})*$'
  ask BACKUP_VOICE "Backup voice numbers" "$(get BACKUP_SMS)" '^$|^[0-9]{1,3}:[0-9]{6,14}(,[0-9]{1,3}:[0-9]{6,14})*$'
  ask GITHUB_REPO "GitHub repository (owner/name)" "$(gh repo view --json nameWithOwner -q .nameWithOwner 2>/dev/null || true)" '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'
  [ -n "$(get GITHUB_ENVIRONMENT)" ] || put GITHUB_ENVIRONMENT harness-main
  printf '%s\n' "$(get GITHUB_ENVIRONMENT)" | grep -Eq '^[A-Za-z0-9_.-]+$' || die "GITHUB_ENVIRONMENT: letters, digits, '.', '_' and '-' only"
  # A second install in this subscription: its W-4 already watches the whole subscription's
  # Activity Log, so this install defaults to no Activity Log rules of its own (they would page twice).
  local act_default=yes
  [ -n "$(other_w4)" ] && act_default=no
  ask RECOMMENDED "Use the recommended settings? (rules every 15 minutes, Activity Log $( [ "$act_default" = yes ] && echo 'and Entra audit export' || echo 'export off (another install watches it), Entra audit export'), missed-run and security rules on, harness rows kept 365 days, no Teams, no escalation)" "yes" "$yesno" \
      "No: answer each setting. Every setting can also be set in $CONFIG (see setup.env.example)."
  if [ "$NOASK" = 1 ] || [ "$(get RECOMMENDED)" = no ]; then
    ask FREQUENCY_MINUTES "Alert rule frequency in minutes: 5 (about USD 1.50 per rule a month), 10, or 15 (about USD 0.50)" "15" '^(5|10|15)$' \
        "15 means an alert can arrive up to 15 minutes later."
    ask RETENTION_DAYS "Workspace default retention in days (AzureActivity, AuditLogs; 30 included in the price)" "30" "$days30_730"
    ask HARNESS_TABLE_RETENTION_DAYS "Days to keep harness rows (HarnessResults_CL; beyond 31 days about USD 0.10 per GB a month)" "$(table_days_default)" "$days30_730" \
        "Harness rows are small (well under 1 GB a year per repo), so a year costs cents. Trend panels need the history."
    ask USE_TEAMS "Post alerts to Teams through a Logic App (needs a Teams Workflows webhook URL)" "no" "$yesno"
    ask PIPELINE_CALLER_IDS "Deploy pipeline identities for W-3 (object or app ids, comma separated)" "" '^$|^[-0-9a-fA-F,]+$' \
        "Deploys by any other identity page (W-3). Empty: every App Service deploy pages. See harness/azure/estate/README.md."
    ask ACTIVITY_LOG_EXPORT "Export the subscription Activity Log to the workspace" "$act_default" "$yesno"
    ask ENTRA_EXPORT "Export Entra audit logs (needs Security Administrator or Global Administrator)" "yes" "$yesno" \
        "AuditLogs export works on Entra ID Free. Without it, rules W-1, W-2, N-4 and N-8 are not created."
    if [ "$(get ENTRA_EXPORT)" = yes ]; then
      ask ENTRA_SIGNIN_LOGS "Also export SignInLogs (needs Entra ID P1 or P2, more ingestion cost)" "no" "$yesno"
    else put ENTRA_SIGNIN_LOGS no; fi
    ask ESCALATION "Deploy the escalation Logic App (page the backup when nobody acknowledges)" "no" "$yesno"
    [ "$(get ESCALATION)" = yes ] && ask ESCALATION_WAIT_MINUTES "Minutes to wait for an acknowledgement" "15" '^([5-9]|[1-5][0-9]|60)$'
    ask MISSED_RUN_RULES "Turn on the missed-run rules now (they fire once until GitHub sends its first rows)" "yes" "$yesno"
    ask SECURITY_ALERT_RULES "Rules for open critical or high findings and overdue items (3 rules, about USD 1.50 a month)" "yes" "$yesno"
  else
    # Recommended: an answer already in setup.env is kept; only empty settings get the default.
    put_default FREQUENCY_MINUTES 15; put_default RETENTION_DAYS 30; put_default HARNESS_TABLE_RETENTION_DAYS "$(table_days_default)"
    put_default USE_TEAMS no; put_default ACTIVITY_LOG_EXPORT "$act_default"; put_default ENTRA_EXPORT yes
    put_default ENTRA_SIGNIN_LOGS no; put_default ESCALATION no; put_default MISSED_RUN_RULES yes; put_default SECURITY_ALERT_RULES yes
  fi
  # Only from setup.env (not asked): AzureActivity retention; empty leaves the workspace default.
  printf '%s\n' "$(get HARNESS_ACTIVITY_RETENTION_DAYS)" | grep -Eq "^$|$days30_730" || die "HARNESS_ACTIVITY_RETENTION_DAYS must be empty or 30 to 730"
  [ -n "$(get ESCALATION_WAIT_MINUTES)" ] || put ESCALATION_WAIT_MINUTES 15
  # The webhook URL is a bearer secret: it is only ever tested with ${TEAMS_WEBHOOK_URL:+set} (a
  # shell trace, bash -x, shows "set", never the URL), exported, and read by the Python that writes
  # the mode-600 parameters file (monitoring_params). It is never an argument of any command.
  if [ "$(get USE_TEAMS)" = yes ] && [ -z "${TEAMS_WEBHOOK_URL:+set}" ]; then
    # A dry run only shows the plan: it needs no webhook URL.
    [ "$NOASK" = 1 ] && [ "$DRY" = 1 ] && TEAMS_WEBHOOK_URL="(not needed for a dry run)"
    [ "$NOASK" = 1 ] && [ -z "${TEAMS_WEBHOOK_URL:+set}" ] && die "USE_TEAMS=yes needs TEAMS_WEBHOOK_URL in the environment when nothing is asked"
    if [ -z "${TEAMS_WEBHOOK_URL:+set}" ]; then
      printf 'Teams Workflows webhook URL (hidden, not saved): ' > "$TTY"; IFS= read -rs TEAMS_WEBHOOK_URL < "$TTY"; echo > "$TTY"
    fi
  fi
  [ -n "${TEAMS_WEBHOOK_URL+set}" ] || TEAMS_WEBHOOK_URL=""
  export TEAMS_WEBHOOK_URL
  [ "$(get USE_TEAMS)" = yes ] && [ -z "${TEAMS_WEBHOOK_URL:+set}" ] && die "USE_TEAMS=yes but no webhook URL: an empty URL would silently skip the Teams Logic App"
  [ "$DRY" = 1 ] || save_config
}

put_default() { [ -n "$(get "$1")" ] || put "$1" "$2"; }

# Subscription, resource group and region. The subscription is the current az one unless setup.env
# names one (always shown in the plan). The region is asked only for a new resource group.
# 3.3.0 (M26): with nobody to ask (--yes, no terminal), the subscription and the resource group
# come from setup.env only: never the az default subscription or "rg-harness" by default. A
# tenant in setup.env that is not the subscription's tenant stops setup (another sign-in).
place_subscription() {
  if [ -z "$(get SUBSCRIPTION_ID)" ]; then
    [ "$NOASK" = 1 ] && die "SUBSCRIPTION_ID is missing in $CONFIG (no terminal to ask); setup never takes the current az subscription without asking. Set it in $CONFIG"
    local cur; cur="$(az account show --query id -o tsv 2>/dev/null || true)"
    az account list --query "[?state=='Enabled'].{name:name, id:id}" -o tsv 2>/dev/null | sed 's/^/   /' > "$TTY" || true
    ask SUBSCRIPTION_ID "Subscription id" "$cur" '^[0-9a-f-]{36}$'
  fi
  printf '%s\n' "$(get SUBSCRIPTION_ID)" | grep -Eq '^[0-9a-f-]{36}$' || die "SUBSCRIPTION_ID is not a subscription id"
  local t; t="$(az account show --subscription "$(get SUBSCRIPTION_ID)" --query tenantId -o tsv 2>/dev/null || true)"
  [ -n "$t" ] || die "subscription $(get SUBSCRIPTION_ID) is not visible to the signed-in account (az login to its tenant)"
  if [ -n "$(get TENANT_ID)" ] && [ "$(lc "$(get TENANT_ID)")" != "$(lc "$t")" ]; then
    die "TENANT_ID in $CONFIG is $(get TENANT_ID), but subscription $(get SUBSCRIPTION_ID) is in tenant $t: signed in to another tenant? Nothing changed"
  fi
  put TENANT_ID "$t"
}
collect_place() {
  place_subscription
  put_default WORKSPACE_MODE new
  if [ "$(get WORKSPACE_MODE)" = existing ]; then
    # Only from setup.env: an existing workspace elsewhere (WORKSPACE_ID); its group holds the install.
    ask WORKSPACE_ID "Existing workspace resource id" "" '^/subscriptions/.+/resourceGroups/.+/providers/Microsoft.OperationalInsights/workspaces/.+$'
    local wid; wid="$(get WORKSPACE_ID)"
    put RESOURCE_GROUP "$(printf '%s' "$wid" | awk -F/ '{print $5}')"
    put WORKSPACE_NAME "${wid##*/}"
    put LOCATION "$(az monitor log-analytics workspace show $(S) --ids "$wid" --query location -o tsv)"
    return
  fi
  [ -n "$(get RESOURCE_GROUP)" ] || [ "$NOASK" = 0 ] || die "RESOURCE_GROUP is missing in $CONFIG (no terminal to ask); setup never takes rg-harness by default. Set it in $CONFIG"
  ask RESOURCE_GROUP "Resource group (created if missing; every other name is derived from it)" "rg-harness" '^[-A-Za-z0-9_.()]{1,90}$'
  RG_LOCATION="$(az group show $(S) -n "$(get RESOURCE_GROUP)" --query location -o tsv 2>/dev/null || true)"
  if [ -n "$RG_LOCATION" ]; then put LOCATION "$RG_LOCATION"
  else ask LOCATION "Region for the new resource group (all resources)" "eastus" '^[a-z0-9]+$'; fi
}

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

# Retention is never lowered without --lower-retention: shrinking it deletes rows. The current
# workspace and HarnessResults_CL retention are read (read only); an empty setting takes the
# current value (this is how --adopt records it), a lower one is raised to it.
retention_guard() {
  RETENTION_NOTES=""
  local cur_ws cur_tab want
  cur_ws="$(az monitor log-analytics workspace show $(S) -g "$RG" -n "$WS" --query retentionInDays -o tsv 2>/dev/null || true)"
  cur_tab="$(az monitor log-analytics workspace table show $(S) -g "$RG" --workspace-name "$WS" -n HarnessResults_CL --query retentionInDays -o tsv 2>/dev/null || true)"
  case "$cur_ws" in ''|*[!0-9]*) cur_ws="" ;; esac
  case "$cur_tab" in ''|*[!0-9]*) cur_tab="" ;; esac
  if [ -n "$cur_ws" ] && [ "$(get WORKSPACE_MODE)" != existing ]; then
    want="$(get RETENTION_DAYS)"
    if [ -z "$want" ]; then put RETENTION_DAYS "$cur_ws"
    elif [ "$want" -lt "$cur_ws" ] && [ "$LOWER_RETENTION" = 0 ]; then
      put RETENTION_DAYS "$cur_ws"
      RETENTION_NOTES="$RETENTION_NOTES
   Workspace retention stays $cur_ws days (setup.env asks for $want; --lower-retention to shrink it, which deletes older rows)."
    fi
  fi
  if [ -n "$cur_tab" ]; then
    want="$(get HARNESS_TABLE_RETENTION_DAYS)"
    if [ -z "$want" ]; then put HARNESS_TABLE_RETENTION_DAYS "$(( cur_tab > $(table_days_default) ? cur_tab : $(table_days_default) ))"
    elif [ "$want" -lt "$cur_tab" ] && [ "$LOWER_RETENTION" = 0 ]; then
      put HARNESS_TABLE_RETENTION_DAYS "$cur_tab"
      RETENTION_NOTES="$RETENTION_NOTES
   HarnessResults_CL retention stays $cur_tab days (setup.env asks for $want; --lower-retention to shrink it, which deletes older rows)."
    fi
  fi
  [ -z "$RETENTION_NOTES" ] || say "NOTE: retention is not lowered:$RETENTION_NOTES"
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
    if [ "$k" = DASHBOARD_NAME ]; then printf '    %-24s %-44s %s\n' "$label" "$DASHBOARD, -health, -activity" "$(src_of "$k")"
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

entra_url() { ENTRA_URL="https://management.azure.com/providers/microsoft.aadiam/diagnosticSettings/$ENTRA_NAME?api-version=2017-04-01"; }
ENTRA_LIST_URL="https://management.azure.com/providers/microsoft.aadiam/diagnosticSettings?api-version=2017-04-01"

lc() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

# Resource groups of other harness installs in this subscription (their W-4, old or new name).
other_w4() {
  az resource list $(S) --resource-type Microsoft.Insights/scheduledQueryRules \
    --query "[?(name=='harness-w4-diagnostic-settings-changed' || ends_with(name, '-w4-monitoring-changed')) && resourceGroup!='$(get RESOURCE_GROUP)'].resourceGroup" \
    -o tsv 2>/dev/null | sort -u | tr '\n' ' ' || true
}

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

# 3.3.1 (AZ-3, decision 8): every rule fires into an action group, so a group with no receiver is a
# silent install. The page group (W-1 to W-6, KEV) must have an SMS or voice number: e-mail alone
# does not wake anyone. The notify group (missed-run, findings, W-4b/W-4c) must reach someone by
# e-mail or Teams. A placeholder address (RFC 2606 and 6761 names: example.com/.net/.org, *.example,
# *.invalid, *.test, *.localhost), as in setup.env.example, reaches nobody and is refused too.
# Escalation with no backup number pages the same people again: a warning. Full run only.
placeholder_domains() {  # placeholder_domains "a@b,c@d": the placeholder domains in the list, one per line
  printf '%s\n' "$1" | tr ',' '\n' | awk -F@ 'NF > 1 { d = tolower($NF)
    if (d ~ /(^|\.)(example|invalid|test|localhost)$/ || d ~ /(^|\.)example\.(com|net|org)$/) print d }' | sort -u
}
receiver_check() {  # sets RECEIVER_PROBLEMS (refusals) and RECEIVER_WARNINGS
  RECEIVER_PROBLEMS=""; RECEIVER_WARNINGS=""
  local bad
  bad="$(placeholder_domains "$(get EMAILS)" | tr '\n' ' ' | sed 's/ $//')"
  if [ -n "$bad" ]; then
    RECEIVER_PROBLEMS="$RECEIVER_PROBLEMS
   EMAILS holds a placeholder address (at $bad), which nobody receives: set the real addresses in $CONFIG."
  fi
  if [ -z "$(get PAGE_SMS)$(get PAGE_VOICE)" ]; then
    RECEIVER_PROBLEMS="$RECEIVER_PROBLEMS
   The page group $(get AG_PAGE_NAME) has no SMS or voice number (PAGE_SMS, PAGE_VOICE): its alerts (W-1 to W-6,
   overdue KEV) would wake nobody. Set at least one on-call number in $CONFIG."
  fi
  if [ -z "$(get EMAILS)" ] && [ "$(get USE_TEAMS)" != yes ]; then
    RECEIVER_PROBLEMS="$RECEIVER_PROBLEMS
   The notify group $(get AG_NOTIFY_NAME) has no e-mail address and no Teams (EMAILS, USE_TEAMS): missed-run,
   open finding and source-silent alerts would reach nobody. Set EMAILS, or USE_TEAMS='yes'."
  fi
  if [ "$(get ESCALATION)" = yes ] && [ -z "$(get BACKUP_SMS)$(get BACKUP_VOICE)" ]; then
    RECEIVER_WARNINGS="$RECEIVER_WARNINGS
WARNING: ESCALATION='yes' but BACKUP_SMS and BACKUP_VOICE are empty: an unacknowledged page escalates to the
   backup group $(get AG_BACKUP_NAME), which then holds only the same e-mail addresses. Set a backup number."
  fi
}

b_text() {  # b_text FOREIGN KEY WHAT SUFFIX: the plan's B1/B2 state
  if [ -n "$1" ] && [ "$(get "$2")" = yes ]; then
    printf 'not created: setting %s (not this install'"'"'s) already sends %s here; used as the source, never changed or deleted' "$1" "$3"
  else printf '%s%s' "$(get "$2")" "$( [ "$(get "$2")" = yes ] && printf '%s' "$4")"; fi
}

plan() {
  step "Plan (subscription $SUB, tenant $(get TENANT_ID))"
  print_names
  cat <<EOF
 A  Resource group $RG ($LOC$( [ -n "$RG_EXISTS" ] && echo ', exists' || echo ', new')) and workspace $WS, $(get RETENTION_DAYS) days default retention$( [ "$(get WORKSPACE_MODE)" = existing ] && echo ' (existing workspace, kept)')
 B1 Activity Log export to the workspace (subscription diagnostic setting $ACT_NAME): $(b_text "$ACT_FOREIGN" ACTIVITY_LOG_EXPORT "the Activity Log" "")
 B2 Entra export, diagnostic setting $ENTRA_NAME: $(b_text "$ENTRA_FOREIGN" ENTRA_EXPORT AuditLogs " (AuditLogs$( [ "$(get ENTRA_SIGNIN_LOGS)" = yes ] && echo ', SignInLogs'); categories already on stay on)")
 C  harness/azure/estate/alerts.bicep: action groups $(get AG_PAGE_NAME), $(get AG_BACKUP_NAME), $(get AG_NOTIFY_NAME),
    rules every $(get FREQUENCY_MINUTES) minutes: Entra (W-1, W-2, N-4, N-8): $ENTRA_RULES$( [ -n "$ENTRA_SOURCE" ] && echo " (the workspace already receives AuditLogs from setting $ENTRA_SOURCE)"), AzureActivity (W-3, W-4, N-5, N-6): $ACTIVITY_RULES$( [ -n "$ACTIVITY_SOURCE" ] && [ "$(get ACTIVITY_LOG_EXPORT)" = no ] && echo " (the workspace already receives the Activity Log from setting $ACTIVITY_SOURCE)"),
    Teams Logic App: $(get USE_TEAMS)
      e-mail: $(mask "$(get EMAILS)")   page SMS: $(mask "$(get PAGE_SMS)")   page voice: $(mask "$(get PAGE_VOICE)")
      backup SMS: $(mask "$(get BACKUP_SMS)")   backup voice: $(mask "$(get BACKUP_VOICE)")
 E0 GitHub $(env_text) (before E1)
 E1 Managed identity $ID_NAME and its federated credential for environment $ENVN of $REPO
    (subject read from GitHub: $(oidc_subject 2>/dev/null || echo '(could not read)'))
 D  harness/azure/core/results.bicep: table HarnessResults_CL (schema $SCHEMA_TARGET, kept $TABLE_DAYS days), DCR $DCR_NAME, Grafana dashboards
    "$DASHBOARD", "$DASH_HEALTH", "$DASH_ACTIVITY" (Azure Monitor dashboards with Grafana, free), harness rules (missed-run rules on: $(get MISSED_RUN_RULES);
    open critical or high finding or scheduled check in ERROR, overdue item, overdue KEV item: $(get SECURITY_ALERT_RULES)), Monitoring Metrics Publisher for $ID_NAME on the DCR only
    missed-run rules per repo, expected repos: $(expected_repos | tr '\n' ' ')$( [ -n "$(get DAILY_WATCH_REPOS)" ] && echo "(watch once a day: $(get DAILY_WATCH_REPOS))")
    AzureActivity retention: $( [ -n "$(get HARNESS_ACTIVITY_RETENTION_DAYS)" ] && echo "$(get HARNESS_ACTIVITY_RETENTION_DAYS) days" || echo 'not changed (workspace default)')
 C2 Escalation Logic App $LA_ESC (wait $(get ESCALATION_WAIT_MINUTES) min), Monitoring Reader on the
    subscription and Monitoring Metrics Publisher on the DCR for its own identity, and a metric alert that pages
    the backup when one of its runs fails: $(get ESCALATION)
 E2 GitHub $REPO: variables $VAR_TEXT,
    HARNESS_AZURE_SCHEMA=$SCHEMA_TARGET (after D succeeds)
    HARNESS_AZURE_SCHEMA=$SCHEMA_TARGET also on the other connected repos: $(other_repos_text)
Cost: about $nrules alert rules x USD $per + $nmissed hourly missed-run rules x USD 0.50 + $nsec hourly overdue rules x USD 0.50
+ $nsilent hourly source-silent rules x USD 0.50
= USD $(python3 -I -c "print(f'{$nrules*$per+($nmissed+$nsec+$nsilent)*0.5:.2f}')") per month, plus Log Analytics ingestion (small for the harness; AuditLogs and AzureActivity
depend on the tenant), harness rows kept $TABLE_DAYS days (beyond 31 days about USD 0.10 per GB a month, cents for the harness)
and a few cents for Logic App runs.
Side effects: each action group sends a "you were added" e-mail or SMS to every receiver. Deploying
writes alert rules, action groups, the DCR, the table, Logic Apps and the federated credential, which
rule W-4 (sev 0, page) reports once its own rule exists.
EOF
  if [ "$ACTIVITY_RULES" = no ]; then
    say "WARNING: no Activity Log reaches $WS (ACTIVITY_LOG_EXPORT=no and no subscription setting sends it there):"
    say "   W-3, W-4, N-5 and N-6 are not created; they could never fire. Export later (ACTIVITY_LOG_EXPORT='yes') to add them."
  fi
  if [ -n "${STALE_NAMES// /}" ]; then
    say " C3 DELETE existing alert rules that can never fire (no Activity Log or AuditLogs reaches $WS; --remove-stale-rules):"
    say "   $STALE_NAMES"
  fi
  if [ -n "$STALE_PROBLEMS" ]; then
    say "REFUSED: alert rules whose source has gone would be left unable to fire:$STALE_PROBLEMS"
  fi
  if [ -n "$(get DASHBOARD_NAME)" ] && rg_has "$(get DASHBOARD_NAME)" Microsoft.Dashboard/dashboards; then
    say "NOTE: dashboard $(get DASHBOARD_NAME) (Action needed before 3.3.1) is replaced by $DASHBOARD and is not deleted:"
    say "   delete it in the portal once $DASHBOARD works (teardown removes it too: it carries harness-install=$STEM)."
  fi
  if [ -n "${STALE_KEPT// /}" ]; then
    say "NOTE: rules$STALE_KEPT are not deployed, and existing ones are kept: the diagnostic settings could not be read."
  fi
  if [ -n "${OTHER_W4// /}" ]; then
    say "WARNING: another harness install in this subscription (resource group: $OTHER_W4) has W-4, a"
    say "   subscription-wide AzureActivity rule (sev 0, pages). This deploy writes alert rules, action groups and"
    say "   diagnostic settings, so that install's on-call is paged. Tell them first, or have them disable its"
    say "   W-4 rule (monitoring or diagnostic settings changed) for the deploy and turn it back on after."
  fi
  [ -z "$RECEIVER_WARNINGS" ] || say "${RECEIVER_WARNINGS#?}"
  if [ -n "$RECEIVER_PROBLEMS" ]; then
    say "REFUSED: alerts would reach nobody:$RECEIVER_PROBLEMS"
  fi
  if [ -n "$NAME_PROBLEMS" ]; then
    say "REFUSED: names of the existing install are not clear:$NAME_PROBLEMS"
  fi
  if [ -n "$EXPORT_PROBLEMS" ]; then
    say "REFUSED: this would redirect another install's export:$EXPORT_PROBLEMS"
  fi
  if [ -n "$VAR_PROBLEMS" ]; then
    say "REFUSED: GitHub variables that are not this install's:$VAR_PROBLEMS"
  fi
}

oidc_subject() {
  "$ROOT/harness/github/repo-baseline/repo-baseline" oidc --repo "$REPO" --environment "$ENVN" --subject-only
}

csv_json() {  # csv_json "a,b" -> ["a","b"]
  python3 -I -c 'import json,sys; print(json.dumps([x.strip() for x in sys.argv[1].split(",") if x.strip()]))' "$1"
}

# ------------------------------------------------------------------------------------- stages
# 3.3.1 (item 18): a re-run's stage A sometimes fails once with "Operation returned an invalid status
# 'Not Found'" and works when run again. Each of its calls is retried once, after 30 seconds. Per
# command, not per stage: a function called in an || list runs without set -e.
retry_once() {
  "$@" && return 0
  say "   failed; retrying once in 30 seconds"
  sleep 30
  "$@"
}
stage_a() {
  step "A  resource group and workspace"
  if [ "$(get WORKSPACE_MODE)" = existing ]; then
    retry_once az monitor log-analytics workspace show $(S) -g "$RG" -n "$WS" --query provisioningState -o tsv
    return
  fi
  # An existing group is left as it is (its tags may be someone else's); a new one gets the tags.
  [ -n "$RG_EXISTS" ] || retry_once az group create $(S) -n "$RG" -l "$LOC" --tags harness=setup $TAGS_CLI -o none
  retry_once az monitor log-analytics workspace create $(S) -g "$RG" -n "$WS" -l "$LOC" --retention-time "$(get RETENTION_DAYS)" \
    --tags $TAGS_CLI --query provisioningState -o tsv
}

stage_b() {
  if [ "$(get ACTIVITY_LOG_EXPORT)" = yes ] && [ -n "$ACT_FOREIGN" ]; then
    say "B1 skipped: setting $ACT_FOREIGN (not this install's) already sends the Activity Log to $WS"
  elif [ "$(get ACTIVITY_LOG_EXPORT)" = yes ]; then
    step "B1 Activity Log export"
    local had; had="$(export_target "$SUB_EXPORTS" "$ACT_NAME")"
    az deployment sub create $(S) -n "$ACT_NAME" -l "$LOC" -f "$ROOT/harness/azure/estate/activity-log.bicep" \
      -p workspaceId="$WS_ID" settingName="$ACT_NAME" --query properties.provisioningState -o tsv
    # Recorded so teardown deletes only an export this install created (3.3.0, I12).
    [ -n "$had" ] || { put ACTIVITY_LOG_SETTING_CREATED yes; save_config; }
  fi
  if [ "$(get ENTRA_EXPORT)" = yes ] && [ -n "$ENTRA_FOREIGN" ]; then
    say "B2 skipped: Entra setting $ENTRA_FOREIGN (not this install's) already sends to $WS; it is never changed"
  elif [ "$(get ENTRA_EXPORT)" = yes ]; then
    step "B2 Entra export (az rest PUT, tenant level, no elevated access needed)"
    local body cur had; body="$(mktemp)"; cur="$(mktemp)"
    had="$(export_target "$ENTRA_EXPORTS" "$ENTRA_NAME")"
    # An existing setting keeps every category that is on (3.3.0, I12): the PUT replaces the whole
    # setting, so a body with AuditLogs alone would switch off sign-in and risk logs tenant-wide.
    if [ -n "$had" ]; then
      az rest --method get --url "$ENTRA_URL" -o json > "$cur" 2>/dev/null \
        || { rm -f "$body" "$cur"; die "B2: could not read Entra setting $ENTRA_NAME before changing it; nothing changed"; }
    else printf '{}' > "$cur"; fi
    python3 -I - "$WS_ID" "$(get ENTRA_SIGNIN_LOGS)" "$cur" > "$body" <<'PY'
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
    rm -f "$cur"
    if ! az rest --method put --url "$ENTRA_URL" --body @"$body" --query name -o tsv; then
      say "   Entra export failed. Needs Security Administrator or Global Administrator. SignInLogs need Entra ID P1."
      say "   Portal: Entra admin centre > Monitoring and health > Diagnostic settings (harness/docs/SETUP-GUIDE.md 2.3)."
      rm -f "$body"; return 1
    fi
    rm -f "$body"
    [ -n "$had" ] || { put ENTRA_SETTING_CREATED yes; save_config; }
  fi
}

monitoring_params() {  # $1 = escalation yes|no; writes a temporary parameters file (mode 600), prints its path.
  # The Teams webhook URL goes into this file from the exported TEAMS_WEBHOOK_URL, never onto a command line.
  local f; f="$(mktemp)"; chmod 600 "$f"
  P_EMAILS="$(get EMAILS)" P_PAGE_SMS="$(get PAGE_SMS)" P_PAGE_VOICE="$(get PAGE_VOICE)" P_BACKUP_SMS="$(get BACKUP_SMS)" \
  P_BACKUP_VOICE="$(get BACKUP_VOICE)" P_TEAMS="$(get USE_TEAMS)" P_WAIT="$(get ESCALATION_WAIT_MINUTES)" \
  P_CALLERS="$(get PIPELINE_CALLER_IDS)" P_ACTIVITY="${ACTIVITY_RULES:-yes}" P_FREQ="$(get FREQUENCY_MINUTES)" \
  P_WS="$WS" P_LOC="$LOC" P_ESC="$1" P_DCR_EP="${DCR_ENDPOINT:-}" P_DCR_IMM="${DCR_IMMUTABLE_ID:-}" P_DCR_ID="${DCR_RESOURCE_ID:-}" \
  P_ENTRA="${ENTRA_RULES:-$(get ENTRA_EXPORT)}" P_STEM="$STEM" P_STYLE="$(get RULE_NAMES)" P_AG_PAGE="$(get AG_PAGE_NAME)" \
  P_AG_BACKUP="$(get AG_BACKUP_NAME)" P_AG_NOTIFY="$(get AG_NOTIFY_NAME)" P_LA_TEAMS="$(get LOGIC_TEAMS_NAME)" P_LA_ESC="$LA_ESC" \
  python3 -I - "$f" <<'PY'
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
    "installStem": E["P_STEM"], "ruleNameStyle": E["P_STYLE"], "pageActionGroupName": E["P_AG_PAGE"],
    "backupActionGroupName": E["P_AG_BACKUP"], "notifyActionGroupName": E["P_AG_NOTIFY"],
    "teamsLogicAppName": E["P_LA_TEAMS"], "escalationLogicAppName": E["P_LA_ESC"],
    "tags": {"workload": "security-harness", "harness-install": E["P_STEM"], "managed-by": "harness-setup"},
}
if E["P_TEAMS"] == "yes":
    p["teamsWebhookUrl"] = E.get("TEAMS_WEBHOOK_URL", "")
json.dump({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
           "contentVersion": "1.0.0.0", "parameters": {k: {"value": v} for k, v in p.items()}}, open(sys.argv[1], "w"), indent=1)
PY
  printf '%s' "$f"
}

# 3.3.1 (AZ-6): the page action group is a full PUT, so a deploy with escalation off removes the
# escalation receiver from it. Only a brand-new install (no harness-results yet: the escalation's
# role on the DCR needs the DCR) deploys it off first and on after stage D; a re-run reads the
# existing DCR outputs and deploys it on from the start. While it is off, a stop says so.
results_outputs() {  # DCR_ENDPOINT, DCR_IMMUTABLE_ID, DCR_RESOURCE_ID of an existing harness-results, or empty
  DCR_ENDPOINT="$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.dcrEndpoint.value -o tsv 2>/dev/null || true)"
  DCR_IMMUTABLE_ID="$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.dcrImmutableId.value -o tsv 2>/dev/null || true)"
  DCR_RESOURCE_ID="$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.dcrResourceId.value -o tsv 2>/dev/null || true)"
}
ESC_OFF=no
escalation_notice() {  # on exit: a run that stopped while the escalation receiver was detached says so
  [ "$ESC_OFF" = yes ] || return 0
  say ""
  say "WARNING: escalation is OFF: setup stopped before its last stage C, so the page group $(get AG_PAGE_NAME) has no"
  say "   escalation receiver and an unacknowledged page reaches no backup. Run setup.sh again to finish."
}

stage_c() {  # $1 = escalation yes|no
  step "C  action groups and identity rules$( [ "$1" = yes ] && echo ', escalation Logic App')"
  local pf; pf="$(monitoring_params "$1")"; TMPFILES="$TMPFILES $pf"
  az deployment group create $(S) -g "$RG" -n harness-monitoring -f "$ROOT/harness/azure/estate/alerts.bicep" \
    -p @"$pf" --query properties.provisioningState -o tsv
  PAGE_AG="$(az deployment group show $(S) -g "$RG" -n harness-monitoring --query properties.outputs.pageActionGroupId.value -o tsv)"
  NOTIFY_AG="$(az deployment group show $(S) -g "$RG" -n harness-monitoring --query properties.outputs.notifyActionGroupId.value -o tsv)"
}

fic_name() {  # federated credential name for repo $1 (owner/name) and environment $2
  # 3.3.0 final (R3-18): with 8 characters of a hash of "owner/name:environment", so a-b/c and
  # a/b-c (both github-a-b-c-...) get two names and the second never replaces the first one's subject.
  local n h
  h="$(printf '%s:%s' "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" "$2" | python3 -I -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()[:8])')"
  n="github-$(printf '%s-%s' "${1/\//-}" "$2" | tr -c 'A-Za-z0-9_-' '-')"
  printf '%s-%s' "${n:0:110}" "$h"
}
fic_for_subject() {  # fic_for_subject SUBJECT: the name of the credential on the identity that has it, or nothing
  az identity federated-credential list $(S) -g "$RG" --identity-name "$ID_NAME" --query "[].[name, subject]" -o tsv 2>/dev/null \
    | awk -F'\t' -v s="$1" '$2 == s {print $1; exit}'
}

stage_e1() {
  step "E1 managed identity and federated credential"
  az identity create $(S) -g "$RG" -n "$ID_NAME" -l "$LOC" --tags $TAGS_CLI -o none
  CLIENT_ID="$(az identity show $(S) -g "$RG" -n "$ID_NAME" --query clientId -o tsv)"
  PRINCIPAL_ID="$(az identity show $(S) -g "$RG" -n "$ID_NAME" --query principalId -o tsv)"
  add_fic
}

add_fic() {  # the federated credential for $REPO and $ENVN on identity $ID_NAME
  local subject; subject="$(oidc_subject)" || die "could not read the OIDC subject for $REPO (gh signed in?)"
  say "   subject: $subject"
  # One credential per repo and environment: several product repos can share the identity, and a
  # second repo must not overwrite the first one's credential (names allow letters, digits, - and _).
  # A credential that already has this subject keeps its name (an install from before the hashed
  # names): a second credential with the same issuer and subject is not created next to it.
  local fic; fic="$(fic_for_subject "$subject")"; fic="${fic:-$(fic_name "$REPO" "$ENVN")}"
  say "   credential: $fic"
  az identity federated-credential create $(S) -g "$RG" --identity-name "$ID_NAME" --name "$fic" \
    --issuer https://token.actions.githubusercontent.com --subject "$subject" --audiences api://AzureADTokenExchange -o none
}

register_dashboard_provider() {  # Azure Monitor dashboards with Grafana are Microsoft.Dashboard/dashboards resources
  az provider register $(S) --namespace Microsoft.Dashboard --wait -o none
}

# Three dashboards, all named from DASHBOARD_NAME (3.3.1, item 4): <name>-action ("Action needed"),
# <name>-health and <name>-activity; security-harness-action, -health and -activity by default. Before
# 3.3.1 the Action needed dashboard was <name> itself: a re-run creates <name>-action next to it
# (the plan names the old one; it is tagged with this install, so teardown removes it).
dashboard_names() {
  local base; base="$(get DASHBOARD_NAME)"
  DASHBOARD="${base:+$base-action}"; DASH_HEALTH="${base:+$base-health}"; DASH_ACTIVITY="${base:+$base-activity}"
  if [ "${#DASH_ACTIVITY}" -gt 30 ]; then
    die "DASHBOARD_NAME '$base' is too long: the derived dashboard $DASH_ACTIVITY is over 30 characters (use 21 or fewer)"
  fi
}

dashboard_url() {  # dashboard_url [NAME]: the portal URL of one dashboard (default: Action needed)
  printf 'https://portal.azure.com/#@%s/resource/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Dashboard/dashboards/%s' \
    "$(get TENANT_ID)" "$SUB" "$RG" "${1:-$DASHBOARD}"
}

dashboard_urls() {
  say "   Action needed:             $(dashboard_url "$DASHBOARD")"
  say "   Harness health:            $(dashboard_url "$DASH_HEALTH")"
  say "   Pull requests and Actions: $(dashboard_url "$DASH_ACTIVITY")"
}

stage_dashboard() {  # --only dashboard: the three dashboards on their own, nothing else
  step "D  Grafana dashboards $DASHBOARD, $DASH_HEALTH, $DASH_ACTIVITY (harness/azure/github/dashboards.bicep)"
  register_dashboard_provider
  az deployment group create $(S) -g "$RG" -n harness-dashboard -f "$ROOT/harness/azure/github/dashboards.bicep" \
    -p workspaceName="$WS" dashboardName="$DASHBOARD" healthDashboardName="$DASH_HEALTH" activityDashboardName="$DASH_ACTIVITY" \
    -p "dailyWatchRepos=$(csv_json "$(get DAILY_WATCH_REPOS)")" \
    -p "tags={\"workload\": \"security-harness\", \"harness-install\": \"$STEM\", \"managed-by\": \"harness-setup\"}" \
    --query properties.provisioningState -o tsv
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
  say "   Monitoring Metrics Publisher for $ID_NAME on $DCR_NAME"
}

deploy_results() {  # harness/azure/core/results.bicep, alerts to the action groups of harness-monitoring
  local pf; pf="$(mktemp)"; TMPFILES="$TMPFILES $pf"
  P_WS="$WS" P_LOC="$LOC" P_PAGE="${PAGE_AG:-}" P_NOTIFY="${NOTIFY_AG:-}" P_RET="$(get HARNESS_TABLE_RETENTION_DAYS)" P_RET_DEFAULT="$(table_days_default)" \
  P_ACT_RET="$(get HARNESS_ACTIVITY_RETENTION_DAYS)" P_SEC="$(get SECURITY_ALERT_RULES)" \
  P_FREQ="$(get FREQUENCY_MINUTES)" P_MISSED="$(get MISSED_RUN_RULES)" P_STEM="$STEM" P_STYLE="$(get RULE_NAMES)" \
  P_DCR="$DCR_NAME" P_DASH="$DASHBOARD" P_DASH_H="$DASH_HEALTH" P_DASH_A="$DASH_ACTIVITY" \
  P_EXPECTED="$(expected_repos | tr '\n' ',')" P_DAILY="$(get DAILY_WATCH_REPOS)" python3 -I - "$pf" <<'PY'
import json, os, sys
E = os.environ
def csv(v):
    return [x.strip() for x in v.split(",") if x.strip()]
p = {"workspaceName": E["P_WS"], "location": E["P_LOC"], "harnessPrincipalId": "",
     "pageActionGroupId": E["P_PAGE"], "notifyActionGroupId": E["P_NOTIFY"], "retentionDays": int(E["P_RET"] or E["P_RET_DEFAULT"]),
     "activityRetentionDays": int(E["P_ACT_RET"] or 0), "securityRulesEnabled": E["P_SEC"] != "no",
     "evaluationFrequencyMinutes": int(E["P_FREQ"]), "missedRunRulesEnabled": E["P_MISSED"] == "yes",
     "installStem": E["P_STEM"], "ruleNameStyle": E["P_STYLE"], "dcrName": E["P_DCR"], "dashboardName": E["P_DASH"],
     "healthDashboardName": E["P_DASH_H"], "activityDashboardName": E["P_DASH_A"],
     "expectedRepos": csv(E["P_EXPECTED"]), "dailyWatchRepos": csv(E["P_DAILY"]),
     "tags": {"workload": "security-harness", "harness-install": E["P_STEM"], "managed-by": "harness-setup"}}
json.dump({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
           "contentVersion": "1.0.0.0", "parameters": {k: {"value": v} for k, v in p.items()}}, open(sys.argv[1], "w"), indent=1)
PY
  az deployment group create $(S) -g "$RG" -n harness-results -f "$ROOT/harness/azure/core/results.bicep" -p @"$pf" \
    --query properties.provisioningState -o tsv
}

# ------------------------------------------------------------------------------------- GitHub environment
# The federated credential trusts every job that names environment $ENVN. Until that environment is
# limited to the default branch, any branch (anyone with write access) can get the Azure token and
# write rows: check rows that keep the missed-run rules quiet, or a page alert. So the limit is
# checked BEFORE any identity or credential is created (env_guard): a new environment is created
# limited to the default branch; an existing one with no limit, or one that allows more than the
# default branch, stops setup and is never changed here (repo-baseline manages its settings).
env_check() {  # read only: sets ENV_BRANCH and ENV_STATE (ok, new, empty, "refused: ..." or "unreadable: ...")
  local mode pol
  ENV_STATE=""
  ENV_BRANCH="$(gh api "repos/$REPO" -q .default_branch 2>/dev/null || true)"
  if [ -z "$ENV_BRANCH" ]; then ENV_STATE="unreadable: the default branch of $REPO could not be read (gh signed in as a repo admin?)"; return 0; fi
  if ! mode="$(gh api "repos/$REPO/environments/$ENVN" \
      -q '(.deployment_branch_policy // {}) | "\(.protected_branches // false) \(.custom_branch_policies // false)"' 2>&1)"; then
    case "$mode" in *"HTTP 404"*) ENV_STATE=new ;; *) ENV_STATE="unreadable: the environment could not be read" ;; esac
    return 0
  fi
  case "$mode" in
    "false true") ;;
    "true false") ENV_STATE="refused: it allows every protected branch, not only $ENV_BRANCH"; return 0 ;;
    *) ENV_STATE="refused: it has no deployment branch limit, so any branch can use it"; return 0 ;;
  esac
  if ! pol="$(gh api "repos/$REPO/environments/$ENVN/deployment-branch-policies?per_page=100" \
      -q '.branch_policies[] | "\(.type // "branch"):\(.name)"' 2>/dev/null)"; then
    ENV_STATE="unreadable: its deployment branch policies could not be read"; return 0
  fi
  if [ -z "$pol" ]; then ENV_STATE=empty
  elif [ "$pol" = "branch:$ENV_BRANCH" ]; then ENV_STATE=ok
  else ENV_STATE="refused: it allows more than $ENV_BRANCH ($(printf '%s' "$pol" | tr '\n' ' ' | sed 's/ $//'))"; fi
}

env_text() {  # one line for the plan
  env_check
  case "$ENV_STATE" in
    ok) printf 'environment %s exists, limited to %s' "$ENVN" "$ENV_BRANCH" ;;
    new) printf 'environment %s is created first, limited to %s' "$ENVN" "$ENV_BRANCH" ;;
    empty) printf 'environment %s exists with selected branches and none listed: %s is added first' "$ENVN" "$ENV_BRANCH" ;;
    *) printf 'REFUSED: environment %s: %s (setup stops before creating any credential)' "$ENVN" "${ENV_STATE#*: }" ;;
  esac
}

env_guard() {  # before any identity or federated credential: the environment is limited to the default branch, or setup stops
  step "GitHub environment $ENVN on $REPO (checked before any credential is created)"
  env_check
  case "$ENV_STATE" in
    new)
      printf '{"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}' \
        | gh api --method PUT "repos/$REPO/environments/$ENVN" --input - >/dev/null || die "could not create environment $ENVN on $REPO"
      gh api --method POST "repos/$REPO/environments/$ENVN/deployment-branch-policies" -f name="$ENV_BRANCH" -f type=branch >/dev/null \
        || die "could not limit environment $ENVN on $REPO to $ENV_BRANCH"
      say "   environment created, limited to $ENV_BRANCH" ;;
    empty)
      gh api --method POST "repos/$REPO/environments/$ENVN/deployment-branch-policies" -f name="$ENV_BRANCH" -f type=branch >/dev/null \
        || die "could not limit environment $ENVN on $REPO to $ENV_BRANCH"
      say "   deployment branch policy: $ENV_BRANCH" ;;
    ok) say "   limited to $ENV_BRANCH" ;;
  esac
  [ "$ENV_STATE" = ok ] || env_check
  if [ "$ENV_STATE" != ok ]; then
    die "refused: GitHub environment $ENVN on $REPO: ${ENV_STATE#*: }. Nothing was created in Azure. The federated
credential trusts every job that names $ENVN, so it must be limited to $ENV_BRANCH first. Fix: repo Settings >
Environments > $ENVN > Deployment branches and tags: Selected branches and tags, with $ENV_BRANCH only (or run
repo-baseline apply, harness/docs/SETUP-GUIDE.md 1.3), then run setup.sh again."
  fi
}

# ------------------------------------------------------------------------------------- repo variables
# 3.3.0 final (R3-6; the names stay until 4.0): AZURE_CLIENT_ID, AZURE_TENANT_ID and
# AZURE_SUBSCRIPTION_ID are the usual names for azure/login with OIDC, so a product repo may
# already hold them for its own deploys. Each variable is read before anything is written: one of
# those three with another value stops setup (plan: REFUSED), named; teardown deletes a variable
# only when it still holds this install's value. AZURE_MONITOR_DCR_* are the harness's own names:
# another value is shown as changed and replaced.
GENERIC_VARS="AZURE_CLIENT_ID AZURE_TENANT_ID AZURE_SUBSCRIPTION_ID"
HARNESS_VARS="AZURE_MONITOR_DCR_ENDPOINT AZURE_MONITOR_DCR_ID"
var_get() {  # var_get OWNER/REPO NAME: prints the value; status 0 set, 3 not set, 1 could not be read
  local out
  if out="$(gh variable get "$2" --repo "$1" 2>&1)"; then printf '%s' "$out"; return 0; fi
  case "$out" in *"was not found"*) return 3 ;; esac
  return 1
}
var_mask() { local v="$1"; [ "${#v}" -le 8 ] && printf '****' || printf '%s****' "${v:0:4}"; }
install_values() {  # this install's values, read only: VAL_<NAME>; empty when not known yet (a new install)
  VAL_AZURE_CLIENT_ID="${CLIENT_ID:-$(az identity show $(S) -g "$RG" -n "$ID_NAME" --query clientId -o tsv 2>/dev/null || true)}"
  VAL_AZURE_TENANT_ID="$(get TENANT_ID)"; VAL_AZURE_SUBSCRIPTION_ID="$SUB"
  VAL_AZURE_MONITOR_DCR_ENDPOINT="${DCR_ENDPOINT:-$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.dcrEndpoint.value -o tsv 2>/dev/null || true)}"
  VAL_AZURE_MONITOR_DCR_ID="${DCR_IMMUTABLE_ID:-$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.dcrImmutableId.value -o tsv 2>/dev/null || true)}"
}
vars_check() {  # vars_check OWNER/REPO: VAR_TEXT (one line for the plan) and VAR_PROBLEMS (refusals)
  local v cur rc want state
  VAR_TEXT=""; VAR_PROBLEMS=""
  install_values
  for v in $GENERIC_VARS $HARNESS_VARS; do
    rc=0; cur="$(var_get "$1" "$v")" || rc=$?
    eval "want=\${VAL_$v:-}"
    if [ "$rc" = 3 ]; then state=new
    elif [ "$rc" != 0 ]; then state="UNREADABLE"
      VAR_PROBLEMS="$VAR_PROBLEMS
   $v on $1 could not be read (gh signed in as a repo admin?): setup does not write a variable it cannot see."
    elif [ -n "$want" ] && [ "$cur" = "$want" ]; then state=unchanged
    elif case " $GENERIC_VARS " in *" $v "*) true ;; *) false ;; esac; then state="REFUSED, holds $(var_mask "$cur")"
      VAR_PROBLEMS="$VAR_PROBLEMS
   $v on $1 already holds $(var_mask "$cur"), not this install's value$( [ -n "$want" ] || printf ' (none yet)'). It is probably the repo's
   own deploy login (azure/login); setup would overwrite it and teardown would delete it. Remove it if it
   is stale, or move the repo's own workflows to other variable names, then run setup.sh again."
    else state="changed from $(var_mask "$cur")"; fi
    VAR_TEXT="$VAR_TEXT $v ($state),"
  done
  VAR_TEXT="${VAR_TEXT%,}"; VAR_TEXT="${VAR_TEXT# }"
}

stage_e2() {
  step "E2 GitHub variables on $REPO (environment $ENVN was checked before E1)"
  # Read again just before writing: nothing is overwritten that the plan did not show.
  vars_check "$REPO"
  [ -z "$VAR_PROBLEMS" ] || die "refused: GitHub variables on $REPO:$VAR_PROBLEMS"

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
SCHEMA_TARGET=3
deployed_schema() {  # schemaVersion output of harness-results; 1 for a template from before 3.2.0
  local v; v="$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.schemaVersion.value -o tsv 2>/dev/null || true)"
  case "$v" in ''|*[!0-9]*) echo 1 ;; *) echo "$v" ;; esac
}
set_schema_var() {  # set_schema_var OWNER/REPO: only when the deployed schema is SCHEMA_TARGET (3.3.0: 3) or more
  if [ "${SCHEMA_LEVEL:-1}" -ge "$SCHEMA_TARGET" ]; then
    if gh variable set HARNESS_AZURE_SCHEMA --repo "$1" --body "$SCHEMA_LEVEL"; then say "   HARNESS_AZURE_SCHEMA=$SCHEMA_LEVEL on $1"
    else say "   WARNING: could not set HARNESS_AZURE_SCHEMA on $1 (repo admin needed); set it by hand to $SCHEMA_LEVEL"; fi
  else
    say "   HARNESS_AZURE_SCHEMA not set on $1: harness-results is at schema ${SCHEMA_LEVEL:-1} (redeploy harness/azure/core/results.bicep first)"
  fi
}
# Repos connected to this install: one federated credential per repo and environment on the
# identity. The subject names the repo (repo:OWNER/REPO:... or the immutable
# repo:OWNER@id/REPO@id:...); a custom subject that names no repo is skipped with a note.
connected_repos() {
  az identity federated-credential list $(S) -g "$RG" --identity-name "$ID_NAME" --query "[].subject" -o tsv 2>/dev/null \
    | sed -nE 's#^repo:([A-Za-z0-9_.-]+)(@[0-9]+)?/([A-Za-z0-9_.-]+)(@[0-9]+)?:.*#\1/\3#p' | sort -u
}
expected_repos() {  # GITHUB_REPO and every repo with a credential on the identity, one per line (missed-run rules)
  { printf '%s\n' "$REPO"; connected_repos; } | awk 'NF && !seen[tolower($0)]++'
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
  # identity, its GitHub environment and the five variables. Then (3.3.1, item 17) the results
  # template is redeployed, so the missed-run rules list the new repo; the action groups are not
  # (no "you were added" message is re-sent). The federated credential write and the rule writes are
  # operations W-4 watches (3.3.0, I14): it pages once.
  [ -f "$CONFIG" ] || die "--add-repo needs the answers of the existing install: $CONFIG not found (use --config FILE)"
  load_config "$CONFIG"
  place_subscription
  derive
  REPO="$ADD_REPO"
  step "Plan: add $REPO to the install in $RG (subscription $SUB)"
  CLIENT_ID="$(az identity show $(S) -g "$RG" -n "$ID_NAME" --query clientId -o tsv 2>/dev/null || true)"
  [ -n "$CLIENT_ID" ] || die "identity $ID_NAME not found in $RG: run setup.sh for the first repo first"
  DCR_ENDPOINT="$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.dcrEndpoint.value -o tsv 2>/dev/null || true)"
  DCR_IMMUTABLE_ID="$(az deployment group show $(S) -g "$RG" -n harness-results --query properties.outputs.dcrImmutableId.value -o tsv 2>/dev/null || true)"
  { [ -n "$DCR_ENDPOINT" ] && [ -n "$DCR_IMMUTABLE_ID" ]; } || die "deployment harness-results not found in $RG: run setup.sh for the first repo first"
  PAGE_AG="$(az deployment group show $(S) -g "$RG" -n harness-monitoring --query properties.outputs.pageActionGroupId.value -o tsv 2>/dev/null || true)"
  NOTIFY_AG="$(az deployment group show $(S) -g "$RG" -n harness-monitoring --query properties.outputs.notifyActionGroupId.value -o tsv 2>/dev/null || true)"
  { [ -n "$PAGE_AG" ] && [ -n "$NOTIFY_AG" ]; } || die "deployment harness-monitoring not found in $RG: run the full setup for the first repo first"
  retention_guard
  SCHEMA_LEVEL="$(deployed_schema)"
  vars_check "$REPO"
  cat <<PLAN
 E0 GitHub $(env_text) (before E1)
 E1 federated credential $(fic_name "$REPO" "$ENVN") on identity $ID_NAME (subject read from GitHub:
    $(oidc_subject 2>/dev/null || echo '(could not read)'))
 E2 GitHub $REPO: variables $VAR_TEXT (the same values as the first repo),
    HARNESS_AZURE_SCHEMA: $( [ "$SCHEMA_LEVEL" -ge "$SCHEMA_TARGET" ] && echo "$SCHEMA_LEVEL" || echo "not set (harness-results is at schema $SCHEMA_LEVEL)")
 D  harness/azure/core/results.bicep redeployed so the missed-run rules list $REPO (expected repos:
    $( { printf '%s\n' "$REPO"; connected_repos; } | awk 'NF && !seen[tolower($0)]++' | tr '\n' ' ')). This also brings the table, DCR $DCR_NAME,
    the dashboards and every harness rule to this version (the same deploy as --only missed-run-rules).
 Not changed: the action groups, the identity rules (harness/azure/estate), and $CONFIG (GITHUB_REPO stays $(get GITHUB_REPO)).
 Side effect: rule W-4 (page) reports the new federated credential and the rule writes once (a new
 credential on the GitHub identity is one way to write rows as the harness). Tell the on-call person first.
PLAN
  [ -z "$VAR_PROBLEMS" ] || say "REFUSED: GitHub variables that are not this install's:$VAR_PROBLEMS"
  [ "$DRY" = 1 ] && { say ""; say "Dry run: nothing changed."; exit 0; }
  [ -z "$VAR_PROBLEMS" ] || die "refused: GitHub variables on $REPO that are not this install's (see above); nothing changed"
  if [ "$YES" = 0 ]; then
    printf '\nApply this plan? (yes/no) [no]: ' > "$TTY"; IFS= read -r a < "$TTY" || a=""
    [ "$a" = yes ] || die "not applied"
  fi
  env_guard
  step "E1 federated credential"
  add_fic
  step "D  harness/azure/core/results.bicep (missed-run rules now list $REPO)"
  deploy_results
  SCHEMA_LEVEL="$(deployed_schema)"
  stage_e2
  step "Done"
  say "Run the nightly on $REPO, then check its rows (harness/docs/SETUP-GUIDE.md 2.11 with repo == \"$REPO\")."
}

only_missed_run_rules() {
  # Redeploys harness/azure/core/results.bicep with the missed-run rules on. It writes alert rules,
  # so this install's W-4 pages once: tell the on-call person first.
  step "Plan: turn on the missed-run rules ($(rule_name harness-watch-missed advisory-watch-missed), $(rule_name harness-nightly-missed nightly-check-missed), $(rule_name harness-gate-result-missing main-verdict-missing), $(rule_name harness-collector-missed collector-missed)) in $RG"
  say "   redeploys the whole harness/azure/core/results.bicep: the table schema, the DCR, the three dashboards and"
  say "   every harness rule are brought to this version (on an older install that is the schema $SCHEMA_TARGET upgrade),"
  say "   then HARNESS_AZURE_SCHEMA is set on the connected repos. No action group or identity rule changes. W-4 pages once"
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

# ------------------------------------------------------------------------------------- adopt
adopt() {
  # An install from before 3.2.0: read the names in use and write them to setup.env, so later runs
  # keep them (workspace, DCR and identity names are expensive to change: new ids in every repo).
  # Nothing is deployed. Names already in setup.env are kept as they are.
  load_config "$CONFIG"
  collect_adopt_place
  NAMES_IN_PLAN=1
  derive
  [ -n "$RG_EXISTS" ] || die "resource group $RG not found in subscription $SUB: nothing to adopt"
  retention_guard
  resolve_exports
  step "Adopt: names of the install in $RG (subscription $SUB)"
  print_names
  say "    Activity Log export: $ACT_NAME   Entra export: $ENTRA_NAME"
  [ -z "$ACT_FOREIGN$ENTRA_FOREIGN" ] || say "    Not this install's, read only (never changed or deleted): ${ACT_FOREIGN:+Activity Log setting $ACT_FOREIGN }${ENTRA_FOREIGN:+Entra setting $ENTRA_FOREIGN}"
  say "    Retention: workspace $(get RETENTION_DAYS) days, HarnessResults_CL $(get HARNESS_TABLE_RETENTION_DAYS) days"
  [ -z "${ADOPTED// /}" ] && say "NOTE: no resource of an install from before 3.2.0 found in $RG; the names above are the derived ones."
  [ -z "$NAME_PROBLEMS" ] || die "names are not clear:$NAME_PROBLEMS"
  if [ "$DRY" = 1 ]; then say ""; say "Dry run: $CONFIG not written."; exit 0; fi
  save_config
  say "Saved to $CONFIG. Next: harness/azure/setup.sh --config $CONFIG (updates display names, titles and tags in place)."
}

collect_adopt_place() {
  place_subscription
  put_default WORKSPACE_MODE new
  if [ -z "$(get RESOURCE_GROUP)" ]; then
    [ "$NOASK" = 1 ] && die "RESOURCE_GROUP is missing in $CONFIG (no terminal to ask)"
    ask RESOURCE_GROUP "Resource group of the existing install" "rg-harness" '^[-A-Za-z0-9_.()]{1,90}$'
  fi
  [ -n "$(get LOCATION)" ] || put LOCATION "$(az group show $(S) -n "$(get RESOURCE_GROUP)" --query location -o tsv 2>/dev/null || true)"
}

# ------------------------------------------------------------------------------------- teardown
# Teardown deletes the whole group only when setup created it (tag managed-by=harness-setup, or
# harness=setup from before 3.2.0) and the workspace is not someone else's; otherwise only the
# harness resources in it.
teardown_mode() {
  RG_TAG="$(az group show $(S) -n "$RG" --query "[tags.\"managed-by\", tags.harness]" -o tsv 2>/dev/null | tr '\t\n' '  ' || true)"
  TEARDOWN_MODE=resources; FOREIGN_RESOURCES=""
  if [ "$(get WORKSPACE_MODE)" != existing ]; then
    case " $RG_TAG " in *" harness-setup "*|*" setup "*) TEARDOWN_MODE=group ;; esac
  fi
  # 3.3.0 (M25): the group goes only when everything in it is this install's (tag harness-install).
  # Anything else someone put there since, or a listing that fails, keeps the group: only the
  # harness resources are removed.
  if [ "$TEARDOWN_MODE" = group ]; then
    local all
    if ! all="$(az resource list $(S) -g "$RG" --query "[].[name, type, id, tags.\"harness-install\"]" -o tsv 2>/dev/null)"; then
      TEARDOWN_MODE=resources; FOREIGN_RESOURCES="(the group's resources could not be listed)"
    else
      FOREIGN_RESOURCES="$(printf '%s\n' "$all" | awk -F'\t' -v stem="$STEM" 'NF && $4 != stem {printf "%s ", $1}')"
      [ -z "$FOREIGN_RESOURCES" ] || TEARDOWN_MODE=resources
    fi
  fi
}
# The harness resources: anything tagged with this install, and the names from before 3.2.0 (no
# tags) of the types the harness creates only. Filtered here, not in a --query, so no name from
# setup.env can change the selection.
teardown_ids() {
  # 3.3.0 (M25): the tag harness-install=<stem>, or the exact names an install from before 3.2.0
  # used (LEGACY_RULES, the action groups and Logic Apps in setup.env and their old defaults).
  # Never a prefix: a team's own alert called harness-api-latency stays.
  local rules ags las
  rules="$(echo $LEGACY_RULES | tr '[:upper:]' '[:lower:]')"
  ags="$(lc "$(get AG_PAGE_NAME) $(get AG_BACKUP_NAME) $(get AG_NOTIFY_NAME) ag-harness-page ag-harness-page-backup ag-harness-notify")"
  las="$(lc "$(get LOGIC_TEAMS_NAME) $(get LOGIC_ESCALATION_NAME) la-harness-teams la-harness-escalation")"
  az resource list $(S) -g "$RG" --query "[].[name, type, id, tags.\"harness-install\"]" -o tsv 2>/dev/null | awk -F'\t' \
    -v stem="$STEM" -v dcr="$(lc "$DCR_NAME")" -v idn="$(lc "$ID_NAME")" -v dash="$(lc "$DASHBOARD")" -v dash_h="$(lc "$DASH_HEALTH")" -v dash_a="$(lc "$DASH_ACTIVITY")" -v keepws="$(get WORKSPACE_MODE)" \
    -v rules="$rules" -v ags="$ags" -v las="$las" '
    BEGIN { n = split(rules, a, " "); for (i = 1; i <= n; i++) R[a[i]] = 1
            n = split(ags, a, " "); for (i = 1; i <= n; i++) G[a[i]] = 1
            n = split(las, a, " "); for (i = 1; i <= n; i++) L[a[i]] = 1 }
    { n = tolower($1); t = tolower($2); sel = 0
      if ($4 == stem) sel = 1
      if ((n in R) && t == "microsoft.insights/scheduledqueryrules") sel = 1
      if ((n in G) && t == "microsoft.insights/actiongroups") sel = 1
      if ((n in L) && t == "microsoft.logic/workflows") sel = 1
      if ((n == "dcr-harness-results" || n == dcr) && t == "microsoft.insights/datacollectionrules") sel = 1
      if (n == idn && t == "microsoft.managedidentity/userassignedidentities") sel = 1
      if ((n == dash || n == dash_h || n == dash_a) && t == "microsoft.dashboard/dashboards") sel = 1
      if (keepws == "existing" && t == "microsoft.operationalinsights/workspaces") sel = 0
      if (sel) print $3 }'
}

teardown_repos() {  # GITHUB_REPO and every repo with a federated credential on the identity (read before it is deleted)
  { printf '%s\n' "$REPO"; connected_repos; } | awk 'NF && !seen[tolower($0)]++'
}
created_export() {  # created_export activity|entra: setup created this export (3.3.0, I12)
  # Recorded at creation; an export with this install's own per-install name (diag-<stem>-...) is
  # also its own, from before the record existed.
  if [ "$1" = activity ]; then [ "$(get ACTIVITY_LOG_SETTING_CREATED)" = yes ] || [ "$ACT_NAME" = "$(export_name activity)" ] || rg_ws_export activity "$ACT_NAME"
  else [ "$(get ENTRA_SETTING_CREATED)" = yes ] || [ "$ENTRA_NAME" = "$(export_name entra)" ] || rg_ws_export entra "$ENTRA_NAME"; fi
}
# 3.3.1 (item 5): installs from 3.1.3 to 3.2.x named their exports harness-activity-log-<rg>-<ws> and
# harness-entra-<rg>-<ws>, before *_SETTING_CREATED existed. Those names hold this install's own
# group and workspace, so they are its own (the bare fixed names, shared before 3.1.3, are not).
rg_ws_export() {  # rg_ws_export activity|entra NAME
  local own; if [ "$1" = activity ]; then own="harness-activity-log-$RG-$WS"; else own="harness-entra-$RG-$WS"; fi
  [ "$(lc "$2")" = "$(lc "$own")" ]
}
teardown_export() {  # teardown_export activity|entra NAME LISTING: delete NAME when it is this install's and sends to $WS
  local t; t="$(export_target "$3" "$2")"
  if [ -z "$t" ]; then say "$2: not found"; return 0; fi
  if [ "$(lc "$t")" != "$(lc "$WS_ID")" ]; then say "$2: kept, it sends to another workspace ($t)"; return 0; fi
  if [ "$1" = activity ]; then
    if [ "$2" = "$ACT_NAME" ] && ! created_export activity; then say "$2: kept, this install did not create it (ACTIVITY_LOG_SETTING_CREATED is not yes)"; return 0; fi
    az monitor diagnostic-settings subscription delete $(S) -n "$2" --yes -o none && say "deleted $2" || say "$2: not deleted"
  else
    if [ "$2" = "$ENTRA_NAME" ] && ! created_export entra; then say "$2: kept, this install did not create it (ENTRA_SETTING_CREATED is not yes)"; return 0; fi
    az rest --method delete --url "https://management.azure.com/providers/microsoft.aadiam/diagnosticSettings/$2?api-version=2017-04-01" -o none \
      && say "deleted $2" || say "$2: not deleted (no rights)"
  fi
}
teardown() {
  teardown_mode
  step "Teardown plan$( [ "$DRY" = 1 ] && echo ' (dry run: nothing is deleted)')"
  cat <<EOF
 1 Entra diagnostic setting $ENTRA_NAME (tenant level): $(get ENTRA_EXPORT), only if it sends to $WS and this install created it;
   also harness-entra-$RG-$WS (this install's name before 3.3.0) when it sends to $WS
 2 Subscription diagnostic setting $ACT_NAME: $(get ACTIVITY_LOG_EXPORT), only if it sends to $WS and this install created it;
   also harness-activity-log-$RG-$WS (this install's name before 3.3.0) when it sends to $WS
 3 Subscription-scope role assignments of the escalation Logic App identity
 4 $( [ "$TEARDOWN_MODE" = group ] && echo "Workspace $WS (permanently, no 14-day soft delete) and resource group $RG with everything in it, including identity $ID_NAME (setup created the group: tag $RG_TAG; every resource in it carries harness-install=$STEM)" || echo "Harness resources in $RG only (tag harness-install=$STEM, or the exact names from before 3.2.0: rules, action groups, Logic Apps, DCR $DCR_NAME, dashboards $DASHBOARD, $DASH_HEALTH and $DASH_ACTIVITY, table, identity$( [ "$(get WORKSPACE_MODE)" = existing ] || echo ", the workspace when it carries the tag")); the group$( [ "$(get WORKSPACE_MODE)" = existing ] && echo ' and the workspace') are kept$( [ -n "$FOREIGN_RESOURCES" ] && echo " (it also holds resources that are not this install's: $FOREIGN_RESOURCES)" || { [ "$(get WORKSPACE_MODE)" = existing ] || echo ' (setup did not create the group)'; })")
 5 GitHub variables AZURE_* on $(teardown_repos | tr '\n' ' '): $( [ "$KEEP_GITHUB" = 1 ] && echo kept || echo "each deleted only when it holds this install's value, and HARNESS_AZURE_SCHEMA only where AZURE_MONITOR_DCR_ID is this install's") (the environments are kept)
EOF
  [ "$DRY" = 1 ] && { say ""; say "Dry run: nothing deleted."; exit 0; }
  # 3.3.0 (M25): --yes does not skip this; unattended, the group name comes from --confirm-group.
  if [ "$YES" = 1 ]; then
    [ "$CONFIRM_GROUP" = "$RG" ] || die "teardown with --yes needs --confirm-group $RG (the resource group name); nothing deleted"
  else
    local ans; printf '%s [%s]: ' "Delete these? Type the resource group name to confirm" "" > "$TTY"; IFS= read -r ans < "$TTY" || ans=""
    [ "$ans" = "$RG" ] || die "not confirmed; nothing deleted"
  fi
  local repos; repos="$(teardown_repos)"
  # Read before anything is deleted (3.3.0 final, R3-6 and R3-18): this install's variable values
  # (the identity and the DCR are deleted below) and, in resources mode, the resources to delete.
  # A listing that fails stops teardown here, with nothing deleted.
  install_values
  local ids=""
  if [ "$TEARDOWN_MODE" != group ]; then
    ids="$(teardown_ids)" || die "could not list the resources in $RG (az resource list failed; needs Reader): nothing deleted"
  fi
  # Only a setting that sends to this install's workspace: never another install's export. Besides
  # the export in setup.env, this install's older <name>-<rg>-<ws> export (item 5) is looked for
  # whatever ENTRA_EXPORT / ACTIVITY_LOG_EXPORT say; it is deleted only when it sends to $WS.
  local list old
  if ! list="$(entra_exports)"; then
    [ "$(get ENTRA_EXPORT)" = yes ] && say "$ENTRA_NAME: kept, the Entra settings could not be read (needs Security Administrator)"
  else
    [ "$(get ENTRA_EXPORT)" = yes ] && teardown_export entra "$ENTRA_NAME" "$list"
    old="harness-entra-$RG-$WS"
    if [ "$(lc "$old")" != "$(lc "$ENTRA_NAME")" ] || [ "$(get ENTRA_EXPORT)" != yes ]; then
      [ -z "$(export_target "$list" "$old")" ] || teardown_export entra "$old" "$list"
    fi
  fi
  if ! list="$(sub_exports)"; then
    [ "$(get ACTIVITY_LOG_EXPORT)" = yes ] && say "$ACT_NAME: kept, the subscription settings could not be read (needs Reader)"
  else
    [ "$(get ACTIVITY_LOG_EXPORT)" = yes ] && teardown_export activity "$ACT_NAME" "$list"
    old="harness-activity-log-$RG-$WS"
    if [ "$(lc "$old")" != "$(lc "$ACT_NAME")" ] || [ "$(get ACTIVITY_LOG_EXPORT)" != yes ]; then
      [ -z "$(export_target "$list" "$old")" ] || teardown_export activity "$old" "$list"
    fi
  fi
  local la_pid
  la_pid="$(az resource show $(S) -g "$RG" -n "$LA_ESC" --resource-type Microsoft.Logic/workflows --query identity.principalId -o tsv 2>/dev/null || true)"
  if [ -n "$la_pid" ]; then
    az role assignment delete $(S) --assignee "$la_pid" --scope "/subscriptions/$SUB" -o none 2>/dev/null && say "deleted the escalation identity's subscription role" || true
  fi
  if [ "$TEARDOWN_MODE" = group ]; then
    az monitor log-analytics workspace delete $(S) -g "$RG" -n "$WS" --force true --yes -o none 2>/dev/null || true
    az group delete $(S) -n "$RG" --yes
  else
    [ -n "$ids" ] && az resource delete $(S) --ids $ids -o none
    az monitor log-analytics workspace table delete $(S) -g "$RG" --workspace-name "$WS" -n HarnessResults_CL --yes -o none 2>/dev/null || true
  fi
  if [ "$KEEP_GITHUB" = 0 ]; then
    # Every connected repo (3.3.0, M25): a repo added with --add-repo would otherwise keep trying to
    # log in to an identity that is gone.
    # 3.3.0 final (R3-6): a variable is deleted only when it still holds this install's value; a
    # repo's own AZURE_CLIENT_ID (its deploy login) is kept and named.
    local r v cur want ours
    for r in $repos; do
      ours=no
      for v in $GENERIC_VARS $HARNESS_VARS; do
        cur="$(var_get "$r" "$v")" || continue
        eval "want=\${VAL_$v:-}"
        if [ -n "$want" ] && [ "$cur" = "$want" ]; then
          gh variable delete "$v" --repo "$r" 2>/dev/null && say "deleted $v on $r" || say "$v on $r: not deleted"
          [ "$v" = AZURE_MONITOR_DCR_ID ] && ours=yes
        else say "$v on $r: kept, it does not hold this install's value"; fi
      done
      if [ "$ours" = yes ]; then gh variable delete HARNESS_AZURE_SCHEMA --repo "$r" 2>/dev/null || true
      else say "HARNESS_AZURE_SCHEMA on $r: kept (its AZURE_MONITOR_DCR_ID is not this install's)"; fi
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
trap 'rc=$?; rm -f $TMPFILES; [ "$rc" = 0 ] || escalation_notice; exit $rc' EXIT
az account show -o none 2>/dev/null || die "not signed in to Azure: az login"
if [ -n "$ADD_REPO" ]; then add_repo; exit 0; fi
if [ "$ADOPT" = 1 ]; then adopt; exit 0; fi
if [ "$ONLY" = missed-run-rules ]; then
  [ -f "$CONFIG" ] || die "--only missed-run-rules needs the install's answers: $CONFIG not found (use --config FILE)"
  load_config "$CONFIG"; derive; retention_guard; only_missed_run_rules; exit 0
fi
collect
[ "$TEARDOWN" = 1 ] || [ -n "$ONLY" ] || NAMES_IN_PLAN=1
derive
if [ "$TEARDOWN" = 1 ]; then teardown; exit 0; fi
retention_guard
if [ "$ONLY" = dashboard ]; then
  step "Plan: only the Grafana dashboards $DASHBOARD, $DASH_HEALTH and $DASH_ACTIVITY in $RG (workspace $WS), subscription $SUB"
  [ "$DRY" = 1 ] && { say "Dry run: nothing changed."; exit 0; }
  stage_dashboard
  say "Dashboards:"; dashboard_urls
  exit 0
fi
resolve_exports
vars_check "$REPO"
receiver_check
# Unclear names: nothing is saved, so the next run does not take a guess for a choice.
[ "$DRY" = 1 ] || [ -n "$NAME_PROBLEMS" ] || save_config
plan
if [ "$DRY" = 1 ]; then say ""; say "Dry run: nothing changed."; exit 0; fi
[ -z "$EXPORT_PROBLEMS" ] || die "refused: an existing export would be redirected (see above); nothing changed"
[ -z "$VAR_PROBLEMS" ] || die "refused: GitHub variables on $REPO that are not this install's (see above); nothing changed"
[ -z "$NAME_PROBLEMS" ] || die "refused: set the names in $CONFIG or run setup.sh --adopt (see above); nothing changed"
[ -z "$RECEIVER_PROBLEMS" ] || die "refused: alerts would reach nobody (see above); nothing changed"
[ -z "$STALE_PROBLEMS" ] || die "refused: the source of existing alert rules has gone (see above): restore it, or run with --remove-stale-rules; nothing changed"
if [ "$YES" = 0 ]; then
  printf '\nApply this plan? (yes/no) [no]: ' > "$TTY"; IFS= read -r a < "$TTY" || a=""
  [ "$a" = yes ] || die "not applied"
fi
env_guard
stage_a
stage_b
ESC_FIRST=no
if [ "$(get ESCALATION)" = yes ]; then
  results_outputs
  if [ -n "$DCR_RESOURCE_ID" ]; then ESC_FIRST=yes; else ESC_OFF=yes; fi
fi
stage_c "$ESC_FIRST"
stage_remove_stale
stage_e1
stage_d
if [ "$ESC_OFF" = yes ]; then stage_c yes; ESC_OFF=no; fi
stage_e2
set_schema_other_repos
step "Done"
cat <<EOF
Dashboards: portal > Monitor > Dashboards with Grafana > "$DASHBOARD" (Action needed), "$DASH_HEALTH"
(Harness health) and "$DASH_ACTIVITY" (Pull requests and Actions), resource group $RG, or
$(dashboard_urls)
Viewers need Reader on the dashboards and Monitoring Reader (or Log Analytics Reader) on the workspace
(harness/docs/SETUP-GUIDE.md 3.2).
Next: run the nightly on $(gh api "repos/$REPO" -q .default_branch 2>/dev/null || echo main) (Actions > nightly-estate > Run workflow) and check rows
with: az monitor log-analytics query --subscription $SUB -w $(az monitor log-analytics workspace show $(S) -g "$RG" -n "$WS" --query customerId -o tsv) \\
  --analytics-query 'HarnessResults_CL | summarize count() by RecordType, workflow'
EOF
