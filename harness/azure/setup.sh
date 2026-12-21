#!/usr/bin/env bash
# Security harness: Azure setup, in steps (harness/docs/SETUP-GUIDE.md part 2; 3.4.0).
#
#   harness/azure/setup.sh [COMMAND] [TARGET] [--config F] [--yes] [--dry-run] [flags]
#
# Commands (and flags) in any order. No command means "all".
#   all                     first install: every step in run order, one plan, one "yes"
#   plan [STEP|all|upgrade] the plan only, nothing changed (the same as COMMAND --dry-run)
#   env                     core: group, workspace, identity, results table and DCR, GitHub variables
#   notify                  core: action groups, Teams and escalation Logic Apps, paging-health alerts
#   logs                    Azure and Entra: Activity Log and Entra audit exports (one time)
#   github-alerts           harness alert rules (redeployed by every upgrade)
#   github-dashboards       the dashboards Action needed, Harness health, Pull requests and Actions
#   estate-alerts           Azure and Entra starter alert rules (team-owned after install)
#   estate-dashboard        the Azure and Entra dashboard (team-owned after install)
#   estate-vpn              optional: VPN sign-in alerts from VPN_LOG_SOURCE
#   estate-reader           optional: the read-only estate identity for ESTATE_REPO
#   upgrade                 github-alerts and github-dashboards; env or notify too when their revision rose
#   add-repo OWNER/REPO     connect one more repo (federated credential, environment, variables)
#   migrate                 once, 3.3.x to 3.4.0: tag every resource with its part
#   teardown github|harness|all   remove a part (asks for the resource group name); bare: deletes nothing
#   status | doctor         read only: what is installed, drift; tools, sign-in, rights
#   access snapshot|check   read only: role assignments before and after setup
#
# Flags:
#   --config F              answers file (default harness/azure/setup.env, gitignored)
#   --yes                   no questions (answers from --config), no confirmation
#   --dry-run               show the plan, change nothing
#   --advanced              ask every setting, not only the required ones
#   --rule NAME[,NAME]      estate-alerts: deploy exactly these starter rules
#   --replace               estate-dashboard: overwrite the team's dashboard with the shipped one
#   --overwrite-drift       allow overwriting a harness-owned rule or dashboard edited outside setup
#   --lower-retention       allow a retention below the current one (deletes older rows)
#   --remove-stale-rules    allow deleting alert rules whose log source no longer reaches the workspace
#   --keep-github           teardown: keep the GitHub variables and environment
#   --confirm-group NAME    teardown with --yes: the resource group name, typed
#   --snapshot FILE         status: write a snapshot of the install (migration check)
#   --cleanup-records       migrate: delete the retired deployment records
#
# Removed in 3.4.0 (refused, with the replacement named): --only dashboard, --only missed-run-rules,
# --teardown, --add-repo, --adopt.
#
# GitHub variables AZURE_CLIENT_ID, AZURE_TENANT_ID and AZURE_SUBSCRIPTION_ID are the usual names for
# azure/login, so a repo may already use them for its own deploys. Setup never overwrites one that
# holds another value (it stops and names it), and teardown deletes a variable only when it still
# holds this install's value.
#
# The steps, keys, questions and rule lists are defined once in harness/azure/setup-questions.json
# (read through harness/azure/lib/questions.py). Shared code is in harness/azure/lib/, one file per
# step or command in harness/azure/steps/. Answers are saved to harness/azure/setup.env (gitignored;
# copy setup.env.example to start from a file). Phone numbers and e-mail addresses are never printed
# in full. The Teams webhook URL is never saved: it is read from TEAMS_WEBHOOK_URL or asked (hidden).
#
# Every Azure command names the subscription (--subscription). The one exception is the Entra
# diagnostic setting, a tenant-level resource set with az rest (no subscription involved).
# Idempotent: running it again changes only what differs.
#
# Needs: az (2.60+) with Bicep (az bicep install), gh signed in as a repo admin, python3.12, bash.
# Rights per step: setup-questions.json "roles" (harness/azure/setup.sh doctor shows them). The whole run
# (all) needs Owner on the subscription (role assignments at subscription scope for the escalation Logic
# App, the Activity Log export, and on the DCR), plus
# Security Administrator or Global Administrator in Entra ID for the Entra export (step logs).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
CONFIG="$HERE/setup.env"
HARNESS_VERSION="$( { tr -d '[:space:]' < "$ROOT/harness/VERSION"; } 2>/dev/null || echo unknown)"
YES=0; DRY=0; CONFIG_GIVEN=0; LOWER_RETENTION=0; REMOVE_STALE=0; TEARDOWN=0; KEEP_GITHUB=0; ONLY=""; ADD_REPO=""; ADOPT=0; CONFIRM_GROUP=
ADVANCED=0; RULES_ONLY=""; REPLACE=0; OVERWRITE_DRIFT=0; SNAPSHOT=""; CLEANUP_RECORDS=0
COMMAND=""; TARGET=""

usage() { sed -n '2,/^set -euo pipefail/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
removed() { echo "$1 was removed in 3.4.0: $2" >&2; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    --config) CONFIG="$2"; CONFIG_GIVEN=1; shift 2 ;;
    --yes|-y) YES=1; shift ;;
    --dry-run) DRY=1; shift ;;
    --advanced) ADVANCED=1; shift ;;
    --rule) RULES_ONLY="${2:-}"
      printf '%s\n' "$RULES_ONLY" | grep -Eq '^[a-z0-9-]+(,[a-z0-9-]+)*$' || { echo "--rule takes NAME[,NAME] (rule suffixes, see setup-questions.json rules)" >&2; exit 2; }
      shift 2 ;;
    --replace) REPLACE=1; shift ;;
    --overwrite-drift) OVERWRITE_DRIFT=1; shift ;;
    --lower-retention) LOWER_RETENTION=1; shift ;;
    --remove-stale-rules) REMOVE_STALE=1; shift ;;
    --keep-github) KEEP_GITHUB=1; shift ;;
    --confirm-group) CONFIRM_GROUP="${2:-}"; [ $# -ge 2 ] || { echo "--confirm-group takes the resource group name" >&2; exit 2; }; shift 2 ;;
    --snapshot) SNAPSHOT="${2:-}"; [ -n "$SNAPSHOT" ] || { echo "--snapshot takes FILE" >&2; exit 2; }; shift 2 ;;
    --cleanup-records) CLEANUP_RECORDS=1; shift ;;
    --only) case "${2:-}" in
        dashboard) removed "--only dashboard" "use: harness/azure/setup.sh github-dashboards" ;;
        missed-run-rules) removed "--only missed-run-rules" "set MISSED_RUN_RULES='yes' in setup.env, then run: harness/azure/setup.sh github-alerts" ;;
        *) removed "--only" "run one step by name: harness/azure/setup.sh STEP (see --help)" ;;
      esac ;;
    --teardown) removed "--teardown" "use: harness/azure/setup.sh teardown github|harness|all" ;;
    --add-repo) removed "--add-repo" "use: harness/azure/setup.sh add-repo ${2:-OWNER/REPO}" ;;
    --adopt) removed "--adopt" "installs from before 3.2.0 are no longer supported (decision D5); install 3.3.1 first or set the names in setup.env" ;;
    -h|--help) usage 0 ;;
    -*) echo "unknown option: $1" >&2; usage 2 ;;
    *) if [ -z "$COMMAND" ]; then COMMAND="$1"
       elif [ -z "$TARGET" ]; then TARGET="$1"
       else echo "unexpected argument: $1" >&2; exit 2; fi
       shift ;;
  esac
done
COMMAND="${COMMAND:-all}"
if [ "$COMMAND" = plan ]; then DRY=1; COMMAND="${TARGET:-all}"; TARGET=""; fi

for f in common names exports github legacy; do
  # shellcheck source=/dev/null
  . "$HERE/lib/$f.sh"
done
for t in az gh python3; do command -v "$t" >/dev/null 2>&1 || die "$t is not installed (see harness/docs/SETUP-GUIDE.md 0.4)"; done
QUESTIONS_BASH="$(python3 -I "$HERE/lib/questions.py" --bash)" || die "harness/azure/setup-questions.json is not valid (python3 -I harness/azure/lib/questions.py --check)"
eval "$QUESTIONS_BASH"
# shellcheck source=/dev/null
. "$HERE/steps/_registry.sh"
for f in "$HERE"/steps/*.sh; do
  case "$f" in */_registry.sh) continue ;; esac
  # shellcheck source=/dev/null
  . "$f"
done

TMPFILES=""
trap 'rc=$?; rm -f $TMPFILES; [ "$rc" = 0 ] || escalation_notice; exit $rc' EXIT
dispatch "$COMMAND" "$TARGET"
