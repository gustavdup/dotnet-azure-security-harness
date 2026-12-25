#!/usr/bin/env bash
# Security harness: Azure setup, in steps (harness/docs/SETUP-GUIDE.md part 2; 3.4.0).
#
#   harness/azure/setup.sh [COMMAND] [TARGET] [--config F] [--yes] [--dry-run] [flags]
#
# Commands (and flags) in any order. No command means "all".
#   all                     first install: every step in run order, one plan, one "yes"
#   plan [COMMAND [TARGET]] the plan only, nothing changed (the same as COMMAND --dry-run); exit 3 when refused
#   core                    core: group, workspace, identity, results table and DCR, GitHub variables
#   notify                  core: action groups, Teams and escalation Logic Apps, paging-health alerts
#   estate-logs             Azure and Entra: Activity Log and Entra audit exports (one time)
#   github-alerts           harness alert rules (redeployed by every upgrade)
#   github-dashboards       the dashboards Action needed, Harness health, Pull requests and Actions
#   estate-alerts           Azure and Entra starter alert rules (team-owned after install)
#   estate-dashboard        the Azure and Entra dashboard (team-owned after install)
#   estate-vpn              optional: VPN sign-in alerts from VPN_LOG_SOURCE
#   core-reader             optional: the read-only identity of the estate jobs in ESTATE_REPO
#   upgrade                 github-alerts and github-dashboards; core or notify too when their revision rose
#   add-repo OWNER/REPO     connect one more repo (federated credential, environment, variables)
#   teardown github|harness|all   remove a part (asks for the resource group name); bare: deletes nothing
#   status | doctor         read only: what is installed, drift, next step, dashboard links; tools, sign-in, rights
#   access snapshot|check   read only: role assignments before and after setup
#   self-improve settings|on|off|status|doctor|identity   4.0.0 self-improvement (GitHub only, no Azure)
#   self-improve-foundry    optional, plan only: Claude in Microsoft Foundry (what-if)
#
# Flags:
#   --config F              answers file (default harness/azure/setup.env, gitignored)
#   --yes                   no questions (answers from --config), no confirmation
#   --dry-run               show the plan, change nothing
#   --advanced              ask every setting, not only the required ones
#   --rule NAME[,NAME]      estate-alerts: deploy exactly these starter rules (web-tests: the W-5 and N-3 web
#                           tests and their alerts); github-alerts refuses it (its rules go together)
#   --replace               estate-dashboard: overwrite the team's dashboard with the shipped one (github-dashboards
#                           and upgrade accept it and say it has no effect there)
#   --overwrite-drift       allow overwriting a harness-owned rule, dashboard or action group edited outside setup,
#                           or one whose drift record is missing; on all or upgrade it covers every step of the run
#   --lower-retention       allow a retention below the current one (deletes older rows)
#   --remove-stale-rules    allow deleting alert rules whose log source no longer reaches the workspace
#   --keep-github           teardown: keep the GitHub variables and environment
#   --confirm-group NAME    teardown with --yes: the resource group name, typed
#   --snapshot FILE         status: write a snapshot of the install (ids, creation times, hashes; mode 600)
#   --repo OWNER/REPO       self-improve: act on this repo only (repeat for more) instead of SI_REPOS
#   --all-repos             self-improve: act on every repo in setup.env (SI_REPOS and GITHUB_REPO)
#   --live                  self-improve doctor: one tiny AI call per role to prove each model id and effort
#                           (uses the credentials in your own shell; never the repo's secrets)
#
# Removed in 3.4.0 (refused, with the replacement named): --only dashboard, --only missed-run-rules,
# --teardown, --add-repo, --adopt.
#
# GitHub variables (4.0.0): the harness writes only its own names (HARNESS_AZURE_CLIENT_ID,
# HARNESS_AZURE_TENANT_ID, HARNESS_AZURE_SUBSCRIPTION_ID, AZURE_MONITOR_DCR_*, HARNESS_AZURE_SCHEMA),
# never a repo's own AZURE_CLIENT_ID, AZURE_TENANT_ID or AZURE_SUBSCRIPTION_ID (the usual names for
# azure/login). Teardown deletes a variable only when it still holds this install's value.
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
# Needs: az (2.60+) with Bicep (az bicep install) and the az extensions scheduled-query and
# monitor-control-service (setup installs them on first use, without asking), gh signed in as a repo
# admin, python3.12, bash.
# Rights per step: setup-questions.json "roles" (harness/azure/setup.sh doctor shows them). The whole run
# (all) needs Owner on the subscription (role assignments at subscription scope for the escalation Logic
# App, the Activity Log export, and on the DCR), plus
# Security Administrator or Global Administrator in Entra ID for the Entra export (step estate-logs).
set -euo pipefail
# 3.4.0 round 4 B1: scheduled-query (rules, drift) and monitor-control-service (data collection rules)
# are az extensions, not core CLI. Without this, az asks on the terminal before installing one, and when
# its output goes to a file the question is invisible (the run hangs, then the file holds the question).
# Install messages go to stderr; doctor names both extensions.
export AZURE_EXTENSION_USE_DYNAMIC_INSTALL=yes_without_prompt

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
CONFIG="$HERE/setup.env"
HARNESS_VERSION="$( { tr -d '[:space:]' < "$ROOT/harness/VERSION"; } 2>/dev/null || echo unknown)"
YES=0; DRY=0; CONFIG_GIVEN=0; LOWER_RETENTION=0; REMOVE_STALE=0; KEEP_GITHUB=0; CONFIRM_GROUP=
ADVANCED=0; RULES_ONLY=""; REPLACE=0; OVERWRITE_DRIFT=0; SNAPSHOT=""
SI_REPO_ARG=""; SI_ALL_REPOS=0; SI_LIVE=0
COMMAND=""; TARGET=""; PLAN_OF=""

usage() { sed -n '2,/^set -euo pipefail/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
removed() { echo "$1 was removed in 3.4.0: $2" >&2; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    --config) CONFIG="${2:-}"; [ -n "$CONFIG" ] || { echo "--config takes FILE" >&2; exit 2; }; CONFIG_GIVEN=1; shift 2 ;;
    --yes|-y) YES=1; shift ;;
    --dry-run) DRY=1; shift ;;
    --advanced) ADVANCED=1; shift ;;
    --rule) RULES_ONLY="${2:-}"
      [[ "$RULES_ONLY" =~ ^[a-z0-9-]+(,[a-z0-9-]+)*$ ]] || { echo "--rule takes NAME[,NAME] (rule suffixes, see setup-questions.json rules)" >&2; exit 2; }
      shift 2 ;;
    --replace) REPLACE=1; shift ;;
    --overwrite-drift) OVERWRITE_DRIFT=1; shift ;;
    --lower-retention) LOWER_RETENTION=1; shift ;;
    --remove-stale-rules) REMOVE_STALE=1; shift ;;
    --keep-github) KEEP_GITHUB=1; shift ;;
    --confirm-group) CONFIRM_GROUP="${2:-}"; [ $# -ge 2 ] || { echo "--confirm-group takes the resource group name" >&2; exit 2; }; shift 2 ;;
    --snapshot) SNAPSHOT="${2:-}"; [ -n "$SNAPSHOT" ] || { echo "--snapshot takes FILE" >&2; exit 2; }; shift 2 ;;
    --repo) printf '%s\n' "${2:-}" | grep -Eq '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$' || { echo "--repo takes OWNER/REPO" >&2; exit 2; }
      SI_REPO_ARG="${SI_REPO_ARG:+$SI_REPO_ARG,}$2"; shift 2 ;;
    --all-repos) SI_ALL_REPOS=1; shift ;;
    --live) SI_LIVE=1; shift ;;
    --only) case "${2:-}" in
        dashboard) removed "--only dashboard" "use: harness/azure/setup.sh github-dashboards" ;;
        missed-run-rules) removed "--only missed-run-rules" "set MISSED_RUN_RULES='yes' in setup.env, then run: harness/azure/setup.sh github-alerts" ;;
        *) removed "--only" "run one step by name: harness/azure/setup.sh STEP (see --help)" ;;
      esac ;;
    --teardown) removed "--teardown" "use: harness/azure/setup.sh teardown github|harness|all" ;;
    --add-repo) removed "--add-repo" "use: harness/azure/setup.sh add-repo ${2:-OWNER/REPO}" ;;
    --adopt) removed "--adopt" "installs from before 3.2.0 are no longer supported (decision D5); set the names in setup.env" ;;
    -h|--help) usage 0 ;;
    -*) echo "unknown option: $1" >&2; usage 2 ;;
    *) if [ -z "$COMMAND" ]; then COMMAND="$1"
       elif [ "$COMMAND" = plan ] && [ -z "$PLAN_OF" ]; then PLAN_OF="$1"   # plan COMMAND [TARGET]
       elif [ -z "$TARGET" ]; then TARGET="$1"
       else echo "unexpected argument: $1" >&2; exit 2; fi
       shift ;;
  esac
done
COMMAND="${COMMAND:-all}"
if [ "$COMMAND" = plan ]; then DRY=1; COMMAND="${PLAN_OF:-all}"; fi
only_for() {  # only_for FLAG SET COMMAND...: a step-scoped flag given to another command is refused
  local flag="$1" set="$2" c; shift 2
  [ "$set" != "" ] && [ "$set" != 0 ] || return 0
  for c in "$@"; do [ "$COMMAND" != "$c" ] || return 0; done
  echo "$flag applies only to: $* (not $COMMAND)" >&2; exit 2
}
only_for --rule "$RULES_ONLY" estate-alerts github-alerts
only_for --replace "$REPLACE" github-dashboards estate-dashboard upgrade
only_for --confirm-group "${CONFIRM_GROUP:-}" teardown
only_for --keep-github "${KEEP_GITHUB:-0}" teardown
only_for --snapshot "$SNAPSHOT" status
only_for --repo "$SI_REPO_ARG" self-improve
only_for --all-repos "$SI_ALL_REPOS" self-improve
only_for --live "$SI_LIVE" self-improve
if [ -n "$SI_REPO_ARG" ] && [ "$SI_ALL_REPOS" = 1 ]; then echo "--repo and --all-repos: give one of them" >&2; exit 2; fi

for f in common names exports github drift paging; do
  # shellcheck source=/dev/null
  . "$HERE/lib/$f.sh"
done
# Only python3 up front: each step names the tools it needs (setup-questions.json "tools"); doctor reports them.
command -v python3 >/dev/null 2>&1 || die "python3 is not installed (see harness/docs/SETUP-GUIDE.md 0.4)"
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
# One temp folder per run (mode 700): files made inside $(...) (parameters, drift, snapshots) go here,
# because a TMPFILES entry added in a subshell never reaches this trap.
RUNTMP="$(mktemp -d)"; chmod 700 "$RUNTMP"
trap 'rc=$?; rm -f $TMPFILES; rm -rf "$RUNTMP"; exit $rc' EXIT
dispatch "$COMMAND" "$TARGET"
