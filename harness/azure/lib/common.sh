# shellcheck shell=bash
# Sourced by harness/azure/setup.sh (3.4.0). Common helpers: output, setup.env (get, put, load, validate, save), questions (ask, ask_key), retry, confirm.
# Moved from setup.sh byte for byte unless a comment says otherwise; no code runs at source time
# except plain assignments.

say()  { printf '%s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
# ------------------------------------------------------------------------------------- answers
# KEYS, KEYS_CHECKED and the per-key KRE_/KQ_/KHELP_/KDEF_ come from setup-questions.json
# (lib/questions.py --bash, eval'd by setup.sh before this file is used).

get() { eval "printf '%s' \"\${CFG_$1:-}\""; }
put() { eval "CFG_$1=\$2"; }

load_config() {  # KEY='value' lines; never executed as shell code
  [ -f "$1" ] || return 0
  local line k v
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue ;; esac
    k="${line%%=*}"; v="${line#*=}"
    case " ${KEYS_SECRET:-} " in *" $k "*) die "$k must never be in $1 (a secret: set it in your own shell); remove the line" ;; esac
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
  for k in $KEYS_CHECKED; do
    v="$(get "$k")"; [ -n "$v" ] || continue
    re="$(kv KRE "$k")"; [ -n "$re" ] || continue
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
# mask TEXT: contacts for the plan. An e-mail keeps its domain; a number keeps its last two digits only
# (round 2 N23: no country code or leading digits, which say where the person is).
mask() { printf '%s' "$1" | awk 'BEGIN { RS = ","; ORS = "" } { f = $0; gsub(/^ +| +$/, "", f)
  if (f ~ /@/) sub(/^[^@]*@/, "***@", f); else if (f ~ /[0-9]/) { d = f; gsub(/[^0-9]/, "", d); f = "***" substr(d, length(d) - 1) }
  printf "%s%s", (NR > 1 ? "," : ""), f }'; }

S() { printf -- '--subscription %s' "$(get SUBSCRIPTION_ID)"; }

run_tmp() {  # run_tmp: a new mode-600 file in the run's temp folder (RUNTMP, removed on exit; safe inside $(...))
  mktemp "${RUNTMP:-${TMPDIR:-/tmp}}/harness.XXXXXX"
}
put_default() { [ -n "$(get "$1")" ] || put "$1" "$2"; }
estate_repo() { get ESTATE_REPO; }  # the repo that runs the estate jobs; empty: none (round 2 B1: never GITHUB_REPO)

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

lc() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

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
confirm() {
  [ "$YES" = 1 ] && return 0
  local ans; printf '%s [%s]: ' "$1" "$2" > "$TTY"; IFS= read -r ans < "$TTY" || ans=""
  [ "$ans" = "$2" ] || die "not confirmed; nothing changed"
}


# ------------------------------------------------------------------------------------- 3.4.0 helpers
kv() { eval "printf '%s' \"\${$1_$2:-}\""; }  # kv PREFIX KEY: KRE_<KEY>, KQ_<KEY>, ... from setup-questions.json
fn() { printf '%s' "$1" | tr '-' '_'; }       # fn STEP-ID: the function infix (github-alerts -> github_alerts)

ask_key() {  # ask_key KEY [DEFAULT]: ask with the question, pattern, help and default from setup-questions.json
  local k="$1" def
  if [ $# -ge 2 ]; then def="$2"; else def="$(kv KDEF "$k")"; fi
  case "$def" in =*) def="$(get "${def#=}")" ;; esac  # "=OTHER_KEY": the default is that key's value
  local from; from="$(kv KFROM "$k")"                   # default_from: a bash function that looks it up
  if [ $# -lt 2 ] && [ -z "$(get "$k")" ] && [ -n "$from" ]; then def="$("$from")"; fi
  ask "$k" "$(kv KQ "$k")" "$def" "$(kv KRE "$k")" "$(kv KHELP "$k")"
}

ask_step_keys() {  # ask_step_keys STEP: every key of that step with ask=always (and ask=advanced with --advanced)
  local k a w
  for k in $KEYS; do
    [ "$(kv KSTEP "$k")" = "$1" ] || continue
    w="$(kv KWHEN "$k")"   # "KEY=value": asked only when that key has that value (USES_FORTIGATE=yes)
    if [ -n "$w" ] && [ "$(get "${w%%=*}")" != "${w#*=}" ]; then
      [ -n "$(get "$k")" ] || put "$k" "$(kv KDEF "$k")"   # a closed gate still writes the default
      continue
    fi
    a="$(kv KASK "$k")"
    if [ "$a" = always ] || { [ "$a" = advanced ] && [ "$ADVANCED" = 1 ]; }; then ask_key "$k"
    elif [ -z "$(get "$k")" ] && [ "$a" = advanced ]; then
      local d; d="$(kv KDEF "$k")"; case "$d" in =*) d="$(get "${d#=}")" ;; esac; put "$k" "$d"
    fi
  done
}

REFUSED=""
refuse() { REFUSED="$REFUSED
   $*"; }  # refuse TEXT: a REFUSED line for the plan; the run stops before any change
