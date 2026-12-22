# shellcheck shell=bash
# The step registry and dispatcher (3.4.0). Sourced by harness/azure/setup.sh after lib/ and the
# setup-questions.json assignments (STEPS_RUN_ORDER, STEPS_ALL, COMMANDS, SPART_<fn>, SNEEDS_<fn>, ...).
#
# Contract for a step file steps/<id>.sh (id from setup-questions.json "steps", fn = id with - as _):
#   step_<fn>_plan       read only: print this step's part of the plan; call refuse "TEXT" for a REFUSED line
#   step_<fn>_apply      idempotent: deploy (tags inside the Bicep deployment: tags_json PART)
#   step_<fn>_check      read only, after apply: verify, die on a problem
#   step_<fn>_ask        optional: ask this step's keys (default: ask_step_keys <id>)
#   step_<fn>_installed  read only: return 0 installed, 1 not installed, 2 could not read. Optional when
#                        the step has a deployment in setup-questions.json (default: that deployment exists
#                        with provisioningState Succeeded); MANDATORY when it has none (estate-logs, core-reader).
# A step file that defines step_<fn>_apply is "built". There is no fallback to the 3.3.1 flow: a command
# whose steps are not all built stops and lists them.
# A command file defines cmd_<fn> TARGET (upgrade, add-repo, teardown, status with cmd_doctor
# and cmd_access). The file is sourced, never run: define functions only.
# Loading: run_steps uses step_config (asks, saves); with ASK=0 (upgrade) it uses load_install
# (no question, no save). Commands that only read (status, doctor, access, teardown) call load_install.
# Never "A && B || C" around a function call, and never a function that can die inside $(...) used as
# an argument: bash drops set -e there.

step_built() {  # step_built STEP...: every one has its apply function
  local s
  for s in "$@"; do declare -F "step_$(fn "$s")_apply" >/dev/null || return 1; done
}
cmd_built() { declare -F "cmd_$(fn "$1")" >/dev/null; }
unbuilt() { local s; for s in "$@"; do step_built "$s" || printf '%s ' "$s"; done; }

is_step() { case " $STEPS_ALL " in *" $1 "*) return 0 ;; esac; return 1; }
is_command() { case " $COMMANDS " in *" $1 "*) return 0 ;; esac; return 1; }

not_built() { die "this copy of setup.sh has no implementation of $1 (a file under harness/azure/steps/ is missing or damaged: check out the release tag again). Nothing changed"; }

step_installed() {  # step_installed STEP: 0 installed, 1 not installed; dies when it cannot tell
  local s="$1" f d st rc
  f="$(fn "$s")"
  if declare -F "step_${f}_installed" >/dev/null; then
    rc=0; "step_${f}_installed" || rc=$?
    [ "$rc" -le 1 ] || die "could not read whether step $s is installed (step_${f}_installed returned $rc)"
    return "$rc"
  fi
  d="$(kv SDEPLOY "$f")"
  [ -n "$d" ] || die "step $s has no deployment and no step_${f}_installed: it cannot be checked as a prerequisite"
  if ! st="$(az deployment group show $(S) -g "$RG" -n "$d" --query properties.provisioningState -o tsv 2>&1)"; then
    case "$st" in *DeploymentNotFound*|*"could not be found"*|*ResourceGroupNotFound*) return 1 ;; esac
    die "could not read deployment $d in $RG (step $s): $st"
  fi
  [ "$st" = Succeeded ]
}

all_steps() {  # the steps of "all": run_order; ESTATE_PARTS=none drops estate-alerts and estate-dashboard
  local s
  for s in $STEPS_RUN_ORDER; do
    if [ "$(get ESTATE_PARTS)" = none ]; then case "$s" in estate-alerts|estate-dashboard) continue ;; esac; fi
    printf '%s ' "$s"
  done
}

load_install() {  # setup.env, placement and names; no question, no save (upgrade, status, teardown)
  [ -f "$CONFIG" ] || die "no answers: $CONFIG not found (run the first install, or --config FILE)"
  load_config "$CONFIG"
  local NOASK=1
  collect_place
  derive
}

step_config() {  # load setup.env, ask placement, the common keys, then each step's keys; derive; save unless dry
  load_config "$CONFIG"
  if [ "$NOASK" = 1 ] && [ ! -f "$CONFIG" ]; then die "no terminal to ask and no answers: $CONFIG not found (copy setup.env.example)"; fi
  [ "$NOASK" = 0 ] && say "Answers are saved to $CONFIG. Press Enter to keep the value in brackets, '-' for empty."
  collect_place
  ask_step_keys common
  [ "$1" != @all ] || set -- $(all_steps)
  STEP_LIST="$*"
  local s
  for s in "$@"; do
    if declare -F "step_$(fn "$s")_ask" >/dev/null; then "step_$(fn "$s")_ask"; else ask_step_keys "$s"; fi
  done
  derive
  [ "$DRY" = 1 ] || save_config
}

needs_check() {  # needs_check STEP RUN-LIST...: a need outside this run that is not installed is REFUSED
  local s="$1" n; shift
  for n in $(kv SNEEDS "$(fn "$s")"); do
    case " $* " in *" $n "*) continue ;; esac
    if ! step_installed "$n"; then refuse "$s needs step $n first: harness/azure/setup.sh $n"; fi
  done
}

tools_check() {  # tools_check STEP...: the tools these steps name in setup-questions.json
  local s t
  for s in "$@"; do
    for t in $(kv STOOLS "$(fn "$s")"); do
      command -v "$t" >/dev/null 2>&1 || die "$t is not installed (step $s needs it; see harness/docs/SETUP-GUIDE.md 0.4)"
    done
  done
}

run_steps() {  # run_steps STEP... | @all: one plan for all of them, one "yes", then apply and check each in order
  local s
  if [ "$1" = @all ]; then
    local missing; missing="$(unbuilt $STEPS_RUN_ORDER)"
    [ -z "$missing" ] || not_built "steps $missing(all needs every step in run order)"
  fi
  tools_check $( [ "$1" = @all ] && echo "$STEPS_RUN_ORDER" || echo "$@")
  if [ "${ASK:-1}" = 0 ]; then
    load_install
    if [ "$1" = @all ]; then set -- $(all_steps); fi
    STEP_LIST="$*"
  else
    step_config "$@"
    # shellcheck disable=SC2086
    set -- $STEP_LIST
  fi
  REFUSED=""
  for s in "$@"; do needs_check "$s" "$@"; done
  if [ "$(get ESTATE_PARTS)" = none ] && [ "$STEP_LIST" = "$(all_steps | sed 's/ $//')" ]; then
    say " skipped: estate-alerts, estate-dashboard (ESTATE_PARTS=none)"
  fi
  for s in "$@"; do
    step "$s: $(kv STITLE "$(fn "$s")") ($(kv SPART "$(fn "$s")"))"
    say " $(kv SWHAT "$(fn "$s")")"
    "step_$(fn "$s")_plan"
  done
  # Group V: say before any change which steps page the owner through W-4 (and every other side effect).
  local side pages=""
  for s in "$@"; do
    if [ "$(kv SPAGES "$(fn "$s")")" = yes ]; then pages="$pages $s"; fi
    side="$(kv SSIDE "$(fn "$s")")"
    [ -z "$side" ] || printf '%s\n' "$side" | sed "s/^/ Side effect ($s): /"
  done
  [ -z "$pages" ] || say "NOTE: this run pages the on-call owner through W-4 (writes by:$pages). Tell them first."
  if [ -n "$REFUSED" ]; then say ""; say "REFUSED:$REFUSED"; fi
  if [ "$DRY" = 1 ]; then
    say ""; say "Dry run: nothing changed."
    [ -z "$REFUSED" ] || exit 3   # a refused plan: exit 3, so the skill and scripts stop without parsing text
    return 0
  fi
  [ -z "$REFUSED" ] || die "refused (see above); nothing changed"
  if [ "$YES" = 0 ]; then
    local a; printf '\nApply this plan? (yes/no) [no]: ' > "$TTY"; IFS= read -r a < "$TTY" || a=""
    [ "$a" = yes ] || die "not applied"
  fi
  for s in "$@"; do
    step "Apply $s"; "step_$(fn "$s")_apply"
    "step_$(fn "$s")_check"
  done
  step "Done: $*"
  if [ "$(get USES_FORTIGATE)" = yes ] && ! case " $* " in *" estate-vpn "*) true ;; *) false ;; esac; then
    say "Next (FortiGate): harness/azure/setup.sh estate-vpn (VPN sign-in alerts, VPN_LOG_SOURCE=$(get VPN_LOG_SOURCE))"
  fi
}

dispatch() {  # dispatch COMMAND TARGET
  local c="$1" t="${2:-}"
  case "$c" in help) usage 0 ;; esac
  is_step "$c" || is_command "$c" || [ "$c" = all ] || { echo "unknown command: $c (see --help)" >&2; exit 2; }
  if { is_step "$c" || [ "$c" = all ]; } && [ -n "$t" ]; then echo "$c takes no argument: $t" >&2; exit 2; fi
  case "$c" in
    teardown) case "$t" in github|harness|all|"") ;; *) echo "teardown takes github, harness or all" >&2; exit 2 ;; esac ;;
    add-repo) printf '%s\n' "$t" | grep -Eq '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$' || { echo "add-repo takes OWNER/REPO" >&2; exit 2; } ;;
    access) case "$t" in snapshot|check) ;; *) echo "access takes snapshot or check" >&2; exit 2 ;; esac ;;
  esac
  # doctor and status report tools and sign-in themselves; self-improve is GitHub only (no az call);
  # everything else needs a signed-in az (self-improve-foundry too: its plan is an az what-if).
  case "$c" in
    doctor|status|self-improve) ;;
    *) command -v az >/dev/null 2>&1 || die "az is not installed (see harness/docs/SETUP-GUIDE.md 0.4)"
       az account show -o none 2>/dev/null || die "not signed in to Azure: az login" ;;
  esac
  case "$c" in
    all) run_steps @all ;;
    teardown)
      if [ -z "$t" ]; then
        say "teardown deletes nothing without a target. Choose one (each shows its plan and asks for the resource group name):"
        say "   harness/azure/setup.sh teardown github    the harness alert rules and the GitHub dashboards"
        say "   harness/azure/setup.sh teardown harness   the GitHub part and the core part; the Azure and Entra part stays"
        say "   harness/azure/setup.sh teardown all       everything this install created"
        if cmd_built teardown; then cmd_teardown ""; fi
        return 0
      fi
      if cmd_built teardown; then cmd_teardown "$t"; else not_built "teardown"; fi ;;
    *)
      if is_step "$c"; then
        if step_built "$c"; then run_steps "$c"; else not_built "step $c"; fi
      elif cmd_built "$c"; then "cmd_$(fn "$c")" "$t"
      else not_built "$c"; fi ;;
  esac
}
