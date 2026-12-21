# shellcheck shell=bash
# The step registry and dispatcher (3.4.0). Sourced by harness/azure/setup.sh after lib/ and the
# setup-questions.json assignments (STEPS_RUN_ORDER, STEPS_ALL, COMMANDS, SPART_<id>, SNEEDS_<id>, ...).
#
# Contract for a step file steps/<id>.sh (id from setup-questions.json "steps", fn = id with - as _):
#   step_<fn>_ask        optional: ask this step's keys (default: ask_step_keys <id>)
#   step_<fn>_installed  optional, read only: status 0 when the step is installed (used by "needs")
#   step_<fn>_plan       read only: print this step's part of the plan; call refuse "TEXT" for a REFUSED line
#   step_<fn>_apply      idempotent: deploy
#   step_<fn>_check      read only, after apply: verify, die on a problem
# A step file that defines step_<fn>_apply is "built"; until then the command falls back to the
# 3.3.1 code in lib/legacy.sh where one exists, else stops ("not built yet").
# A command file (upgrade, add-repo, migrate, teardown, status, doctor, access) defines cmd_<fn> TARGET.
# The file is sourced, never run: define functions only.

step_built() {  # step_built STEP...: every one has its apply function
  local s
  for s in "$@"; do declare -F "step_$(fn "$s")_apply" >/dev/null || return 1; done
}
cmd_built() { declare -F "cmd_$(fn "$1")" >/dev/null; }

is_step() { case " $STEPS_ALL " in *" $1 "*) return 0 ;; esac; return 1; }
is_command() { case " $COMMANDS " in *" $1 "*) return 0 ;; esac; return 1; }

not_built() { die "'$1' is not built yet on this branch (harness 3.4.0 in progress); nothing changed"; }

all_steps() {  # the steps of "all": run_order, without the Azure and Entra ones when ESTATE_PARTS=none
  local s
  for s in $STEPS_RUN_ORDER; do
    if [ "$(get ESTATE_PARTS)" = none ] && [ "$(kv SPART "$(fn "$s")")" = estate ]; then continue; fi
    printf '%s ' "$s"
  done
}

step_config() {  # load setup.env, ask the common keys and each step's keys, derive names; saves unless a dry run
  load_config "$CONFIG"
  if [ "$NOASK" = 1 ] && [ ! -f "$CONFIG" ]; then die "no terminal to ask and no answers: $CONFIG not found (copy setup.env.example)"; fi
  [ "$NOASK" = 0 ] && say "Answers are saved to $CONFIG. Press Enter to keep the value in brackets, '-' for empty."
  collect_place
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
    if declare -F "step_$(fn "$n")_installed" >/dev/null && ! "step_$(fn "$n")_installed"; then
      refuse "$s needs step $n first: harness/azure/setup.sh $n"
    fi
  done
}

run_steps() {  # run_steps STEP...: one plan for all of them, one "yes", then apply and check each in order
  local s
  step_config "$@"
  REFUSED=""
  for s in "$@"; do needs_check "$s" "$@"; done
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
  if [ "$DRY" = 1 ]; then say ""; say "Dry run: nothing changed."; return 0; fi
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
}

dispatch() {  # dispatch COMMAND TARGET
  local c="$1" t="${2:-}"
  case "$c" in help) usage 0 ;; esac
  is_step "$c" || is_command "$c" || [ "$c" = all ] || { echo "unknown command: $c (see --help)" >&2; exit 2; }
  if is_step "$c" && [ -n "$t" ]; then echo "$c takes no argument: $t" >&2; exit 2; fi
  az account show -o none 2>/dev/null || die "not signed in to Azure: az login"
  case "$c" in
    all)
      # shellcheck disable=SC2046
      if step_built $STEPS_RUN_ORDER; then load_config "$CONFIG"; run_steps $(all_steps); else legacy_all; fi ;;
    teardown)
      case "$t" in
        github|harness|all) ;;
        "") say "teardown deletes nothing without a target. Choose one (each shows its plan and asks for the resource group name):"
            say "   harness/azure/setup.sh teardown github    the harness alert rules and the GitHub dashboards"
            say "   harness/azure/setup.sh teardown harness   the GitHub part and the core part; the Azure and Entra part stays"
            say "   harness/azure/setup.sh teardown all       everything this install created"
            if cmd_built teardown; then cmd_teardown ""; fi
            return 0 ;;
        *) echo "teardown takes github, harness or all" >&2; exit 2 ;;
      esac
      if cmd_built teardown; then cmd_teardown "$t"
      elif [ "$t" = all ]; then TEARDOWN=1; legacy_all
      else not_built "teardown $t"; fi ;;
    add-repo)
      printf '%s\n' "$t" | grep -Eq '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$' || { echo "add-repo takes OWNER/REPO" >&2; exit 2; }
      if cmd_built add-repo; then cmd_add_repo "$t"; else ADD_REPO="$t"; legacy_all; fi ;;
    access)
      case "$t" in snapshot|check) ;; *) echo "access takes snapshot or check" >&2; exit 2 ;; esac
      if cmd_built access; then cmd_access "$t"; else not_built "access $t"; fi ;;
    github-dashboards)
      if step_built "$c"; then run_steps "$c"; else ONLY=dashboard; legacy_all; fi ;;
    *)
      # if/else, never "a && b || c": a function called in such a list runs without set -e.
      if is_step "$c"; then
        if step_built "$c"; then run_steps "$c"; else not_built "$c"; fi
      elif cmd_built "$c"; then "cmd_$(fn "$c")" "$t"
      else not_built "$c"; fi ;;
  esac
}
