# Shared helpers for the live tier runners (harness/docs/TESTING.md, T3 to T6). Sourced, not run.
#
# Three modes, set by the runner's flags:
#   --dry-run (default)  print every step; run nothing
#   --read-only          run the read-only steps (gh GET, az queries, verify); print the others
#   --execute            run every step; each step that changes GitHub or Azure, or posts anything,
#                        first asks the owner to type "yes" on the terminal (never assumed)
# Confirm once (a runner that offers it, drills.sh --confirm-once): the runner lists every change
# step with plan_step, then confirm_plan prints the whole plan and asks the owner once on the
# terminal. After a yes, rw runs the steps the plan names without asking again; a step the plan
# does not name still asks. The answer is read from /dev/tty only (a person at the keyboard, never
# stdin or a variable). No terminal, or anything but yes: nothing is run and the tier is INCOMPLETE.
# Every step is logged with its mode to $LOG (default: a new file under $TMPDIR).
# Exit code of finish: 0 all ran and passed; 1 a check failed; 4 INCOMPLETE (read-only or execute
# mode with a step held or skipped, or nothing passed): never read that as a pass.

MODE=dry-run
LOG=${LOG:-$(mktemp "${TMPDIR:-/tmp}/harness-live.XXXXXX")}
PASSES=0; FAILS=0; HELD=0
CONFIRMED_ONCE=0
declare -a RESULTS=() PLAN_PATTERNS=() PLAN_LINES=()

parse_mode() {  # parse_mode "$@": sets MODE; leaves other arguments in ARGS
  ARGS=()
  for a in "$@"; do
    case "$a" in
      --dry-run) MODE=dry-run ;;
      --read-only) MODE=read-only ;;
      --execute) MODE=execute ;;
      *) ARGS+=("$a") ;;
    esac
  done
}

log() { printf '%s %s\n' "$(date -u +%H:%M:%SZ)" "$*" | tee -a "$LOG" >&2; }
section() { printf '\n== %s\n' "$*" | tee -a "$LOG" >&2; }

# ro CMD...: a read-only step (runs in read-only and execute modes)
ro() {
  if [ "$MODE" = dry-run ]; then log "WOULD RUN (read-only): $*"; return 0; fi
  log "RUN (read-only): $*"; "$@"
}

# rw "why" CMD...: a step that changes something or posts; the owner confirms each one (or, after
# confirm_plan, the plan that names it). Returns 3 when held.
rw() {
  local why=$1; shift
  if [ "$MODE" != execute ]; then log "WOULD RUN (changes: $why): $*"; return 0; fi
  if [ "$CONFIRMED_ONCE" = 1 ] && plan_covers "$why"; then
    log "RUN (changes: $why; in the plan the owner confirmed): $*"; "$@"; return
  fi
  owner_ok "$why: $*" || { log "HELD by the owner: $*"; HELD=$((HELD + 1)); return 3; }
  log "RUN (changes: $why): $*"; "$@"
}

# has_tty: true only when a controlling terminal can be opened (a readable /dev/tty node is not enough)
has_tty() { ( exec </dev/tty ) 2>/dev/null; }

# owner_ok "question": true only when the owner types yes on the terminal
owner_ok() {
  if ! has_tty; then log "no terminal to ask the owner: holding ($1)"; return 1; fi
  printf '\nOWNER STEP: %s\nType yes to go ahead, anything else to hold: ' "$1" > /dev/tty
  local ans=""; read -r ans < /dev/tty || ans=""
  [ "$ans" = yes ]
}

# plan_step "why pattern" "plan line": a change step the confirm-once plan covers. The pattern is a
# shell glob matched against rw's "why" (for example "close drill pull request #*").
plan_step() { PLAN_PATTERNS+=("$1"); PLAN_LINES+=("$2"); }

plan_covers() {
  local p
  for p in ${PLAN_PATTERNS[@]+"${PLAN_PATTERNS[@]}"}; do
    # shellcheck disable=SC2053  # p is a glob on purpose
    [[ "$1" == $p ]] && return 0
  done
  return 1
}

# confirm_plan "title": print every plan line, then ask the owner once on the terminal. True only
# on yes in execute mode; in dry-run and read-only modes it prints the plan and asks nothing.
confirm_plan() {
  {
    printf '\nPLAN: %s (%s change steps)\n' "$1" "${#PLAN_LINES[@]}"
    [ ${#PLAN_LINES[@]} -gt 0 ] && printf '  - %s\n' "${PLAN_LINES[@]}"
  } | tee -a "$LOG" >&2
  if [ "$MODE" != execute ]; then log "plan printed only ($MODE mode): nothing asked, nothing changed"; return 0; fi
  if ! has_tty; then
    log "no terminal to ask the owner: the whole plan is held, nothing was changed"
    RESULTS+=("HELD  confirm-once: no terminal to ask the owner"); HELD=$((HELD + 1)); return 1
  fi
  printf '\nOWNER STEP (asked once for the whole plan above): type yes to run every step in it, anything else to hold them all: ' > /dev/tty
  local ans=""; read -r ans < /dev/tty || ans=""
  if [ "$ans" = yes ]; then CONFIRMED_ONCE=1; log "the owner confirmed the whole plan once at the terminal"; return 0; fi
  log "the owner did not confirm the plan: nothing was changed"
  RESULTS+=("HELD  confirm-once: the owner did not type yes"); HELD=$((HELD + 1)); return 1
}

# manual "text": a step only a person can do (approve a run, look at a screen); asks for the outcome
manual() {
  if [ "$MODE" != execute ]; then log "MANUAL STEP: $1"; return 0; fi
  if ! has_tty; then log "MANUAL STEP (no terminal, not done): $1"; RESULTS+=("HELD  $1"); HELD=$((HELD + 1)); return 3; fi
  printf '\nMANUAL STEP: %s\nType pass, fail or skip when done: ' "$1" > /dev/tty
  local ans=""; read -r ans < /dev/tty || ans=""
  case "$ans" in
    pass) result PASS "$1" ;;
    fail) result FAIL "$1" ;;
    *) log "skipped: $1"; RESULTS+=("HELD  $1"); HELD=$((HELD + 1)) ;;
  esac
}

result() {  # result PASS|FAIL|HELD "what"
  RESULTS+=("$1  $2")
  case "$1" in PASS) PASSES=$((PASSES + 1)) ;; FAIL) FAILS=$((FAILS + 1)) ;; *) HELD=$((HELD + 1)) ;; esac
  log "$1: $2"
}

need() { for t in "$@"; do command -v "$t" >/dev/null || { echo "needs $t on PATH" >&2; exit 2; }; done; }

finish() {  # finish TIER: the summary; returns 0 (all passed), 1 (FAIL) or 4 (INCOMPLETE)
  local verdict=PASS code=0
  if [ "$FAILS" != 0 ]; then verdict=FAIL; code=1
  elif [ "$MODE" != dry-run ] && { [ "$HELD" != 0 ] || [ "$PASSES" = 0 ]; }; then verdict=INCOMPLETE; code=4
  elif [ "$MODE" = dry-run ]; then verdict="DRY RUN"; fi
  {
    echo
    echo "$1 ($MODE) $(date -u +%Y-%m-%dT%H:%MZ)"
    [ ${#RESULTS[@]} -gt 0 ] && printf '  %s\n' "${RESULTS[@]}"
    echo "  $verdict: pass $PASSES, fail $FAILS, held or skipped $HELD. Log: $LOG"
    [ "$verdict" = INCOMPLETE ] && echo "  INCOMPLETE: $([ "$HELD" != 0 ] && echo "$HELD step(s) held or skipped" || echo "nothing passed"). This is not a pass (exit 4)."
    [ "$MODE" = dry-run ] && echo "  dry run: nothing was run. Read the WOULD RUN lines, then use --read-only or --execute."
  } | tee -a "$LOG"
  return $code
}
