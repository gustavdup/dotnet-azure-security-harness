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
# stdin or an environment variable). No terminal, or anything but yes: nothing is run and the tier
# is INCOMPLETE.
# One exception, for a disposable test repo only (drills.sh --approve-for OWNER/REPO, 3.3.1): after
# drills.sh has checked the repo (execute mode, the flag equals --repo, the repo's marker file says
# disposable_test_repo: true, not the harness repo), approve_noninteractive sets the approval for
# that run: confirm_plan says yes to the printed plan without a terminal and logs it, and rw runs
# only the steps that plan names. Any other change step is refused (HELD and logged), never asked
# and never answered yes: owner_ok says no while the approval is set. manual steps are never
# covered: without a terminal they are HELD; with a terminal a person is asked for pass, fail or
# skip. The state is reset here when sourced, so an exported variable cannot approve anything;
# azure.sh, release.sh and upgrade.sh never call it.
# Every step is logged with its mode to $LOG (default: a new file under $TMPDIR).
# Exit code of finish: 0 all ran and passed; 1 a check failed; 4 INCOMPLETE (read-only or execute
# mode with a step held or skipped, or nothing passed): never read that as a pass.

MODE=dry-run
LOG=${LOG:-$(mktemp "${TMPDIR:-/tmp}/harness-live.XXXXXX")}
PASSES=0; FAILS=0; HELD=0
CONFIRMED_ONCE=0
APPROVED_NONINTERACTIVE=0; APPROVAL_NOTE=""   # set only by approve_noninteractive, never from the environment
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
  if [ "$APPROVED_NONINTERACTIVE" = 1 ]; then  # --approve-for covers the printed plan only
    log "HELD: not in the confirmed plan, refused under --approve-for (no one was asked): $why: $*"
    RESULTS+=("HELD  not in the plan (--approve-for): $why"); HELD=$((HELD + 1)); return 3
  fi
  owner_ok "$why: $*" || { log "HELD by the owner: $*"; HELD=$((HELD + 1)); return 3; }
  log "RUN (changes: $why): $*"; "$@"
}

# has_tty: true only when a controlling terminal can be opened (a readable /dev/tty node is not enough)
has_tty() { ( exec </dev/tty ) 2>/dev/null; }

# approve_noninteractive REPO: the runner has checked that REPO is a marked disposable test repo;
# confirm_plan then says yes to the printed plan (logged), and only the steps it names run. The
# runner must build a plan (drills.sh: --approve-for implies --confirm-once).
approve_noninteractive() {
  APPROVAL_NOTE="owner approval given by --approve-for for test repo $1 (non-interactive)"
  APPROVED_NONINTERACTIVE=1
  readonly APPROVED_NONINTERACTIVE APPROVAL_NOTE
  log "$APPROVAL_NOTE"
}

# owner_ok "question": true only when the owner types yes on the terminal. Under approve_noninteractive
# it is always no: a question outside the confirmed plan is refused, never answered for the owner.
owner_ok() {
  if [ "$APPROVED_NONINTERACTIVE" = 1 ]; then log "refused under --approve-for, not in the confirmed plan: ($1)"; return 1; fi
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
  if [ "$APPROVED_NONINTERACTIVE" = 1 ]; then CONFIRMED_ONCE=1; log "$APPROVAL_NOTE: the whole plan above"; return 0; fi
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

# cleanup_branch_ok BRANCH STAMP DEFAULT: true only for a drill branch this run made (drill/*-STAMP,
# no "..", no space) that is not the repo's default branch. An unknown default branch refuses all.
cleanup_branch_ok() {
  local b=$1 stamp=$2 default=$3
  if [ -z "$default" ]; then log "REFUSED clean-up of $b: the default branch of the repo is not known"; return 1; fi
  if [ "$b" = "$default" ]; then log "REFUSED clean-up of $b: it is the default branch, never deleted"; return 1; fi
  if [ -z "$stamp" ] || [[ "$b" != drill/*-"$stamp" ]] || [[ "$b" == *..* ]] || [[ "$b" == *[[:space:]]* ]]; then
    log "REFUSED clean-up of $b: not a drill/*-$stamp branch of this run"; return 1
  fi
  return 0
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
    [ -n "$APPROVAL_NOTE" ] && echo "  $APPROVAL_NOTE; manual steps were not covered"
    echo "  $verdict: pass $PASSES, fail $FAILS, held or skipped $HELD. Log: $LOG"
    [ "$verdict" = INCOMPLETE ] && echo "  INCOMPLETE: $([ "$HELD" != 0 ] && echo "$HELD step(s) held or skipped" || echo "nothing passed"). This is not a pass (exit 4)."
    [ "$MODE" = dry-run ] && echo "  dry run: nothing was run. Read the WOULD RUN lines, then use --read-only or --execute."
  } | tee -a "$LOG"
  return $code
}
