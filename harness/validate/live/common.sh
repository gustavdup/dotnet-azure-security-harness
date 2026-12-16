# Shared helpers for the live tier runners (harness/docs/TESTING.md, T3 to T6). Sourced, not run.
#
# Three modes, set by the runner's flags:
#   --dry-run (default)  print every step; run nothing
#   --read-only          run the read-only steps (gh GET, az queries, verify); print the others
#   --execute            run every step; each step that changes GitHub or Azure, or posts anything,
#                        first asks the owner to type "yes" on the terminal (never assumed)
# Every step is logged with its mode to $LOG (default: a new file under $TMPDIR).

MODE=dry-run
LOG=${LOG:-$(mktemp "${TMPDIR:-/tmp}/harness-live.XXXXXX")}
PASSES=0; FAILS=0; HELD=0
declare -a RESULTS=()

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

# rw "why" CMD...: a step that changes something or posts; the owner confirms each one
rw() {
  local why=$1; shift
  if [ "$MODE" != execute ]; then log "WOULD RUN (changes: $why): $*"; return 0; fi
  owner_ok "$why: $*" || { log "HELD by the owner: $*"; HELD=$((HELD + 1)); return 3; }
  log "RUN (changes: $why): $*"; "$@"
}

# owner_ok "question": true only when the owner types yes on the terminal
owner_ok() {
  if [ ! -r /dev/tty ]; then log "no terminal to ask the owner: holding ($1)"; return 1; fi
  printf '\nOWNER STEP: %s\nType yes to go ahead, anything else to hold: ' "$1" > /dev/tty
  local ans; read -r ans < /dev/tty
  [ "$ans" = yes ]
}

# manual "text": a step only a person can do (approve a run, look at a screen); asks for the outcome
manual() {
  if [ "$MODE" != execute ]; then log "MANUAL STEP: $1"; return 0; fi
  if [ ! -r /dev/tty ]; then log "MANUAL STEP (no terminal, not done): $1"; HELD=$((HELD + 1)); return 3; fi
  printf '\nMANUAL STEP: %s\nType pass, fail or skip when done: ' "$1" > /dev/tty
  local ans; read -r ans < /dev/tty
  case "$ans" in
    pass) result PASS "$1" ;;
    fail) result FAIL "$1" ;;
    *) log "skipped: $1"; HELD=$((HELD + 1)) ;;
  esac
}

result() {  # result PASS|FAIL|HELD "what"
  RESULTS+=("$1  $2")
  case "$1" in PASS) PASSES=$((PASSES + 1)) ;; FAIL) FAILS=$((FAILS + 1)) ;; *) HELD=$((HELD + 1)) ;; esac
  log "$1: $2"
}

need() { for t in "$@"; do command -v "$t" >/dev/null || { echo "needs $t on PATH" >&2; exit 2; }; done; }

finish() {  # finish TIER
  {
    echo
    echo "$1 ($MODE) $(date -u +%Y-%m-%dT%H:%MZ)"
    [ ${#RESULTS[@]} -gt 0 ] && printf '  %s\n' "${RESULTS[@]}"
    echo "  pass $PASSES, fail $FAILS, held or skipped $HELD. Log: $LOG"
    [ "$MODE" = dry-run ] && echo "  dry run: nothing was run. Read the WOULD RUN lines, then use --read-only or --execute."
  } | tee -a "$LOG"
  [ "$FAILS" = 0 ]
}
