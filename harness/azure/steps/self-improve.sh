# shellcheck shell=bash
# Command self-improve (4.0.0, plan 3.3 and 3.9, group Z2). GitHub only: no Azure call anywhere in
# this file, and nothing is ever pushed to a repo's branch. Contract in steps/_registry.sh; functions only.
#
#   self-improve settings  asks the self-improve keys (setup-questions.json, step self-improve; --advanced
#                          for roles' providers and the limits), saves them to setup.env, and writes for
#                          each repo in SI_REPOS (empty: GITHUB_REPO) a .harness/self-improve.yml into
#                          <folder of setup.env>/self-improve-staged/OWNER/REPO/, checked with the
#                          harness's own loader; with engine cloud-agent also the two Copilot files
#                          (.github/workflows/copilot-setup-steps.yml, .github/agents/harness-self-improve.agent.md).
#                          A person copies them into the repo and merges them by pull request.
#   self-improve on        sets the repo variable HARNESS_SELF_IMPROVE to on, for each repo in SI_REPOS.
#                          Refused (nothing set on any repo) when a repo's .harness/self-improve.yml on the
#                          default branch is missing, says enabled: false, is not valid, or has no data
#                          approval, or when its environment harness-self-improve does not exist or is not
#                          limited to the default branch (env_check). Shows the plan and asks (--yes: no question; plan / --dry-run: plan only).
#   self-improve off       sets it to off on each repo in SI_REPOS. Never refused: every repo is tried (an
#                          unreadable variable is written anyway); the ones that failed are listed, exit 1. A hosted agent session
#                          already running is not stopped by the variable: stop it in the repo's Agents tab.
#   self-improve status    per repo: switch, provider, engine, start policy, roles (model, effort, honoured),
#                          credentials present (names only), limits, startup smoke, harness channel.
#   self-improve doctor    the same, plus the problems; exit 1 when a repo that is on (or enabled) has one.
#                          --live: also one tiny call per role, with the credentials in the person's own shell.
#   self-improve identity  beta.5 (B5E): the agent identity floor per repo, read only: the App has neither the
#                          Workflows nor the Administration permission, is no code owner and no ruleset bypass actor;
#                          the Copilot engine needs two code owners. Exit 1 on a FAIL or an ERROR (unreadable is
#                          ERROR: a personal account's App needs HARNESS_SI_APP_KEY_FILE, a local copy of its key).
# The repos: --repo OWNER/REPO (repeatable), --all-repos (SI_REPOS and GITHUB_REPO), else SI_REPOS, else GITHUB_REPO.
# A bare `self-improve` changes nothing and lists these.

SI_TARGETS="settings on off status doctor identity"

si_load() {  # the answers, without the Azure placement (no subscription is needed here)
  load_config "$CONFIG"
}

si_repo_list() {  # the repos as written (comma list): --repo, --all-repos, else SI_REPOS, else GITHUB_REPO
  local r
  if [ -n "${SI_REPO_ARG:-}" ]; then r="$SI_REPO_ARG"
  elif [ "${SI_ALL_REPOS:-0}" = 1 ]; then r="$(get SI_REPOS)"; r="${r:+$r,}$(get GITHUB_REPO)"
  else r="$(get SI_REPOS)"; r="${r:-$(get GITHUB_REPO)}"; fi
  printf '%s' "$r" | sed 's/^,*//; s/,*$//'
}

si_repos() {  # the repos this command acts on, one per line
  local r; r="$(si_repo_list)"
  [ -n "$r" ] || die "no repo: set SI_REPOS (or GITHUB_REPO) in $CONFIG, give --repo OWNER/REPO, or run harness/azure/setup.sh self-improve settings"
  printf '%s\n' "$r" | tr ',' '\n' | sed 's/^ *//; s/ *$//' | awk 'NF && !seen[tolower($0)]++'
}

si_py() {  # si_py ARGS...: harness/azure/lib/selfimprove_setup.py with the self-improve answers as SI_* variables
  local k envs=()
  for k in $KEYS; do
    case "$(kv KSTEP "$k")" in self-improve) envs+=("$k=$(get "$k")") ;; esac
  done
  env "${envs[@]}" PYTHONPATH="$ROOT/harness/lib${PYTHONPATH:+:$PYTHONPATH}" python3 -P "$HERE/lib/selfimprove_setup.py" "$@"
}

si_python_version() {  # the version of the python3 on PATH (the one every self-improve command runs), e.g. 3.9.6
  python3 --version 2>&1 | awk '/^Python [0-9]/ { print $2; exit }'
}

si_lib_ok() {  # status 0 when python3 can load the harness library; otherwise SI_LIB_WHY says what to do (FIX10-3)
  local py ver
  SI_LIB_WHY="" SI_LIB_SHORT=""
  py="$(command -v python3 2>/dev/null)" || { SI_LIB_WHY="python3 is not installed (harness/docs/SETUP-GUIDE.md 0.4)"; return 1; }
  ver="$(si_python_version)"
  case "$ver" in
    3.1[1-9]*|3.[2-9][0-9]*|[4-9].*) ;;
    *) SI_LIB_WHY="python3 is ${ver:-of an unknown version} ($py); this command needs Python 3.11 or later: activate the virtual environment of harness/docs/SETUP-GUIDE.md 0.4 (or put a python3 of 3.11 or later first on PATH), then run this again"
       SI_LIB_SHORT="too old for self-improve, install-callers and repo-baseline (they need 3.11 or later: SETUP-GUIDE 0.4)"
       return 1 ;;
  esac
  if ! python3 -P -c 'import yaml' >/dev/null 2>&1; then
    SI_LIB_WHY="python3 $ver ($py) has no PyYAML: install the packages of harness/requirements.txt into that Python (its own pip), or activate the virtual environment of harness/docs/SETUP-GUIDE.md 0.4, then run this again"
    SI_LIB_SHORT="no PyYAML: install harness/requirements.txt into this Python, or the virtual environment of SETUP-GUIDE 0.4"
    return 1
  fi
  if ! PYTHONPATH="$ROOT/harness/lib" python3 -P -c 'import harnesslib.selfimprove.config' >/dev/null 2>&1; then
    SI_LIB_WHY="python3 $ver ($py) cannot load the harness library from $ROOT/harness/lib (run this from a full harness checkout)"
    SI_LIB_SHORT="cannot load the harness library from $ROOT/harness/lib"
    return 1
  fi
}

si_lib_short() {  # the one-line reason for a status line, after si_lib_ok returned 1
  printf '%s' "${SI_LIB_SHORT:-$SI_LIB_WHY}"
}

si_stage_dir() {  # where settings writes; a .gitignore inside keeps it out of any commit
  local d; d="$(cd "$(dirname "$CONFIG")" && pwd)/self-improve-staged"
  mkdir -p "$d"; [ -f "$d/.gitignore" ] || printf '*\n' > "$d/.gitignore"
  printf '%s' "$d"
}

si_settings() {
  load_config "$CONFIG"
  if [ "$NOASK" = 1 ] && [ ! -f "$CONFIG" ]; then die "no terminal to ask and no answers: $CONFIG not found (copy setup.env.example)"; fi
  [ "$NOASK" = 0 ] && say "Answers are saved to $CONFIG. Press Enter to keep the value in brackets, '-' for empty."
  ask_step_keys self-improve
  validate_keys
  [ "$DRY" = 1 ] || save_config
  si_lib_ok || die "$SI_LIB_WHY"
  local r out rc bad=0 stage repos
  repos="$(si_repos)" || exit 1
  if [ "$DRY" = 1 ]; then stage="$RUNTMP/self-improve-staged"; else stage="$(si_stage_dir)"; fi
  step "Self-improvement settings ($( [ "$DRY" = 1 ] && echo 'dry run: written to a temp folder, removed at exit' || echo "$stage"))"
  for r in $repos; do
    out="$stage/$r"
    rc=0; si_py render --repo "$r" --out "$out" || rc=$?
    [ "$rc" = 0 ] || bad=1
  done
  [ "$bad" = 0 ] || die "refused: fix the answers above (harness/azure/setup.sh self-improve settings --advanced), nothing staged for that repo"
  say ""
  say "Next, per repo: copy the staged files into a clone, open a pull request and have it reviewed and merged"
  say "(agent-locked paths: a person's pull request). Then: harness/azure/setup.sh self-improve on"
  say "Credentials go in environment harness-self-improve only (harness/azure/setup.sh self-improve doctor names the missing ones)."
  [ "$(get SI_SWITCH)" = on ] || say "SI_SWITCH is off: the staged files say enabled: false, so self-improve on refuses these repos."
}

si_switch() {  # si_switch on|off
  local want="$1"
  si_load
  [ -f "$CONFIG" ] || [ -n "$(si_repo_list)" ] || die "no answers: $CONFIG not found (run harness/azure/setup.sh self-improve settings first)"
  if [ "$want" = off ]; then si_switch_off; return; fi
  si_switch_on
}

si_env_ok() {  # si_env_ok OWNER/REPO: the environment harness-self-improve exists, limited to the default branch (env_check)
  # shellcheck disable=SC2034  # REPO and ENVN are read by env_check (bash scope is dynamic)
  local REPO="$1" ENVN="$SI_ENVIRONMENT"
  env_check
  case "$ENV_STATE" in
    ok) return 0 ;;
    new) SI_ENV_WHY="environment $SI_ENVIRONMENT does not exist (repo-baseline plan --apply creates it, limited to $ENV_BRANCH)" ;;
    empty) SI_ENV_WHY="environment $SI_ENVIRONMENT allows selected branches but lists none: add $ENV_BRANCH only" ;;
    *) SI_ENV_WHY="environment $SI_ENVIRONMENT: ${ENV_STATE#*: }" ;;
  esac
  return 1
}

si_switch_on() {  # all or nothing: refused for every repo when one is not ready
  local r rc cur why plan="" d n=0 repos
  si_lib_ok || die "$SI_LIB_WHY"
  repos="$(si_repos)" || exit 1
  REFUSED=""
  step "Self-improvement on: repo variable $SI_SWITCH_VAR"
  for r in $repos; do
    n=$((n + 1))
    rc=0; cur="$(si_switch_get "$r")" || rc=$?
    case "$rc" in 0) ;; 3) cur="(not set)" ;; *) refuse "$r: $SI_SWITCH_VAR could not be read (gh signed in as a repo admin?)"; continue ;; esac
    d="$RUNTMP/si-gate-$n"; mkdir -p "$d"
    rc=0; si_file_get "$r" .harness/self-improve.yml "$d/self-improve.yml" || rc=$?
    if [ "$rc" = 1 ]; then refuse "$r: .harness/self-improve.yml could not be read from the default branch"; continue; fi
    # Q17 (B5E): the default branch's baseline.toml, for the code-owner count (cloud-agent needs two owners).
    local bl=() brc=0
    si_file_get "$r" .harness/baseline.toml "$d/baseline.toml" || brc=$?
    case "$brc" in 0) bl=(--baseline "$d/baseline.toml") ;; *) bl=(--baseline "") ;; esac  # unreadable: never a pass
    rc=0; why="$(si_py gate --settings "$d/self-improve.yml" ${bl[@]+"${bl[@]}"})" || rc=$?
    if [ "$rc" != 0 ]; then refuse "$r: $why"; continue; fi
    # The environment holds every self-improvement secret: only the default branch may use it (FX-R1a, SETUP-4).
    SI_ENV_WHY=""
    if ! si_env_ok "$r"; then refuse "$r: $SI_ENV_WHY"; continue; fi
    if [ "$cur" = on ]; then say "   $r: already on"
    else say "   $r: $cur -> on"; plan="$plan $r"; fi
  done
  if [ -n "$REFUSED" ]; then say ""; say "REFUSED:$REFUSED"; fi
  if [ "$DRY" = 1 ]; then
    say ""; say "Dry run: nothing changed."
    [ -z "$REFUSED" ] || exit 3
    return 0
  fi
  [ -z "$REFUSED" ] || die "refused (see above); no switch was changed"
  [ -n "$plan" ] || { say "Nothing to change."; return 0; }
  if [ "$YES" = 0 ]; then
    local a; printf '\nSet %s to on on%s? (yes/no) [no]: ' "$SI_SWITCH_VAR" "$plan" > "$TTY"; IFS= read -r a < "$TTY" || a=""
    [ "$a" = yes ] || die "not applied"
  fi
  for r in $plan; do
    si_switch_set "$r" on || die "could not set $SI_SWITCH_VAR on $r (repo admin needed)"
    say "   $r: $SI_SWITCH_VAR=on"
  done
}

si_switch_off() {  # never refused: every repo is tried, whatever its read or another repo's write did (FX-R1a, SETUP-2)
  local r rc cur plan="" failed="" repos
  repos="$(si_repos)" || exit 1
  step "Self-improvement off: repo variable $SI_SWITCH_VAR"
  for r in $repos; do
    rc=0; cur="$(si_switch_get "$r")" || rc=$?
    case "$rc" in
      0) ;;
      3) cur="(not set)" ;;
      *) cur="(could not be read)" ;;
    esac
    if [ "$cur" = off ]; then say "   $r: already off"
    else say "   $r: $cur -> off"; plan="$plan $r"; fi
  done
  if [ "$DRY" = 1 ]; then say ""; say "Dry run: nothing changed."; return 0; fi
  [ -n "$plan" ] || { say "Nothing to change."; si_off_note off; return 0; }
  if [ "$YES" = 0 ]; then
    local a; printf '\nSet %s to off on%s? (yes/no) [no]: ' "$SI_SWITCH_VAR" "$plan" > "$TTY"; IFS= read -r a < "$TTY" || a=""
    [ "$a" = yes ] || die "not applied"
  fi
  for r in $plan; do
    if si_switch_set "$r" off; then say "   $r: $SI_SWITCH_VAR=off"
    else say "   $r: could NOT set $SI_SWITCH_VAR=off"; failed="$failed $r"; fi
  done
  si_off_note off
  if [ -n "$failed" ]; then
    say ""
    say "NOT switched off (may still be on):$failed"
    say "Set $SI_SWITCH_VAR to off by hand on each (Settings > Secrets and variables > Actions > Variables; repo admin needed)."
    exit 1
  fi
}

si_off_note() {
  [ "$1" = off ] || return 0
  say "Off: the next run does nothing. A run in progress stops before its next AI call or write only when the repo has the reader token HARNESS_SI_VARS_TOKEN;"
  say "without it, cancel it: gh run list --workflow self-improve.yml --status in_progress, then gh run cancel <run id>. A Copilot cloud agent session that is already"
  say "running is not stopped by the variable: stop it in the repo's Agents tab; the harness ignores what it pushes."
}

si_report() {  # si_report status|doctor: one block per repo; doctor returns 1 when a counted problem exists
  local mode="$1" r d n=0 rc fail=0 repos
  si_load
  if ! si_lib_ok; then say "Self-improvement: not shown ($SI_LIB_WHY)"; return 0; fi
  repos="$(si_repos)" || exit 1
  for r in $repos; do
    n=$((n + 1)); d="$RUNTMP/si-report-$n"
    si_collect "$r" "$d"
    say ""
    rc=0; si_py report --dir "$d" --repo "$r" --wanted-channel "$(get HARNESS_CHANNEL)" $( [ "${SI_LIVE:-0}" = 1 ] && echo --live) || rc=$?
    case "$rc" in 0) ;; 1) fail=1 ;; *) say "   (the report for $r could not be made)"; fail=1 ;; esac
  done
  [ "$mode" = doctor ] || return 0
  say ""
  if [ "$fail" = 0 ]; then say "self-improve doctor: no problem that counts (problems count only where self-improvement is on or enabled)."
  else say "self-improve doctor: problem(s) above."; return 1; fi
}

si_identity() {  # beta.5 (B5E): selfimprove_setup.py identity per repo (read only); 1 when one has a FAIL or ERROR
  local r rc fail=0 repos
  si_load
  si_lib_ok || die "$SI_LIB_WHY"
  repos="$(si_repos)" || exit 1
  for r in $repos; do
    rc=0; si_py identity --repo "$r" || rc=$?
    [ "$rc" = 0 ] || fail=1
  done
  say ""
  if [ "$fail" = 0 ]; then say "self-improve identity: the floor holds."
  else say "self-improve identity: FAIL or ERROR above (unreadable is never a pass)."; return 1; fi
}

si_switch_lines() {  # for setup.sh status and doctor: one line per repo, the variable only (never dies)
  local r rc v repos
  repos="$(si_repo_list)"
  if [ -z "$repos" ] || ! command -v gh >/dev/null 2>&1; then
    say "   (no repo in setup.env, or gh missing: harness/azure/setup.sh self-improve status)"; return 0
  fi
  for r in $(printf '%s\n' "$repos" | tr ',' ' '); do
    rc=0; v="$(si_switch_get "$r")" || rc=$?
    case "$rc" in
      0) if [ "$v" = on ]; then say "   $r: ON ($SI_SWITCH_VAR=on)"; else say "   $r: off ($SI_SWITCH_VAR=$v)"; fi ;;
      3) say "   $r: off ($SI_SWITCH_VAR not set)" ;;
      *) say "   $r: unknown ($SI_SWITCH_VAR could not be read; gh needs a repo admin)" ;;
    esac
  done
  say "   details (provider, roles, credentials by name, limits, channel): harness/azure/setup.sh self-improve status"
}

cmd_self_improve() {  # cmd_self_improve settings|on|off|status|doctor|identity
  if [ "${SI_LIVE:-0}" = 1 ] && [ "${1:-}" != doctor ]; then echo "--live applies only to: self-improve doctor" >&2; exit 2; fi
  case "${1:-}" in
    settings) si_settings ;;
    on|off) si_switch "$1" ;;
    status) si_report status ;;
    doctor) si_report doctor ;;
    identity) si_identity ;;
    "") say "self-improve changes nothing without a target. Choose one:"
        say "   harness/azure/setup.sh self-improve settings   ask the settings, stage .harness/self-improve.yml per repo for a pull request"
        say "   harness/azure/setup.sh self-improve on         set the master switch $SI_SWITCH_VAR=on (refused until the repo's file is enabled and approved)"
        say "   harness/azure/setup.sh self-improve off        set it to off (never refused)"
        say "   harness/azure/setup.sh self-improve status     switch, provider, roles, credentials by name, limits, channel"
        say "   harness/azure/setup.sh self-improve doctor     the same, plus the problems (exit 1 when a repo that is on has one)"
        say "   harness/azure/setup.sh self-improve identity   the agent identity floor: App permissions, code owners, bypass actors" ;;
    *) echo "self-improve takes one of: $SI_TARGETS" >&2; exit 2 ;;
  esac
}
