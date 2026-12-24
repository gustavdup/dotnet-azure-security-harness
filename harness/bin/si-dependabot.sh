#!/usr/bin/env bash
# self-improve.yml, job si-detect: the two Dependabot steps the detector leaves to the workflow
# (group W1 for D2's detect_dependabot, plan 3.7).
#
#   si-dependabot.sh rerun RESULTS_DIR [EVENT_FILE]
#       The triggering gate run (workflow_run event, $GITHUB_EVENT_PATH or EVENT_FILE) on a Dependabot pull
#       request: when detect_dependabot.rerun_wanted() says so (first attempt, a fixable, flaky or
#       infrastructure failure), re-run its failed jobs once. The write goes through the controller's
#       guarded client, so the switch is read again first. Prints rerun=yes|no ($GITHUB_OUTPUT too).
#   si-dependabot.sh scan OUT_DIR
#       The weekly scan: every open Dependabot pull request whose latest finished gate run failed
#       is fed to the detector as if that run had just finished (its result files downloaded), so a
#       failure that never got its workflow_run (the switch was off, a missed run) is not lost. A
#       first attempt is re-run once instead (as above); its finished re-run then comes back here.
#       Writes OUT_DIR/dependabot-signals.json (the signals file format), nothing when none failed.
#
# Reads with GH_API_TOKEN (gh api with GH_TOKEN for downloads). Only numbers and commit ids from
# the API are used to build paths; Dependabot's titles and bodies are never read here.
set -euo pipefail
: "${GITHUB_REPOSITORY:?}" "${HARNESS_HOME:?}"
cmd="${1:-}" dir="${2:-}"
[ -n "$dir" ] || { echo "si-dependabot: usage: si-dependabot.sh rerun RESULTS_DIR | scan OUT_DIR" >&2; exit 2; }
export PYTHONPATH="$HARNESS_HOME/lib" PYTHONSAFEPATH=1 PYTHONNOUSERSITE=1
py="${PYTHON:-python}"

rerun() {  # rerun RESULTS_DIR EVENT_FILE
    "$py" -P - "$1" "$2" <<'PY'
import json, os, sys
from pathlib import Path
from harnesslib import paths
from harnesslib.selfimprove import cli, config, controller, detect, detect_dependabot as D, gh

results = Path(sys.argv[1])
event_path = sys.argv[2]
event = json.loads(Path(event_path).read_text()) if event_path and Path(event_path).exists() else {}
step = controller.Step.from_env()
ctx = detect.DetectContext(repo=step.repo, repo_root=paths.repo(), harness_home=paths.home(), settings=step.settings,
                           is_harness_repo=paths.is_central(), gh=step.reader,
                           results_dir=results if results.is_dir() else None, event=event)
want = D.rerun_wanted(ctx)
run_id = (event.get("workflow_run") or {}).get("id")
answer = "no"
if want and str(run_id or "").isdigit():
    try:
        step.gh.request("POST", f"/repos/{step.repo}/actions/runs/{int(run_id)}/rerun-failed-jobs")
        answer = "yes"
    except config.SwitchedOff as exc:
        print(f"self-improvement is off: {exc} (no re-run)")
print(f"rerun={answer}")
if os.environ.get("GITHUB_OUTPUT"):
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
        f.write(f"rerun={answer}\n")
PY
}

case "$cmd" in
  rerun) rerun "$dir" "${3:-${GITHUB_EVENT_PATH:-}}" ;;
  scan)
    mkdir -p "$dir"
    export GH_TOKEN="${GH_TOKEN:-${GH_API_TOKEN:-}}"
    repo="$GITHUB_REPOSITORY"
    default=$(gh api "repos/$repo" --jq .default_branch)
    files=()
    while read -r pr sha; do
      [[ "$pr" =~ ^[0-9]{1,13}$ && "$sha" =~ ^[0-9a-f]{40}$ ]] || continue
      # The latest finished gate run of this head (the caller's pr-gate.yml, or gate.yml in the harness repo).
      run=$(gh api "repos/$repo/actions/runs?head_sha=$sha&status=completed&per_page=50" \
        --jq '[.workflow_runs[] | select(.event == "pull_request") | select(.path | test("(^|/)(pr-gate|gate)\\.yml(@.*)?$"))] | sort_by(.created_at) | last // empty')
      [ -n "$run" ] || continue
      id=$(jq -r '.id' <<< "$run"); conclusion=$(jq -r '.conclusion' <<< "$run")
      [[ "$id" =~ ^[0-9]{1,15}$ ]] || continue
      [ "$conclusion" = failure ] || continue
      d="$dir/run-$id"; mkdir -p "$d/results"
      jq --arg b "$default" '{workflow_run: ., repository: {default_branch: $b}}' <<< "$run" > "$d/event.json"
      gh run download "$id" --repo "$repo" --pattern 'harness-*' --dir "$d/results" >/dev/null 2>&1 || true
      if [ "$(jq -r '.run_attempt // 1' <<< "$run")" = 1 ]; then
        if ro="$(GITHUB_OUTPUT=/dev/null rerun "$d/results" "$d/event.json")" && grep -q '^rerun=yes$' <<< "$ro"; then continue; fi
      fi
      set +e
      "$py" -P -m harnesslib self-improve detect --only dependabot --event "$d/event.json" --results "$d/results" \
        --out "$d/signals.json"
      rc=$?
      set -e
      case "$rc" in 0) files+=("$d/signals.json") ;; *) echo "::warning title=self-improve::detect exit $rc for Dependabot pull request #$pr" ;; esac
    done < <(gh api "repos/$repo/pulls?state=open&per_page=100" --paginate \
               --jq '.[] | select(.user.login == "dependabot[bot]") | "\(.number) \(.head.sha)"')
    if [ "${#files[@]}" -gt 0 ]; then
      jq -s '.[0] + {signals: (map(.signals) | add)}' "${files[@]}" > "$dir/dependabot-signals.json"
      echo "Dependabot pull requests with a failed gate: ${#files[@]}"
    fi ;;
  *) echo "si-dependabot: COMMAND must be rerun or scan" >&2; exit 2 ;;
esac
