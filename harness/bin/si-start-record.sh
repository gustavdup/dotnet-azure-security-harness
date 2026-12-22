#!/usr/bin/env bash
# self-improve.yml: turn the controller's answer into the start record of one issue (group W1).
#
#   si-start-record.sh start|fix|judge DIR [ISSUE]
#
# DIR/out.json is the --out file of decide (start), apply-review (fix) or judge (judge). The record
# the code, push and assign jobs read is DIR itself (uploaded as the artifact si-start-<issue>):
#   kind           start (the first attempt: decide's out.json is the code role's task) or fix
#   attempt        the attempt to make (fix: the attempts so far plus one; a resume: decide says it)
#   branch         the task branch (decide), dependabot_pr (harness-si/dep-<n>), pr (fix, resume)
#   failure.md     the harness-written failure summary of the last attempt (fix, resume)
# $GITHUB_OUTPUT: start=yes|no (start); next, issue, pr, fix_issues=[N] or review_issues=[N] (judge, fix).
# Only numbers, commit ids and branch names of the reserved spaces are copied; anything else is an
# error (exit 2), never passed on.
set -euo pipefail
: "${GITHUB_OUTPUT:?}"
kind="${1:-}" dir="${2:-}" want="${3:-}"
out="$dir/out.json"
[ -f "$out" ] || { echo "si-start-record: $out was not written" >&2; exit 2; }
field() { jq -r --arg k "$1" '.[$k] // "" | tostring' "$out"; }
num_or_empty() { [ -z "$1" ] || [[ "$1" =~ ^[0-9]{1,13}$ ]] || { echo "si-start-record: $2 is not a number" >&2; exit 2; }; }

issue=$(field issue_number); num_or_empty "$issue" issue_number
if [ -n "$want" ] && [ -n "$issue" ] && [ "$issue" != "$want" ]; then
  echo "si-start-record: the answer is for #$issue, not #$want" >&2; exit 2
fi
issue="${issue:-$want}"
pr=$(field pr_number); num_or_empty "$pr" pr_number
attempt=$(field attempt); num_or_empty "$attempt" attempt

copy_failure() {
  local f; f=$(field failure_file)
  if [ -n "$f" ] && [ -f "$f" ]; then cp "$f" "$dir/failure.md"; fi
}

case "$kind" in
  start)
    start=$(field start)
    [ "$start" = yes ] || start=no
    echo "start=$start" >> "$GITHUB_OUTPUT"
    branch=$(field branch)
    if [ -n "$branch" ]; then
      [[ "$branch" =~ ^harness-si/[A-Za-z0-9._/-]{1,80}$ ]] || { echo "si-start-record: the branch is not in harness-si/" >&2; exit 2; }
      printf '%s' "$branch" > "$dir/branch"
      if [[ "$branch" =~ ^harness-si/dep-([0-9]{1,13})$ ]]; then printf '%s' "${BASH_REMATCH[1]}" > "$dir/dependabot_pr"; fi
    fi
    # A resume names its attempt and pull request (SI-21, SI-16); a first start is attempt 1.
    [ -z "$pr" ] || printf '%s' "$pr" > "$dir/pr"
    copy_failure
    printf 'start' > "$dir/kind"; printf '%s' "${attempt:-1}" > "$dir/attempt" ;;
  fix|judge)
    next=$(field next)
    [[ "$next" =~ ^[a-z]*$ ]] || { echo "si-start-record: unexpected next" >&2; exit 2; }
    { echo "next=$next"; echo "issue=$issue"; echo "pr=$pr"; } >> "$GITHUB_OUTPUT"
    if [ "$next" = fix ] && [ -n "$issue" ]; then
      printf 'fix' > "$dir/kind"
      [ -z "$pr" ] || printf '%s' "$pr" > "$dir/pr"
      # judge and apply-review both say the attempts so far: this fix is the next one (SI-21)
      if [ -n "$attempt" ]; then printf '%s' "$((attempt + 1))" > "$dir/attempt"; fi
      copy_failure
      echo "fix_issues=[$issue]" >> "$GITHUB_OUTPUT"
    elif [ "$next" = review ] && [ -n "$issue" ] && [ -n "$pr" ]; then
      echo "review_issues=[$issue]" >> "$GITHUB_OUTPUT"
    fi ;;
  *) echo "si-start-record: KIND must be start, fix or judge" >&2; exit 2 ;;
esac
