#!/usr/bin/env bash
# self-improve.yml, job si-switch: what this run does, from the event's facts (group W1).
#
# Reads only names, numbers and branch prefixes from the environment (the workflow passes every
# event value through env, never into the script text). A label name, a comment's first word and a
# branch name are compared, never run. Writes to $GITHUB_OUTPUT:
#   route     scan | manual | report | health | dependabot | check-error | judge | resume | replan |
#             ignore | approve | outcome | rollback | none
#   issues    [N] for route resume (the issue whose go-ahead or raise label a person added) and replan
#             (a /replan comment)
#   issue     the issue number (resume, ignore)
#   pr, head_sha   the pull request (approve, outcome, rollback)
#   run_id    the workflow run that triggered this one (dependabot, check-error, judge)
# Exit 0, or 3 when a number or commit in the event is not one (nothing is written then).
set -euo pipefail
: "${GITHUB_OUTPUT:?}"
route=none issues="" issue="" pr="" head_sha="" run_id=""
reserved() { case "$1" in harness-si/*|copilot/*) return 0 ;; esac; return 1; }
num() { [[ "$1" =~ ^[1-9][0-9]{0,12}$ ]] || { echo "si-route: '$2' is not a number" >&2; exit 3; }; }

case "${EVENT:-}" in
  schedule) route=scan ;;
  workflow_dispatch)
    case "${TASK:-scan}" in scan|manual|report|health) route="${TASK:-scan}" ;;
      *) echo "si-route: task must be scan, manual, report or health" >&2; exit 3 ;; esac ;;
  workflow_run)
    if [ "${WR_CONCLUSION:-}" != "" ]; then
      if [ "${WR_EVENT:-}" = pull_request ] && reserved "${WR_BRANCH:-}"; then
        route=judge                                   # an attempt on an agent pull request finished
      elif [ "${WR_EVENT:-}" = pull_request ] && [ "${WR_ACTOR:-}" = "dependabot[bot]" ] && [ "$WR_CONCLUSION" = failure ]; then
        route=dependabot                              # a red Dependabot pull request
      elif [ "$WR_CONCLUSION" = failure ] && { [ "${WR_EVENT:-}" = schedule ] || { [ "${WR_EVENT:-}" = push ] && [ "${WR_BRANCH:-}" = "${DEFAULT_BRANCH:-}" ]; }; }; then
        route=check-error                             # a red scheduled or default-branch run
      fi
      if [ "$route" != none ]; then num "${WR_ID:-}" run_id; run_id="$WR_ID"; fi
    fi ;;
  issues)
    if [ "${ACTION:-}" = labeled ] && [ "${ISSUE_IS_PR:-false}" != true ]; then
      case "${LABEL:-}" in
        harness-go-ahead|harness-raise:attempts|harness-raise:budget) route=resume ;;
        harness-improve) route=manual ;;
        si:snooze|si:wontfix) route=ignore ;;
      esac
      if [ "$route" != none ]; then num "${ISSUE:-}" issue; issue="$ISSUE"; fi
      if [ "$route" = resume ]; then issues="[$ISSUE]"; fi
    fi ;;
  issue_comment)
    if [ "${ISSUE_IS_PR:-false}" != true ]; then
      first="${COMMENT:-}"; first="${first%%[[:space:]]*}"
      case "$first" in /snooze|/wontfix) route=ignore; num "${ISSUE:-}" issue; issue="$ISSUE" ;; esac
      # /replan: a person asks for a new plan (SI-13); si-triage checks who asked before anything runs.
      case "$first" in /replan) route=replan; num "${ISSUE:-}" issue; issue="$ISSUE"; issues="[$ISSUE]" ;; esac
    fi ;;
  pull_request_target)
    if reserved "${PR_HEAD_REF:-}"; then
      case "${ACTION:-}" in
        opened|synchronize|reopened) route=approve ;;
        closed) route=outcome ;;
        labeled)
          case "${LABEL:-}" in
            si-rollback) if [ "${PR_MERGED:-false}" = true ]; then route=rollback; fi ;;
            si-reject:*) route=outcome ;;      # a person's reason label on a closed or reviewed agent pull request
          esac ;;
      esac
      if [ "$route" != none ]; then
        num "${PR:-}" pr; pr="$PR"
        [[ "${PR_HEAD_SHA:-}" =~ ^[0-9a-f]{40}$ ]] || { echo "si-route: the head commit is not a commit id" >&2; exit 3; }
        head_sha="$PR_HEAD_SHA"
      fi
    fi ;;
esac
{ echo "route=$route"; echo "issues=$issues"; echo "issue=$issue"; echo "pr=$pr"; echo "head_sha=$head_sha"; echo "run_id=$run_id"; } >> "$GITHUB_OUTPUT"
echo "route: $route${issue:+ (issue #$issue)}${pr:+ (pull request #$pr)}${run_id:+ (run $run_id)}"
