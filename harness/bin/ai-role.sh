#!/usr/bin/env bash
# One self-improvement text role in a workflow job (plan 3.3, 4.1, 4.4; group A1).
#
#   ai-role.sh ROLE TASK_FILE OUT_FILE [WORKDIR]
#
# ROLE      create_issue | review_issue | plan | review
# TASK_FILE the task from triage or decide (JSON; roles.py names the keys)
# OUT_FILE  the role's answer and audit facts (JSON); written on refusal and on error too
# WORKDIR   plan and review only: a checkout made for this one job, under $RUNNER_TEMP. Files on the
#           settings' never_send list are deleted from it before the call (it is thrown away after).
# Env SI_BUDGET_FILE (optional): the issue's AI budget left, kept across the roles of one job.
#
# The AI credential reaches this step as an environment variable (never an argument); the provider
# hands its child process an allowlisted environment only. Exit codes are those of the self-improve
# commands: 0 done (or self-improvement is off), 1 refused, 2 could not run, 3 configuration error,
# 4 not built.
set -euo pipefail
: "${HARNESS_HOME:?}"
role="${1:-}" task="${2:-}" out="${3:-}" workdir="${4:-}"

case "$role" in
  create_issue|review_issue|plan|review) ;;
  *) echo "ai-role.sh: ROLE must be create_issue, review_issue, plan or review" >&2; exit 3 ;;
esac
if [ -z "$task" ] || [ ! -f "$task" ]; then
  echo "ai-role.sh: the task file was not found" >&2; exit 2
fi
if [ -z "$out" ]; then
  echo "ai-role.sh: OUT_FILE is required" >&2; exit 3
fi

args=(-P -m harnesslib self-improve role --role "$role" --task "$task" --out "$out")
# SI_BUDGET_FILE: the job's running count of the issue's AI budget left ({"left_usd": N}); caps this
# call and is lowered by its cost, so three roles in one job never each get the whole budget.
if [ -n "${SI_BUDGET_FILE:-}" ]; then args+=(--budget-file "$SI_BUDGET_FILE"); fi
if [ -n "$workdir" ]; then
  case "$role" in
    plan|review) ;;
    *) echo "ai-role.sh: only plan and review read a checkout" >&2; exit 3 ;;
  esac
  : "${RUNNER_TEMP:?ai-role.sh: WORKDIR needs RUNNER_TEMP (a throwaway checkout made for this job)}"
  real_tmp="$(cd "$RUNNER_TEMP" && pwd -P)"
  real_wd="$(cd "$workdir" && pwd -P)"
  case "$real_wd/" in
    "$real_tmp"/?*) ;;
    *) echo "ai-role.sh: WORKDIR must be a checkout under RUNNER_TEMP, never the job's own workspace" >&2; exit 3 ;;
  esac
  args+=(--workdir "$real_wd" --throwaway-workdir)
fi

export PYTHONPATH="$HARNESS_HOME/lib" PYTHONSAFEPATH=1 PYTHONNOUSERSITE=1
exec "${PYTHON:-python}" "${args[@]}"
