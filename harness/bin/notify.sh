#!/usr/bin/env bash
# The shared notify step (harness/README.md#alert-routes). Checks never talk to a channel directly.
# Routes each payload page / teams / summary (alert-routes.yml), writes delivery records, keeps
# alert state, appends the run to the rolling history and builds the self-contained dashboard.
# Never used by pull_request jobs (they hold no secrets).
#   notify.sh <workflow> <verdict.json or ""> <extra payloads JSONL or "">
# Env: TEAMS_WEBHOOK_URL, AZURE_MONITOR_TOKEN, AZURE_MONITOR_DCR_ENDPOINT, AZURE_MONITOR_DCR_ID.
# Prints code=<n> to $GITHUB_OUTPUT: 0 delivered or nothing to deliver, 2 a delivery failed or a page
# reached no channel (in the advisory watch: any alert that reached no channel) (ERROR), 3 the
# settings could not be loaded.
set -uo pipefail
wf="$1" verdict="${2:-}" payloads="${3:-}"
args=(--workflow "$wf" --event "${GITHUB_EVENT_NAME:-}" --archive harness-out/archive --state harness-state/notify/state.json)
if [ -n "$verdict" ]; then args+=(--verdict "$verdict"); fi
if [ -n "$payloads" ]; then args+=(--payloads "$payloads"); fi
# Dashboard rows always come from this run's verdict, even when its rows are not sent as payloads.
if [ -f harness-out/archive/verdict.json ]; then args+=(--rows-verdict harness-out/archive/verdict.json); fi
python -P -m harnesslib notify "${args[@]}"
echo "code=$?" >> "${GITHUB_OUTPUT:-/dev/null}"
python -P -m harnesslib history --verdict harness-out/archive/verdict.json --archive harness-out/archive \
  --history "harness-state/history/${wf}.json"
python -P "$HARNESS_HOME/report/build_dashboard.py" --results harness-out/results \
  --history "harness-state/history/*.json" --out harness-out/dashboard/dashboard.html
