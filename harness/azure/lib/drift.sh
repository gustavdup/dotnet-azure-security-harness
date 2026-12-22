# shellcheck shell=bash
# Drift warning for harness-owned resources (3.4.0, plan 2.8, decision D9). Sourced by the steps of the
# GitHub part (github-alerts, github-dashboards) and usable by the core part (action groups); functions
# only. The canonical forms, the comparison, the text table and the HTML report are in lib/drift.py.
#
# After apply: drift_record STEP KIND NAME... reads the deployed resources back and keeps their
# canonical form in the deployment record harness-<STEP>-drift (an empty template whose output is the
# baseline). Group V: never the Tags API (a tag write also logs the resource's own write and pages
# W-4); a deployment record with no resources writes only Microsoft.Resources/deployments/write.
# In the plan: drift_plan STEP KIND reads them again and compares. A resource changed outside setup is
# shown in a table (what changed, field by field), written to a local HTML report next to setup.env,
# and REFUSED until --overwrite-drift. A resource deleted outside setup is listed and created again
# (nothing to lose). An action group's receivers are hashed and never printed.
# KIND: rule (scheduled query rules), dashboard (Azure Monitor dashboards with Grafana), actiongroup.
# No record while the step's deployment exists (a deleted record, a failed record write) and a record or
# resource list that cannot be read are refused like drift (fail closed) until --overwrite-drift.

DRIFT_DASHBOARD_API=2026-09-01

drift_record_name() { printf 'harness-%s-drift' "$1"; }   # drift_record_name STEP
drift_py() { python3 -I "$HERE/lib/drift.py" "$@"; }
drift_tmp() { run_tmp; }   # inside the run's temp folder, removed on exit even when called in $(...)
drift_report_path() {  # drift_report_path STEP: the HTML report, next to the answers file (gitignored there)
  printf '%s/drift-report-%s-%s.html' "$(cd "$(dirname "$CONFIG")" && pwd)" "$STEM" "$1"
}

DRIFT_EXT_HINT="if az printed a question or a warning instead of JSON, the az extension scheduled-query (rules) may be missing: az extension add -n scheduled-query (setup.sh doctor lists it)"

drift_is_json() {  # drift_is_json FILE: 0 when FILE is one JSON document (empty counts: nothing deployed)
  python3 -I -c 'import json,sys; t=open(sys.argv[1]).read().strip(); t and json.loads(t)' "$1" 2>/dev/null
}

drift_raw() {  # drift_raw KIND OUT NAME...: the deployed resources as az returns them; status 1 when unreadable
  local kind="$1" out="$2" n err f
  shift 2
  case "$kind" in
    # stdin from /dev/null: az never asks (round 4 B1); the output must be JSON, else it is unreadable
    # (a question or a warning printed into the file is never parsed as a resource list).
    rule) az monitor scheduled-query list $(S) -g "$RG" -o json > "$out" 2>/dev/null </dev/null || return 1
          drift_is_json "$out" || return 1 ;;
    actiongroup) az monitor action-group list $(S) -g "$RG" -o json > "$out" 2>/dev/null </dev/null || return 1
          drift_is_json "$out" || return 1 ;;
    dashboard)
      printf '{' > "$out"
      local first=1
      for n in "$@"; do
        f="$(drift_tmp)"
        if ! az resource show $(S) --api-version "$DRIFT_DASHBOARD_API" -o json \
            --ids "/subscriptions/$SUB/resourceGroups/$RG/providers/Microsoft.Dashboard/dashboards/$n/dashboardDefinitions/default" \
            > "$f" 2>"$f.err" </dev/null; then
          err="$(cat "$f.err")"; rm -f "$f.err"
          case "$err" in *NotFound*|*"could not be found"*|*"was not found"*) continue ;; esac
          return 1
        fi
        rm -f "$f.err"
        [ -s "$f" ] || continue
        drift_is_json "$f" || return 1
        [ "$first" = 1 ] || printf ',' >> "$out"
        first=0
        printf '"%s":' "$n" >> "$out"; cat "$f" >> "$out"
      done
      printf '}' >> "$out" ;;
    *) die "drift_raw: unknown kind $kind" ;;
  esac
}

drift_baseline() {  # drift_baseline STEP OUT: 0 read, 1 no record yet, 2 could not be read
  local rec out err
  rec="$(drift_record_name "$1")"
  if ! out="$(az deployment group show $(S) -g "$RG" -n "$rec" --query properties.outputs.baseline.value -o json 2>&1)"; then
    case "$out" in *DeploymentNotFound*|*"could not be found"*|*ResourceGroupNotFound*) return 1 ;; esac
    return 2
  fi
  printf '%s' "$out" > "$2"
  # An empty or unreadable record (no output yet): nothing to compare against.
  python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if isinstance(d, dict) and d.get("resources") else 1)' "$2" 2>/dev/null || return 1
}

drift_unchecked() {  # drift_unchecked STEP WHY [WHAT_TO_DO]: drift cannot be checked; refused unless --overwrite-drift
  if [ "$OVERWRITE_DRIFT" = 1 ]; then
    say "   Drift: not checked ($2); --overwrite-drift: this run sets $1's resources to the harness's version.$(drift_flag_scope)"
  else
    local todo="${3:-}"
    [ -n "$todo" ] || todo="Fix the access (Reader on $RG), or run again with --overwrite-drift to set them to the harness's version"
    refuse "$1: $2, so a change made outside setup could be overwritten. $todo"
  fi
}

drift_flag_scope() {  # 3.4.0 round 2 S3: --overwrite-drift covers every step of the run, not only one
  case "$COMMAND" in
    all|upgrade) printf ' (--overwrite-drift applies to every step of this %s run)' "$COMMAND" ;;
  esac
}

drift_no_record() {  # drift_no_record STEP: no baseline. First install: nothing to compare. Deployed before: refused.
  local dep state
  dep="$(kv SDEPLOY "$(fn "$1")")"
  if [ -z "$dep" ] || ! state="$(az deployment group show $(S) -g "$RG" -n "$dep" --query properties.provisioningState -o tsv 2>&1)"; then
    case "${state:-DeploymentNotFound}" in
      *DeploymentNotFound*|*"could not be found"*|*ResourceGroupNotFound*)
        say "   Drift: nothing to compare yet (no record $(drift_record_name "$1"); written after this step's first apply)"; return 0 ;;
    esac
    drift_unchecked "$1" "could not read deployment $dep in $RG"
    return 0
  fi
  if [ "$state" != Succeeded ]; then
    say "   Drift: nothing to compare yet ($dep is $state; no record $(drift_record_name "$1") yet)"; return 0
  fi
  drift_unchecked "$1" "deployment $dep exists but its drift record $(drift_record_name "$1") is missing" \
    "The record is missing (its write failed, for example when az printed a question instead of the rule list, or the step was deployed before records existed). Check the Harness health dashboard, 'Harness resources: last change'; if nobody changed them, run once with --overwrite-drift"
}

drift_plan() {  # drift_plan STEP KIND: the drift part of a step's plan; refuses on drift unless --overwrite-drift
  local step="$1" kind="$2" base raw now found rc=0 names nchanged report
  base="$(drift_tmp)"; raw="$(drift_tmp)"; now="$(drift_tmp)"; found="$(drift_tmp)"
  drift_baseline "$step" "$base" || rc=$?
  case "$rc" in
    1) drift_no_record "$step"; return 0 ;;
    2) drift_unchecked "$step" "could not read the drift record $(drift_record_name "$step") in $RG (Reader on the group is needed)"
       return 0 ;;
  esac
  names="$(python3 -I -c 'import json,sys; print(" ".join(sorted(json.load(open(sys.argv[1]))["resources"])))' "$base")"
  if ! drift_raw "$kind" "$raw" $names; then
    drift_unchecked "$step" "could not read the deployed resources to check them for drift (Reader on $RG is needed; or $DRIFT_EXT_HINT)"
    return 0
  fi
  if ! drift_py canon "$kind" "$raw" $names > "$now" || ! drift_py compare "$base" "$now" > "$found"; then
    drift_unchecked "$step" "could not read the deployed resources to check them for drift ($DRIFT_EXT_HINT)"
    return 0
  fi
  if [ "$(python3 -I -c 'import json,sys; print(len(json.load(open(sys.argv[1]))))' "$found")" = 0 ]; then
    say "   Drift: none ($(printf '%s\n' $names | grep -c .) harness-owned resources as setup last deployed them)"
    return 0
  fi
  nchanged="$(python3 -I -c 'import json,sys; print(sum(f["state"] == "changed" for f in json.load(open(sys.argv[1]))))' "$found")"
  report="$(drift_report_path "$step")"
  drift_py html "$found" "$report" "$step" "$STEM" "$HARNESS_VERSION"
  say " DRIFT  harness-owned resources of $step that differ from what setup last deployed:"
  drift_py table "$found"
  say "   Report (open in a browser, local file, no network): $report"
  [ "$nchanged" != 0 ] || return 0
  if [ "$OVERWRITE_DRIFT" = 1 ]; then
    say "   --overwrite-drift: this run sets the $nchanged changed resource(s) back to the harness's version.$(drift_flag_scope)"
  elif [ "$kind" = actiongroup ]; then
    say "   This run would set them back. To keep a receiver changed in the portal, put the receivers you want in"
    say "   setup.env (EMAILS, PAGE_SMS, PAGE_VOICE, CALL_VOICE, CALL_SMS, TEXT_SMS), then run again with --overwrite-drift."
  else
    say "   This run would set them back. Keep a change as your own rule or dashboard (harness/azure/estate/README.md),"
    say "   then run again with --overwrite-drift; or run with --overwrite-drift to set them back."
    refuse "$step: $nchanged harness-owned resource(s) changed outside setup (DRIFT table above; report $report). Run again with --overwrite-drift to set them back"
  fi
}

drift_record() {  # drift_record STEP KIND NAME...: after apply, keep the deployed state as the baseline
  local step="$1" kind="$2" raw now tpl par rec n
  shift 2
  rec="$(drift_record_name "$step")"
  raw="$(drift_tmp)"; now="$(drift_tmp)"; tpl="$(drift_tmp)"; par="$(drift_tmp)"
  if ! drift_raw "$kind" "$raw" "$@" || ! drift_py canon "$kind" "$raw" "$@" > "$now"; then
    say "   WARNING: could not read the deployed resources back ($DRIFT_EXT_HINT)."
    say "   No drift record, so the next plan of $step is refused until --overwrite-drift (run it once with that flag; nothing changed outside setup)."
    return 0
  fi
  n="$(python3 -I -c 'import json,sys; print(len(json.load(open(sys.argv[1]))))' "$now")"
  cat > "$tpl" <<'JSON'
{"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#", "contentVersion": "1.0.0.0",
 "parameters": {"baseline": {"type": "object"}}, "resources": [],
 "outputs": {"baseline": {"type": "object", "value": "[parameters('baseline')]"}}}
JSON
  python3 -I - "$now" "$par" "$step" "${HARNESS_VERSION:-unknown}" <<'PY'
import json, sys
from datetime import datetime, timezone
now, par, step, version = sys.argv[1:5]
baseline = {"step": step, "version": version, "taken": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "resources": json.load(open(now))}
json.dump({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
           "contentVersion": "1.0.0.0", "parameters": {"baseline": {"value": baseline}}}, open(par, "w"))
PY
  if az deployment group create $(S) -g "$RG" -n "$rec" -f "$tpl" -p @"$par" --query properties.provisioningState -o tsv >/dev/null; then
    say "   Drift record $rec: $n resources as deployed (no resource is written; W-4 does not see it)"
  else
    say "   WARNING: could not write the drift record $rec: the next plan of $step is refused until --overwrite-drift."
  fi
}
