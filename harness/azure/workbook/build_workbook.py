#!/usr/bin/env python3
"""Generate workbook.json, the one Azure Workbook for the harness (loaded by harness/azure/main.bicep).

One workbook, two sources in the same Log Analytics workspace:
  - HarnessResults_CL: rows from GitHub Actions (the notify step's azure_monitor sink);
  - AuditLogs and AzureActivity: Entra and control-plane events exported by azure-monitoring/.
Azure Monitor alert history (what the action groups sent) is not a table in the workspace;
the workbook links to it. SMS handset delivery is not confirmed anywhere (VERIFY).

Run after changing a tile:  python3 harness/azure/workbook/build_workbook.py
"""
from __future__ import annotations

import json
from pathlib import Path

T = "HarnessResults_CL"


def text(md: str) -> dict:
    return {"type": 1, "content": {"json": md}}


def query(title: str, kql: str, viz: str = "table", size: int = 0, width: str = "100", extra: dict | None = None) -> dict:
    c = {"version": "KqlItem/1.0", "query": kql.strip(), "size": size, "title": title, "timeContext": {"durationMs": 2592000000},
         "queryType": 0, "resourceType": "microsoft.operationalinsights/workspaces", "visualization": viz}
    c.update(extra or {})
    return {"type": 3, "content": c, "customWidth": width}


STATUS_FORMAT = {"gridSettings": {"formatters": [{"columnMatch": "outcome|status|Freshness", "formatter": 18, "formatOptions": {
    "thresholdsOptions": "icons", "thresholdsGrid": [
        {"operator": "==", "thresholdValue": "PASS", "representation": "success", "text": "{0}"},
        {"operator": "==", "thresholdValue": "BEHIND", "representation": "info", "text": "{0}"},
        {"operator": "==", "thresholdValue": "NOT_TRACKED", "representation": "unknown", "text": "{0}"},
        {"operator": "==", "thresholdValue": "WARN", "representation": "2", "text": "{0}"},
        {"operator": "==", "thresholdValue": "NOT_CONFIGURED", "representation": "unknown", "text": "{0}"},
        {"operator": "==", "thresholdValue": "OK", "representation": "success", "text": "{0}"},
        {"operator": "Default", "representation": "4", "text": "{0}"}]}}]}}

STATE_PARAM = {
    "type": 9, "content": {"version": "KqlParameterItem/1.0", "parameters": [{
        "id": "b8a1c6f0-0000-4000-8000-000000000001", "version": "KqlParameterItem/1.0", "name": "State", "label": "Alert state",
        "type": 2, "multiSelect": True, "quote": "'", "delimiter": ",", "isRequired": True,
        "typeSettings": {"additionalResourceOptions": ["value::all"], "showDefault": False},
        "jsonData": json.dumps([{"value": "Open", "selected": True}, {"value": "Acknowledged"}, {"value": "Resolved"}]),
        "defaultValue": "value::1", "value": ["Open"]}],
        "style": "pills", "queryType": 0, "resourceType": "microsoft.operationalinsights/workspaces"}}

SHOW_PARAM = {
    "type": 9, "content": {"version": "KqlParameterItem/1.0", "parameters": [{
        "id": "b8a1c6f0-0000-4000-8000-000000000002", "version": "KqlParameterItem/1.0", "name": "Show", "label": "Show",
        "type": 2, "isRequired": True, "typeSettings": {"showDefault": False},
        "jsonData": json.dumps([{"value": "Needs attention", "selected": True}, {"value": "All"}]),
        "value": "Needs attention"}],
        "style": "pills", "queryType": 0, "resourceType": "microsoft.operationalinsights/workspaces"}}

ITEMS = [
    text("# Security harness\nGitHub Actions results (`HarnessResults_CL`) and Azure control-plane events in one view. "
         "Statuses: PASS, WARN (warn mode, flips on a date), BLOCK/FAIL, INFRA (could not finish, never a pass), NOT_CONFIGURED. "
         "Fallback without Azure: the job summaries and the `dashboard.html` in each nightly and watch run archive."),
    query("Latest status per check", f"""
{T}
| where RecordType == "check"
| summarize arg_max(TimeGenerated, *) by check_id, workflow
| project check_id, workflow, outcome, reason, mode, owner, new_findings, backlog_findings, harness_version, TimeGenerated
| order by outcome asc, check_id asc""", extra=STATUS_FORMAT),
    query("Status over time (checks per outcome per day)", f"""
{T}
| where RecordType == "check"
| summarize count() by bin(TimeGenerated, 1d), outcome""", viz="barchart", width="50"),
    query("New advisory matches by severity and component", f"""
{T}
| where RecordType == "alert" and isnotempty(advisory_id) and status == "FAIL"
| summarize matches = dcount(dedup_key) by component_id, severity
| evaluate pivot(severity, sum(matches))""", width="50"),
    query("Pages sent", f"""
{T}
| where RecordType == "alert" and route == "page"
| join kind=leftouter ({T} | where RecordType == "delivery" | summarize Delivered = make_list(strcat(channel, ": ", outcome, iff(isnotempty(http_status), strcat(" (", tostring(http_status), ")"), ""))) by dedup_key) on dedup_key
| project TimeGenerated, check_id, source, title, state, Delivered
| order by TimeGenerated desc""", width="50"),
    query("Heartbeat and last successful run per workflow", f"""
{T}
| where RecordType == "check"
| summarize LastRun = max(TimeGenerated), LastCompleted = maxif(TimeGenerated, overall in ("PASS", "FAIL")) by workflow
| extend LimitHours = iff(workflow == "advisory-watch", 10, 26)
| extend HoursSince = datetime_diff('minute', now(), LastCompleted) / 60.0
| extend Freshness = iff(isnull(LastCompleted) or HoursSince > LimitHours, "LATE", "OK")
| join kind=leftouter ({T} | where RecordType == "delivery" and channel == "heartbeat" | summarize LastHeartbeat = arg_max(TimeGenerated, outcome) by workflow) on workflow
| project workflow, LastRun, LastCompleted, HoursSince, LimitHours, Freshness, LastHeartbeat, HeartbeatOutcome = outcome""", width="50", extra=STATUS_FORMAT),
    query("Suppressions expiring in the next 14 days", f"""
{T}
| where RecordType == "suppression_expiring"
| summarize arg_max(TimeGenerated, *) by suppression_id
| where todatetime(expires) >= startofday(now())
| project suppression_id, check_id, finding, expires, days_left = datetime_diff('day', todatetime(expires), startofday(now())), owner
| order by days_left asc""", width="50"),
    query("Gates in warn mode, with days until they block", f"""
{T}
| where RecordType == "warn_gate"
| summarize arg_max(TimeGenerated, *) by check_id
| where todatetime(flip_date) > now()
| project check_id, mode, flip_date, days_left = datetime_diff('day', todatetime(flip_date), startofday(now())), owner
| order by days_left asc""", width="50"),
    STATE_PARAM,
    query("Alerts by state, with what was sent where", f"""
{T}
| where RecordType == "alert"
| summarize arg_max(TimeGenerated, *) by dedup_key
| where state in ({{State}})
| join kind=leftouter ({T} | where RecordType == "delivery" | summarize Delivered = make_list(strcat(format_datetime(TimeGenerated, 'yyyy-MM-dd HH:mm'), " ", channel, ": ", outcome, iff(retry_count > 0, strcat(" retry ", tostring(retry_count)), ""))) by dedup_key) on dedup_key
| project TimeGenerated, state, route, status, severity, check_id, title, Delivered
| order by TimeGenerated desc"""),
    text("## Versions and updates\nFrom the nightly check HX-VERSIONS: the harness version, every Dependabot update job "
         "(a missed weekly run is a failure, not silence) and every pinned component in `harness/versions.yml`. "
         "BEHIND: a newer release exists. NOT_TRACKED: no lookup source. Auto-merge is set per update job in "
         "`harness/config/updates.yml` and is off unless switched on."),
    query("Harness version and update health", f"""
{T}
| where RecordType in ("version_component", "update_job")
| summarize arg_max(TimeGenerated, *) by RecordType, component_id
| summarize HarnessVersion = take_any(harness_version),
    ComponentsBehind = countif(RecordType == "version_component" and status in ("BEHIND", "WARN", "FAIL") and isnotnull(days_behind)),
    Tracked = countif(RecordType == "version_component" and status != "NOT_TRACKED"),
    SecurityUpdateWaiting = countif(RecordType == "version_component" and status == "FAIL"),
    UpdateJobsRan = countif(RecordType == "update_job" and status in ("PASS", "WARN")),
    UpdateJobs = countif(RecordType == "update_job")""", viz="tiles", extra={"tileSettings": {
        "titleContent": {"columnMatch": "HarnessVersion", "formatter": 1},
        "leftContent": {"columnMatch": "SecurityUpdateWaiting", "formatter": 12},
        "showBorder": True}}),
    query("Update jobs", f"""
{T}
| where RecordType == "update_job"
| summarize arg_max(TimeGenerated, *) by component_id
| project ["Update job"] = title, Covers = summary, Schedule = schedule, ["Last successful run"] = last_run,
    ["Open PRs"] = open_prs, ["Auto-merge"] = auto_merge, status, Note = reason
| order by ["Update job"] asc""", extra=STATUS_FORMAT),
    SHOW_PARAM,
    query("Pinned components", f"""
{T}
| where RecordType == "version_component"
| summarize arg_max(TimeGenerated, *) by component_id
| where "{{Show}}" == "All" or status !in ("PASS", "BEHIND", "NOT_TRACKED")
| project Component = title, Type = component_type, Pinned = pinned, Latest = latest, ["Days behind"] = days_behind,
    ["Updated by"] = updated_by, ["Pending PR"] = pending_pr, status, Note = summary
| order by status asc, Component asc""", extra=STATUS_FORMAT),
    text("## Azure control-plane events (azure-monitoring)\nThe near-real-time alert rules in `azure-monitoring/` run on these tables. "
         "What an action group actually sent is in **Azure Monitor > Alerts > Alert history**, not in this workspace. "
         "The alert history shows the action group fired; delivery of an SMS to a handset is not confirmed (VERIFY). "
         "Escalation steps from the optional escalation Logic App appear above as `delivery` rows (`pending`, then `sent` or `cancelled`)."),
    query("Entra changes on the alert list (AuditLogs, 7 days)", """
AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName in ("Add member to role", "Add eligible member to role", "Add member to role completed (PIM activation)",
    "Add service principal credentials", "Update application - Certificates and secrets management ", "Add application",
    "Consent to application", "Add delegated permission grant", "Add app role assignment to service principal", "Add user", "Invite external user")
| summarize count() by OperationName, bin(TimeGenerated, 1d)""", viz="barchart", width="50"),
    query("Control-plane changes on the alert list (AzureActivity, 7 days)", """
AzureActivity
| where TimeGenerated > ago(7d) and ActivityStatusValue == "Success"
| where OperationNameValue in~ ("MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", "MICROSOFT.KEYVAULT/VAULTS/ACCESSPOLICIES/WRITE",
    "MICROSOFT.KEYVAULT/VAULTS/WRITE", "MICROSOFT.WEB/SITES/WRITE", "MICROSOFT.WEB/SITES/CONFIG/WRITE", "MICROSOFT.WEB/SITES/EXTENSIONS/WRITE",
    "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/WRITE", "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE")
| summarize count() by OperationNameValue, Caller""", width="50"),
]


def build() -> dict:
    return {"version": "Notebook/1.0", "items": ITEMS, "fallbackResourceIds": [],
            "$schema": "https://github.com/Microsoft/Application-Insights-Workbooks/blob/master/schema/workbook.json"}


if __name__ == "__main__":
    out = Path(__file__).with_name("workbook.json")
    out.write_text(json.dumps(build(), indent=1), encoding="utf-8")
    print(f"wrote {out}")
