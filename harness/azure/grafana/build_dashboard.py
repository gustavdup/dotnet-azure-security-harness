#!/usr/bin/env python3
"""Generate dashboard.json, the harness dashboard for Azure Monitor dashboards with Grafana.

Azure Monitor dashboards with Grafana are the free Grafana dashboards built into the Azure portal
(Monitor > Dashboards with Grafana), not Azure Managed Grafana. Each dashboard is an Azure resource
(Microsoft.Dashboard/dashboards with a dashboardDefinitions child that holds this JSON), deployed by
harness/azure/grafana/dashboard.bicep. The same file can be imported by hand (New > Import).

This script is the only source: never edit dashboard.json by hand. Layout follows
harness/report/dashboard-mockup.html:

  stat tiles: open page alerts, checks failing, INFRA, warn gates near their date,
              components behind, security update waiting
  Recent important alerts (State variable, default Open; "Sent to" per channel)
  Latest status per check, check results over time, heartbeat
  rows: PR gates | Advisories | Identity (Azure alerts) | Versions and updates

Nothing names a workspace or subscription. Variables: ds (the Azure Monitor data source), sub
(subscription) and workspace (Log Analytics workspace) are picked on the dashboard; the Bicep
template replaces the two DEFAULT_* markers below with its own subscription and workspace, and a
hand import falls back to the first subscription and workspace in the lists.

Sources, all in the same Log Analytics workspace unless noted:
  - HarnessResults_CL: rows from GitHub Actions (the notify step's azure_monitor sink). Column
    names: alert_title (the payload's title) and latest_version, because Azure custom tables
    reserve 'title' and 'latest';
  - AuditLogs and AzureActivity: Entra and control-plane events exported by azure-monitoring/;
  - Azure Resource Graph (alertsmanagementresources): alerts fired by the azure-monitoring rules,
    last 30 days, for the Identity row.

Run after changing a panel:  python3 harness/azure/grafana/build_dashboard.py
Check every query against a workspace:  python3 harness/azure/grafana/build_dashboard.py --queries
(prints each query with the Grafana macros and default variable values filled in, as JSON lines;
kind 'la' runs with az monitor log-analytics query, kind 'arg' with az graph query).
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

T = "HarnessResults_CL"
DS_TYPE = "grafana-azure-monitor-datasource"
DS = {"type": DS_TYPE, "uid": "${ds}"}
UID = "security-harness"

# Markers that dashboard.bicep replaces with the deploying subscription id and workspace resource id.
# A value that is not in a variable's list is ignored by Grafana, which then picks the first entry.
DEFAULT_SUBSCRIPTION = "harness-default-subscription"
DEFAULT_WORKSPACE = "harness-default-workspace"

# Filters from the variables. $__contains turns "All" into 1 == 1.
F_TIME = "| where $__timeFilter(TimeGenerated)"
F_REPO = "| where $__contains(repo, $repository)"
F_WF = "| where $__contains(workflow, $workflow)"
F_ALL = f"{F_REPO}\n{F_WF}"
F_STATUS = "| where $__contains(outcome, $status)"

SEVERITY_RANK = 'case(severity == "critical", 0, severity == "high", 1, severity == "medium", 2, severity == "low", 3, 4)'

# One entry per channel per alert: the latest delivery record, in plain words. Teams "skipped"
# with TEAMS_WEBHOOK_URL empty reads "not set up". The azure_monitor channel is one batch per
# run (dedup_key "batch"), so it never joins an alert here.
DELIVERED = f"""{T} | where RecordType == "delivery"
| summarize arg_max(TimeGenerated, outcome, http_status, error, retry_count) by dedup_key, channel
| extend Ch = case(channel == "teams", "Teams", channel == "azure_monitor", "Azure Monitor", channel == "escalation", "Escalation", channel)
| extend Text = case(
    outcome == "sent", strcat(Ch, ": sent ", format_datetime(TimeGenerated, "HH:mm")),
    outcome == "skipped" and channel == "teams" and error has "not set", strcat(Ch, ": not set up"),
    outcome == "skipped", strcat(Ch, ": skipped", iff(isnotempty(error), strcat(" (", substring(error, 0, 80), ")"), "")),
    outcome == "failed", strcat(Ch, ": failed", iff(isnotnull(http_status), strcat(" (HTTP ", tostring(http_status), ")"),
        iff(isnotempty(error), strcat(" (", substring(error, 0, 80), ")"), ""))),
    outcome == "pending", strcat(Ch, ": retrying", iff(retry_count > 0, strcat(" (", tostring(retry_count), " tries)"), "")),
    strcat(Ch, ": ", outcome))
| summarize SentTo = strcat_array(make_list(Text), "; ") by dedup_key"""

# Route "page" rows are paged by the harness-w6 rule through Azure Monitor. Its delivery is in
# Azure alert history (Azure Resource Graph), which a Log Analytics query cannot join, so the
# row links there.
ALERT_HISTORY_URL = "https://portal.azure.com/#view/Microsoft_Azure_Monitoring_Alerts/AlertsManagementSummaryBlade"  # VERIFY link
WITH_AZURE = ('| extend SentTo = iff(route == "page", strcat(iff(isempty(SentTo), "", strcat(SentTo, "; ")), '
              '"Azure alert: see Alert history"), SentTo)\n'
              f'| extend AzureAlert = iff(route == "page", "{ALERT_HISTORY_URL}", "")')

# ---------------------------------------------------------------------------------------------- styling

# Colours for every status word the harness writes. Grafana colour names.
STATUS_COLOURS = {
    "PASS": "green", "OK": "green", "Resolved": "green", "Closed": "green",
    "FAIL": "red", "BLOCK": "red", "LATE": "red", "Open": "red", "New": "red", "CONFIG_ERROR": "red",
    "INFRA": "orange", "WARN": "yellow",
    "BEHIND": "blue", "Acknowledged": "blue",
    "NOT_CONFIGURED": "text", "NOT_TRACKED": "text",
    "critical": "dark-red", "high": "red", "medium": "orange", "low": "blue",
}
STATUS_MAPPINGS = [{"type": "value", "options": {
    k: {"color": c, "index": i} for i, (k, c) in enumerate(STATUS_COLOURS.items())}}]
STATUS_COLUMNS = "/^(Status|State|Verdict|Freshness|Overall|Severity|Heartbeat outcome|Outcome)$/"
LONG_TEXT = "/^(Alert|Title|What to do|Sent to|Detail|Failed gates|Note|Covers|Rule|Operation)$/"
TIME_COLUMNS = ("When", "Time", "Finished", "Last fired", "Last", "Last run", "Last success")


def table_field_config(link_column: str | None = None) -> dict:
    overrides = [
        {"matcher": {"id": "byRegexp", "options": STATUS_COLUMNS},
         "properties": [{"id": "custom.cellOptions", "value": {"type": "color-background", "mode": "basic"}},
                        {"id": "custom.width", "value": 130}]},
        {"matcher": {"id": "byRegexp", "options": LONG_TEXT},
         "properties": [{"id": "custom.cellOptions", "value": {"type": "auto", "wrapText": True}},
                        {"id": "custom.minWidth", "value": 220}]},
    ]
    if link_column:
        overrides.append({"matcher": {"id": "byName", "options": link_column}, "properties": [
            {"id": "links", "value": [{"title": "Alert history", "url": "${__value.raw}", "targetBlank": True}]},
            {"id": "mappings", "value": [{"type": "special", "options": {
                "match": "empty", "result": {"text": ""}}}, {"type": "regex", "options": {
                "pattern": "^https://.*", "result": {"text": "Alert history"}}}]}]})
    return {"defaults": {"mappings": STATUS_MAPPINGS, "custom": {"align": "auto", "filterable": True, "inspect": True,
                                                                 "cellOptions": {"type": "auto"}}},
            "overrides": overrides}


def sort_column(kql: str) -> str | None:
    """The time column a table sorts by, newest first; None when the query's own order is the point."""
    order = re.search(r"\|\s*order by ([^\n]*)", kql)
    if order and "Rank" in order.group(1):
        return None
    proj = kql[kql.rfind("| project"):] if "| project" in kql else ""
    for col in TIME_COLUMNS:
        if re.search(rf'(\["{re.escape(col)}"\]\s*=|\b{re.escape(col)}\s*=|,\s*{re.escape(col)}\s*(,|$)|\["{re.escape(col)}"\]\s*(,|$))', proj, re.M):
            return col
    return None


# ---------------------------------------------------------------------------------------------- panels

_ids = iter(range(1, 1000))


def la_target(kql: str, dashboard_time: bool = True, fmt: str = "table") -> dict:
    return {"refId": "A", "datasource": DS, "queryType": "Azure Log Analytics",
            "azureLogAnalytics": {"query": kql.strip(), "resources": ["$workspace"], "resultFormat": fmt,
                                  "dashboardTime": dashboard_time, "timeColumn": "TimeGenerated"}}


def arg_target(kql: str) -> dict:
    return {"refId": "A", "datasource": DS, "queryType": "Azure Resource Graph", "subscriptions": ["$sub"],
            "azureResourceGraph": {"query": kql.strip(), "resultFormat": "table"}}


def pos(x: int, y: int, w: int, h: int) -> dict:
    return {"x": x, "y": y, "w": w, "h": h}


def table(title: str, kql: str, grid: dict, description: str = "", dashboard_time: bool = True,
          link_column: str | None = None, arg: bool = False) -> dict:
    sort = sort_column(kql)
    opts = {"showHeader": True, "cellHeight": "sm", "footer": {"show": False, "reducer": ["sum"], "countRows": False,
                                                                "enablePagination": True}}
    if sort:
        opts["sortBy"] = [{"displayName": sort, "desc": True}]
    return {"id": next(_ids), "type": "table", "title": title, "description": description, "datasource": DS,
            "gridPos": grid, "targets": [arg_target(kql) if arg else la_target(kql, dashboard_time)],
            "fieldConfig": table_field_config(link_column), "options": opts}


def stat(title: str, kql: str, grid: dict, description: str, warn_at: int = 1, colour: str = "red",
         unit: str = "none") -> dict:
    return {"id": next(_ids), "type": "stat", "title": title, "description": description, "datasource": DS,
            "gridPos": grid, "targets": [la_target(kql)],
            "fieldConfig": {"defaults": {"unit": unit, "decimals": 0, "noValue": "0", "color": {"mode": "thresholds"},
                                         "thresholds": {"mode": "absolute", "steps": [
                                             {"color": "green", "value": None}, {"color": colour, "value": warn_at}]}},
                            "overrides": []},
            "options": {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                        "colorMode": "background", "graphMode": "none", "justifyMode": "center",
                        "textMode": "value", "orientation": "auto"}}


def bars(title: str, kql: str, grid: dict, description: str = "", stacked: bool = True) -> dict:
    return {"id": next(_ids), "type": "timeseries", "title": title, "description": description, "datasource": DS,
            "gridPos": grid, "targets": [la_target(kql, fmt="time_series")],
            "fieldConfig": {"defaults": {"custom": {"drawStyle": "bars", "fillOpacity": 80, "lineWidth": 1,
                                                    "stacking": {"mode": "normal" if stacked else "none", "group": "A"}},
                                         "color": {"mode": "palette-classic"}},
                            "overrides": [{"matcher": {"id": "byRegexp", "options": f"/{k}/"},
                                           "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": c}}]}
                                          for k, c in (("PASS", "green"), ("FAIL", "red"), ("BLOCK", "red"),
                                                       ("INFRA", "orange"), ("WARN", "yellow"), ("NOT_CONFIGURED", "gray"))]},
            "options": {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
                        "tooltip": {"mode": "multi", "sort": "desc"}}}


def text(title: str, md: str, grid: dict) -> dict:
    return {"id": next(_ids), "type": "text", "title": title, "gridPos": grid,
            "options": {"mode": "markdown", "content": md}}


def row(title: str, y: int, collapsed: bool = False) -> dict:
    return {"id": next(_ids), "type": "row", "title": title, "collapsed": collapsed, "gridPos": pos(0, y, 24, 1),
            "panels": []}


# ---------------------------------------------------------------------------------------------- tiles

LATEST_CHECK = f"""{T}
{F_TIME}
| where RecordType == "check"
{F_ALL}
| summarize arg_max(TimeGenerated, outcome) by workflow, check_id"""

TILES = [
    stat("Open page alerts", f"""{T}
{F_TIME}
| where RecordType == "alert" and route == "page"
{F_ALL}
| summarize arg_max(TimeGenerated, state) by dedup_key
| where state == "Open"
| summarize Value = count()""", pos(0, 0, 4, 4), "Alerts that paged the on-duty person and are still open."),
    stat("Checks failing", f"""{LATEST_CHECK}
| where outcome in ("FAIL", "BLOCK")
| summarize Value = count()""", pos(4, 0, 4, 4), "Checks whose latest run failed (FAIL or BLOCK)."),
    stat("Checks INFRA", f"""{LATEST_CHECK}
| where outcome == "INFRA"
| summarize Value = count()""", pos(8, 0, 4, 4), "Checks that could not finish on their latest run. INFRA is never a pass.",
         colour="orange"),
    stat("Warn gates due in 14 days", f"""{T}
{F_TIME}
| where RecordType == "warn_gate"
{F_REPO}
| summarize arg_max(TimeGenerated, flip_date) by check_id
| extend DaysLeft = datetime_diff('day', todatetime(flip_date), startofday(now()))
| where DaysLeft between (0 .. 14)
| summarize Value = count()""", pos(12, 0, 4, 4), "Gates in warn mode that flip to blocking within 14 days.",
         colour="yellow"),
    stat("Components behind", f"""{T}
{F_TIME}
| where RecordType == "version_component"
{F_REPO}
| summarize arg_max(TimeGenerated, status, days_behind) by component_id
| where status in ("BEHIND", "WARN", "FAIL") and isnotnull(days_behind)
| summarize Value = count()""", pos(16, 0, 4, 4), "Pinned components with a newer release (HX-VERSIONS).",
         colour="blue"),
    stat("Security update waiting", f"""{T}
{F_TIME}
| where RecordType == "version_component"
{F_REPO}
| summarize arg_max(TimeGenerated, status) by component_id
| where status == "FAIL"
| summarize Value = count()""", pos(20, 0, 4, 4), "Pinned components with a security fix not yet applied."),
]

# ---------------------------------------------------------------------------------------------- overview

OVERVIEW = [
    table("Recent important alerts", f"""{T}
| where TimeGenerated > ago(7d)
| where RecordType == "alert"
{F_ALL}
| summarize arg_max(TimeGenerated, *) by dedup_key
| where "$state" == "All" or state == "$state"
| join kind=leftouter ({DELIVERED}) on dedup_key
{WITH_AZURE}
| extend Rank = {SEVERITY_RANK}
| order by Rank asc, TimeGenerated desc
| project Severity = severity, When = TimeGenerated, Alert = alert_title, Source = source, ["Sent to"] = SentTo,
    ["Azure alert"] = AzureAlert, ["What to do"] = summary, State = state, Route = route, Status = status""",
          pos(0, 4, 24, 9), "Last 7 days, most urgent first. State: the State variable (default Open). Sent to: the "
          "latest delivery per channel. Pages go through Azure Monitor: see Alert history.",
          dashboard_time=False, link_column="Azure alert"),
    table("Latest status per check", f"""{T}
{F_TIME}
| where RecordType == "check"
{F_ALL}
| summarize arg_max(TimeGenerated, *) by check_id, workflow
| join kind=leftouter ({T} {F_TIME} | where RecordType == "check" | summarize Runs = count(), Passes = countif(outcome == "PASS") by check_id, workflow) on check_id, workflow
{F_STATUS}
| project Check = check_id, Name = alert_title, Workflow = workflow, Status = outcome,
    ["Pass rate %"] = iff(Runs > 0, round(100.0 * Passes / Runs, 0), real(null)), Detail = reason, Mode = mode, Owner = owner,
    ["New findings"] = new_findings, Backlog = backlog_findings, ["Harness version"] = harness_version, ["Last run"] = TimeGenerated
| order by Status asc, Check asc""", pos(0, 13, 24, 10),
          "Disabled checks are listed as NOT_CONFIGURED. A skip never counts as a pass."),
    bars("Check results over time", f"""{T}
{F_TIME}
| where RecordType == "check"
{F_ALL}
{F_STATUS}
| summarize Results = count() by bin(TimeGenerated, 1d), outcome
| order by TimeGenerated asc""", pos(0, 23, 14, 8), "Check results per status per day."),
    table("Heartbeat: last successful run per workflow", f"""{T}
{F_TIME}
| where RecordType == "check"
{F_ALL}
| summarize LastRun = max(TimeGenerated), LastCompleted = maxif(TimeGenerated, overall in ("PASS", "FAIL")),
    Overall = take_anyif(overall, isnotempty(overall)) by workflow
| extend ExpectedHours = iff(workflow == "advisory-watch", 10, 26)
| extend HoursSince = round(datetime_diff('minute', now(), LastCompleted) / 60.0, 1)
| extend Freshness = iff(isnull(LastCompleted) or HoursSince > ExpectedHours, "LATE", "OK")
| join kind=leftouter ({T} {F_TIME} | where RecordType == "delivery" and channel == "heartbeat" | summarize arg_max(TimeGenerated, outcome) by workflow) on workflow
| project Workflow = workflow, Overall, ["Last success"] = LastCompleted, ["Hours since"] = HoursSince,
    ["Expected every (h)"] = ExpectedHours, Freshness, ["Heartbeat outcome"] = outcome""", pos(14, 23, 10, 8),
          "LATE: no completed run within the expected interval."),
]

# ---------------------------------------------------------------------------------------------- PR gates

GATES = [
    table("Gates in warn mode (each flips to blocking on its date)", f"""{T}
{F_TIME}
| where RecordType == "warn_gate"
{F_REPO}
| summarize arg_max(TimeGenerated, *) by check_id
| where todatetime(flip_date) > now()
| join kind=leftouter ({T} {F_TIME} | where RecordType == "check" | summarize arg_max(TimeGenerated, backlog_findings) by check_id) on check_id
| project Gate = check_id, Mode = mode, ["Flips on"] = flip_date, ["Days left"] = datetime_diff('day', todatetime(flip_date), startofday(now())),
    Backlog = backlog_findings, Owner = owner
| order by ["Days left"] asc""", pos(0, 0, 12, 8)),
    table("Suppressions expiring in 14 days", f"""{T}
{F_TIME}
| where RecordType == "suppression_expiring"
{F_REPO}
| summarize arg_max(TimeGenerated, *) by suppression_id
| where todatetime(expires) >= startofday(now())
| project Id = suppression_id, Gate = check_id, Owner = owner, Expires = expires, Days = datetime_diff('day', todatetime(expires), startofday(now()))
| order by Days asc""", pos(12, 0, 12, 8), "An expired suppression fails its gate."),
    table("PR verdicts (pr-gate runs)", f"""{T}
{F_TIME}
| where RecordType == "check" and workflow == "pr-gate"
{F_REPO}
| summarize Finished = max(TimeGenerated), Verdict = take_anyif(overall, isnotempty(overall)),
    FailedGates = strcat_array(make_set_if(check_id, outcome in ("BLOCK", "FAIL", "INFRA")), ", "), Commit = take_any(commit) by run_id, repo
| order by Finished desc
| project Run = run_id, Repository = repo, Commit = substring(Commit, 0, 7), Verdict, ["Failed gates"] = FailedGates, Finished""",
          pos(0, 8, 24, 8), "The rows carry the run id and commit; the pull request number and author are not sent."),
]

# ---------------------------------------------------------------------------------------------- Advisories

ADVISORIES = [
    table("Matches by severity (new, high confidence)", f"""{T}
{F_TIME}
| where RecordType == "alert" and isnotempty(advisory_id) and status == "FAIL" and confidence == "high"
{F_REPO}
| summarize Matches = dcount(dedup_key) by Severity = severity
| extend Rank = case(Severity == "critical", 0, Severity == "high", 1, Severity == "medium", 2, Severity == "low", 3, 4)
| order by Rank asc
| project Severity, Matches""", pos(0, 0, 8, 8)),
    table("Matches by component (all severities)", f"""{T}
{F_TIME}
| where RecordType == "alert" and isnotempty(advisory_id) and status == "FAIL"
{F_REPO}
| summarize Matches = dcount(dedup_key), Critical = dcountif(dedup_key, severity == "critical"), High = dcountif(dedup_key, severity == "high")
    by Component = component_id
| order by Critical desc, High desc, Matches desc""", pos(8, 0, 16, 8)),
    table("Pages sent (alerts that paged the on-duty person)", f"""{T}
{F_TIME}
| where RecordType == "alert" and route == "page"
{F_ALL}
| join kind=leftouter ({DELIVERED}) on dedup_key
{WITH_AZURE}
| project Time = TimeGenerated, Source = source, Title = alert_title, State = state, ["Sent to"] = SentTo, ["Azure alert"] = AzureAlert
| order by Time desc""", pos(0, 8, 24, 8), link_column="Azure alert"),
]

# ---------------------------------------------------------------------------------------------- Identity

IDENTITY = [
    text("About these alerts", "Fired by the Azure Monitor alert rules in `azure-monitoring/` on Entra audit logs and "
         "the Activity Log (separate from GitHub). Acknowledge a page in **Azure Monitor > Alerts** (Change state) or "
         "the Azure mobile app; the escalation Logic App pages the backup when nobody does. Alert history keeps 30 "
         "days. Delivery of an SMS or voice call to a handset is not confirmed anywhere (VERIFY).", pos(0, 0, 24, 3)),
    table("Azure identity and control-plane alerts (30 days)", """
alertsmanagementresources
| where type =~ "microsoft.alertsmanagement/alerts"
| extend RuleId = tostring(properties.essentials.alertRule)
| extend Rule = extract(@"(?i)/scheduledqueryrules/([^/]+)$", 1, RuleId)
| where Rule startswith "harness-"
| extend Severity = tostring(properties.essentials.severity), State = tostring(properties.essentials.alertState),
    Fired = todatetime(properties.essentials.startDateTime)
| summarize Fired30d = count(), LastFired = max(Fired), Severity = take_any(Severity),
    StillOpen = countif(State == "New"), Acknowledged = countif(State == "Acknowledged") by Rule
| extend State = iff(StillOpen > 0, "New", iff(Acknowledged > 0, "Acknowledged", "Closed"))
| project Rule, Severity, ["Fired (30 d)"] = Fired30d, ["Last fired"] = LastFired, State, ["Not acknowledged"] = StillOpen
| order by ["Last fired"] desc""", pos(0, 3, 24, 8), "Azure Resource Graph, subscription from the Subscription variable.",
          arg=True),
    bars("Entra changes on the alert list (AuditLogs)", """AuditLogs
| where $__timeFilter(TimeGenerated)
| where OperationName in ("Add member to role", "Add eligible member to role", "Add member to role completed (PIM activation)",
    "Add scoped member to role", "Add service principal credentials", "Update service principal credentials", "Add application",
    "Consent to application", "Add delegated permission grant", "Add app role assignment to service principal", "Add user", "Invite external user")
    or (OperationName startswith "Update application" and OperationName has "Certificates and secrets management")
| summarize Events = count() by bin(TimeGenerated, 1d), OperationName
| order by TimeGenerated asc""", pos(0, 11, 12, 8), "Needs the Entra export (setup stage B)."),
    table("Control-plane changes on the alert list (AzureActivity)", """AzureActivity
| where $__timeFilter(TimeGenerated)
| where ActivityStatusValue in~ ("Success", "Succeeded")
| where OperationNameValue in~ ("MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/DELETE",
    "MICROSOFT.KEYVAULT/VAULTS/ACCESSPOLICIES/WRITE", "MICROSOFT.KEYVAULT/VAULTS/WRITE", "MICROSOFT.WEB/SITES/WRITE",
    "MICROSOFT.WEB/SITES/CONFIG/WRITE", "MICROSOFT.WEB/SITES/EXTENSIONS/WRITE", "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/WRITE",
    "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE", "MICROSOFT.INSIGHTS/SCHEDULEDQUERYRULES/WRITE", "MICROSOFT.INSIGHTS/ACTIONGROUPS/WRITE")
| summarize Count = count(), Last = max(TimeGenerated) by Operation = OperationNameValue, Caller
| order by Last desc""", pos(12, 11, 12, 8), "Needs the Activity Log export (setup stage B)."),
    table("Escalation steps (escalation Logic App)", f"""{T}
{F_TIME}
| where RecordType == "delivery" and channel == "escalation"
| project Time = TimeGenerated, Rule = check_id, Outcome = outcome, State = state, Alert = dedup_key
| order by Time desc""", pos(0, 19, 24, 6),
          "Only when the escalation Logic App is deployed: pending, then sent (backup paged) or cancelled."),
]

# ---------------------------------------------------------------------------------------------- Versions

VERSIONS = [
    text("About versions", "From the nightly check HX-VERSIONS: the harness version, every Dependabot update job "
         "(a missed weekly run is a failure, not silence) and every pinned component in `harness/versions.yml`. "
         "BEHIND: a newer release exists. NOT_TRACKED: no lookup source. Auto-merge is set per update job in "
         "`harness/config/updates.yml` and is off unless switched on.", pos(0, 0, 24, 3)),
    table("Harness version and update health", f"""{T}
{F_TIME}
| where RecordType in ("version_component", "update_job")
{F_REPO}
| summarize arg_max(TimeGenerated, *) by RecordType, component_id
| summarize ["Harness version"] = take_any(harness_version),
    ["Components behind"] = countif(RecordType == "version_component" and status in ("BEHIND", "WARN", "FAIL") and isnotnull(days_behind)),
    Tracked = countif(RecordType == "version_component" and status != "NOT_TRACKED"),
    ["Security update waiting"] = countif(RecordType == "version_component" and status == "FAIL"),
    ["Update jobs ran"] = countif(RecordType == "update_job" and status in ("PASS", "WARN")),
    ["Update jobs"] = countif(RecordType == "update_job")""", pos(0, 3, 24, 4)),
    table("Update jobs (Dependabot must run every week)", f"""{T}
{F_TIME}
| where RecordType == "update_job"
{F_REPO}
| summarize arg_max(TimeGenerated, *) by component_id
| project ["Update job"] = alert_title, Covers = summary, Schedule = schedule, ["Last run"] = last_run,
    ["Open PRs"] = open_prs, ["Auto-merge"] = auto_merge, State = status, Note = reason
| order by ["Update job"] asc""", pos(0, 7, 24, 8)),
    table("Pinned components (everything the harness runs, from harness/versions.yml)", f"""{T}
{F_TIME}
| where RecordType == "version_component"
{F_REPO}
| summarize arg_max(TimeGenerated, *) by component_id
| where "$show" == "All" or status !in ("PASS", "BEHIND", "NOT_TRACKED")
| project Component = alert_title, Type = component_type, Pinned = pinned, Latest = latest_version, ["Days behind"] = days_behind,
    ["Updated by"] = updated_by, ["Pending PR"] = pending_pr, State = status, Note = summary
| order by State asc, Component asc""", pos(0, 15, 24, 10), "Show variable: Needs attention (default) or All."),
]

SECTIONS = [("PR gates", GATES), ("Advisories", ADVISORIES), ("Identity (Azure alerts)", IDENTITY),
            ("Versions and updates", VERSIONS)]


def layout() -> list[dict]:
    """Top panels, then one row per section with its panels placed below it (rows start open)."""
    panels = [*TILES, *OVERVIEW]
    y = max(p["gridPos"]["y"] + p["gridPos"]["h"] for p in panels)
    for title, items in SECTIONS:
        panels.append(row(title, y))
        y += 1
        for p in items:
            p = dict(p, gridPos=dict(p["gridPos"], y=p["gridPos"]["y"] + y))
            panels.append(p)
        y = max(p["gridPos"]["y"] + p["gridPos"]["h"] for p in panels)
    return panels


# ---------------------------------------------------------------------------------------------- variables

def la_var(name: str, label: str, kql: str) -> dict:
    return {"name": name, "label": label, "type": "query", "datasource": DS, "multi": True, "includeAll": True,
            "refresh": 2, "sort": 1, "current": {"text": ["All"], "value": ["$__all"]}, "options": [],
            "query": {"refId": "A", "datasource": DS, "queryType": "Azure Log Analytics",
                      "azureLogAnalytics": {"query": kql, "resources": ["$workspace"], "resultFormat": "table"}}}


def custom_var(name: str, label: str, values: list[str], default: str | None, multi: bool = False) -> dict:
    v = {"name": name, "label": label, "type": "custom", "query": ",".join(values), "multi": multi,
         "includeAll": multi,
         "options": [{"text": x, "value": x, "selected": x == default} for x in values]}
    v["current"] = {"text": ["All"], "value": ["$__all"]} if default is None else {"text": default, "value": default}
    return v


VARIABLES = [
    {"name": "ds", "label": "Data source", "type": "datasource", "query": DS_TYPE, "current": {}, "options": [],
     "refresh": 1, "hide": 0},
    {"name": "sub", "label": "Subscription", "type": "query", "datasource": DS, "refresh": 1, "options": [],
     "current": {"text": DEFAULT_SUBSCRIPTION, "value": DEFAULT_SUBSCRIPTION},
     "query": {"refId": "A", "datasource": DS, "queryType": "Azure Subscriptions"}},
    {"name": "workspace", "label": "Workspace", "type": "query", "datasource": DS, "refresh": 1, "options": [],
     "current": {"text": DEFAULT_WORKSPACE, "value": DEFAULT_WORKSPACE},
     "query": {"refId": "A", "datasource": DS, "queryType": "Azure Workspaces", "subscription": "$sub"}},
    la_var("repository", "Repository", f"{T} | where TimeGenerated > ago(30d) | where isnotempty(repo) | distinct repo | order by repo asc"),
    la_var("workflow", "Workflow", f"{T} | where TimeGenerated > ago(30d) | where isnotempty(workflow) | distinct workflow | order by workflow asc"),
    custom_var("status", "Status", ["PASS", "WARN", "BLOCK", "FAIL", "INFRA", "NOT_CONFIGURED"], None, multi=True),
    custom_var("state", "State", ["Open", "Acknowledged", "Resolved", "All"], "Open"),
    custom_var("show", "Show", ["Needs attention", "All"], "Needs attention"),
]


def build() -> dict:
    global _ids
    _ids = iter(range(1, 1000))
    panels = layout()
    for i, p in enumerate(panels, start=1):
        p["id"] = i
    return {
        "title": "Security harness",
        "uid": UID,
        "description": "GitHub Actions results (HarnessResults_CL) and Azure identity and control-plane alerts. "
                       "Generated by harness/azure/grafana/build_dashboard.py.",
        "tags": ["security-harness"],
        "editable": True,
        "graphTooltip": 1,
        "schemaVersion": 39,
        "timezone": "browser",
        "time": {"from": "now-30d", "to": "now"},
        "timepicker": {"refresh_intervals": ["5m", "15m", "1h"]},
        "refresh": "",
        "links": [],
        "annotations": {"list": []},
        "templating": {"list": VARIABLES},
        "panels": panels,
    }


# ---------------------------------------------------------------------------------------------- --queries

DEFAULTS = [
    (re.compile(r"\$__timeFilter\((\w+)\)"), r"\1 > ago(30d)"),
    (re.compile(r"\$__contains\(\w+, \$\w+\)"), "1 == 1"),
    (re.compile(r"\$state\b"), "Open"),
    (re.compile(r"\$show\b"), "Needs attention"),
]


def _targets(panel: dict):
    for t in panel.get("targets", []):
        yield t
    for p in panel.get("panels", []):
        yield from _targets(p)


def queries(dash: dict | None = None):
    """Every query: (panel title, kind 'la' or 'arg', query with the defaults filled in)."""
    dash = dash or build()
    for v in dash["templating"]["list"]:
        q = v.get("query")
        if isinstance(q, dict) and q.get("azureLogAnalytics"):
            yield f"variable {v['name']}", "la", q["azureLogAnalytics"]["query"]
    for p in dash["panels"]:
        for t in _targets(p):
            if "azureLogAnalytics" in t:
                q, kind = t["azureLogAnalytics"]["query"], "la"
            else:
                q, kind = t["azureResourceGraph"]["query"], "arg"
            for rx, rep in DEFAULTS:
                q = rx.sub(rep, q)
            yield p["title"], kind, q


if __name__ == "__main__":
    if "--queries" in sys.argv:
        for title, kind, q in queries():
            print(json.dumps({"panel": title, "kind": kind, "query": q}))
        sys.exit(0)
    out = Path(__file__).with_name("dashboard.json")
    out.write_text(json.dumps(build(), indent=1) + "\n", encoding="utf-8")
    print(f"wrote {out} ({out.stat().st_size} bytes)")
