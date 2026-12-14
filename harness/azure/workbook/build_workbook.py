#!/usr/bin/env python3
"""Generate workbook.json, the one Azure Workbook for the harness (loaded by harness/azure/main.bicep).

This script is the only source: never edit workbook.json by hand. Layout follows
harness/report/dashboard-mockup.html: parameters at the top (time range, repository, workflow,
status), then five tabs (a links item, style "tabs", that sets the parameter selectedTab; each
tab's content is a group shown only when selectedTab matches):

  Overview | PR gates | Advisories | Identity (Azure alerts) | Versions and updates

Sources, all in the same Log Analytics workspace unless noted:
  - HarnessResults_CL: rows from GitHub Actions (the notify step's azure_monitor sink). Column
    names: alert_title (the payload's title) and latest_version, because Azure custom tables
    reserve 'title' and 'latest';
  - AuditLogs and AzureActivity: Entra and control-plane events exported by azure-monitoring/;
  - Azure Resource Graph (alertsmanagementresources): alerts fired by the azure-monitoring rules,
    last 30 days, for the Identity tab.
SMS handset delivery is not confirmed anywhere (VERIFY).

Run after changing a tile:  python3 harness/azure/workbook/build_workbook.py
Check every query against a workspace:  python3 harness/azure/workbook/build_workbook.py --queries
(prints each query with the default parameter values filled in, as JSON lines).
"""
from __future__ import annotations

import copy
import json
import re
import sys
from pathlib import Path

T = "HarnessResults_CL"
LA = "microsoft.operationalinsights/workspaces"
ARG = "microsoft.resourcegraph/resources"

# Filters from the top parameters. "All" is sent as '*'.
F_REPO = "| where '*' in ({Repository}) or repo in ({Repository})"
F_WF = "| where '*' in ({Workflow}) or workflow in ({Workflow})"
F_ALL = f"{F_REPO}\n{F_WF}"

TABS = [("overview", "Overview"), ("gates", "PR gates"), ("adv", "Advisories"),
        ("identity", "Identity (Azure alerts)"), ("versions", "Versions and updates")]


def text(md: str, name: str) -> dict:
    return {"type": 1, "content": {"json": md}, "name": name}


def query(name: str, title: str, kql: str, viz: str = "table", width: str = "100", extra: dict | None = None,
          resource: str = LA, fixed_ms: int | None = None, subtitle: str = "") -> dict:
    c = {"version": "KqlItem/1.0", "query": kql.strip(), "size": 0, "title": title,
         "queryType": 1 if resource == ARG else 0, "resourceType": resource, "visualization": viz}
    if subtitle:
        c["noDataMessage"] = "No rows yet. " + subtitle
    if resource == ARG:
        c["crossComponentResources"] = ["value::all"]
    elif fixed_ms:
        c["timeContext"] = {"durationMs": fixed_ms}
    else:
        c["timeContext"] = {"durationMs": 0}
        c["timeContextFromParameter"] = "TimeRange"
    c.update(copy.deepcopy(extra or {}))
    if viz == "table":
        grid_settings(c)
    return {"type": 3, "content": c, "customWidth": width, "name": name}


# Workbook grids have no paging control. Every grid gets: at most GRID_ROWS rows (the query is
# capped with take, the grid with rowLimit), a search box (filter), the newest row first when the
# grid has a time column, and long text columns that wrap at a fixed width with the full text as
# a tooltip. The grid scrolls inside its own frame. VERIFY the rendered height in the portal.
GRID_ROWS = 500
TIME_COLUMNS = ("When", "Time", "Finished", "Last fired", "Last", "LastRun", "Last run")
LONG_TEXT = "^(Alert|Title|What to do|Sent to|Detail|Failed gates|Summary|Reason|Rule|Operation|Component)$"


def grid_settings(c: dict) -> None:
    kql = c["query"]
    if not re.search(r"\|\s*(take|top|limit)\s+\d+", kql):
        c["query"] = kql + f"\n| take {GRID_ROWS}"
    gs = c.setdefault("gridSettings", {})
    gs["rowLimit"] = GRID_ROWS
    gs["filter"] = True
    proj = kql[kql.rfind("| project"):] if "| project" in kql else ""
    order = re.search(r"\|\s*order by ([^\n]*)", kql)
    if not (order and "Rank" in order.group(1)):       # "most urgent first" grids keep the query order
        for col in TIME_COLUMNS:
            if re.search(rf'(\b{re.escape(col)}\b\s*=|\["{re.escape(col)}"\]|,\s*{re.escape(col)}\s*(,|$))', proj, re.M):
                gs["sortBy"] = [{"itemKey": col, "sortOrder": 2}]
                break
    gs.setdefault("formatters", [])
    gs["formatters"] = [*gs["formatters"], {"columnMatch": LONG_TEXT, "formatter": 1, "formatOptions": {
        "customColumnWidthSetting": "45ch"}, "tooltipFormat": {"tooltip": "{0}"}}]



def dropdown(name: str, label: str, values: list[str], default: str, multi: bool = False, kql: str | None = None,
             all_value: bool = False, pid: str = "") -> dict:
    p = {"id": pid, "version": "KqlParameterItem/1.0", "name": name, "label": label, "type": 2,
         "isRequired": True, "typeSettings": {"showDefault": False}}
    if multi:
        p.update(multiSelect=True, quote="'", delimiter=",")
    if kql:
        p.update(query=kql.strip(), queryType=0, resourceType=LA)
        p["timeContext"] = {"durationMs": 2592000000}
    else:
        p["jsonData"] = json.dumps([{"value": v, "selected": v == default} for v in values])
    if all_value:
        p["typeSettings"].update(additionalResourceOptions=["value::all"], selectAllValue="*")
        p["defaultValue"] = "value::all"
        p["value"] = ["value::all"]
    else:
        p["value"] = [default] if multi else default
    return p


def params(name: str, items: list[dict]) -> dict:
    return {"type": 9, "content": {"version": "KqlParameterItem/1.0", "parameters": items, "style": "pills",
                                   "queryType": 0, "resourceType": LA}, "name": name}


def group(tab: str, items: list[dict]) -> dict:
    return {"type": 12, "content": {"version": "NotebookGroup/1.0", "groupType": "editable", "items": items},
            "conditionalVisibility": {"parameterName": "selectedTab", "comparison": "isEqualTo", "value": tab},
            "name": f"tab {tab}"}


STATUS_FORMAT = {"gridSettings": {"formatters": [{"columnMatch": "^(Status|State|status|outcome|overall|Freshness|Verdict)$",
                                                  "formatter": 18, "formatOptions": {
    "thresholdsOptions": "icons", "thresholdsGrid": [
        {"operator": "==", "thresholdValue": "PASS", "representation": "success", "text": "{0}"},
        {"operator": "==", "thresholdValue": "OK", "representation": "success", "text": "{0}"},
        {"operator": "==", "thresholdValue": "Resolved", "representation": "success", "text": "{0}"},
        {"operator": "==", "thresholdValue": "Closed", "representation": "success", "text": "{0}"},
        {"operator": "==", "thresholdValue": "BEHIND", "representation": "info", "text": "{0}"},
        {"operator": "==", "thresholdValue": "Acknowledged", "representation": "info", "text": "{0}"},
        {"operator": "==", "thresholdValue": "NOT_TRACKED", "representation": "unknown", "text": "{0}"},
        {"operator": "==", "thresholdValue": "NOT_CONFIGURED", "representation": "unknown", "text": "{0}"},
        {"operator": "==", "thresholdValue": "WARN", "representation": "2", "text": "{0}"},
        {"operator": "==", "thresholdValue": "INFRA", "representation": "2", "text": "{0}"},
        {"operator": "Default", "representation": "4", "text": "{0}"}]}}]}}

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
              f'| extend ["Azure alert"] = iff(route == "page", "{ALERT_HISTORY_URL}", "")')
LINK_FORMAT = {"columnMatch": "^Azure alert$", "formatter": 7,
               "formatOptions": {"linkTarget": "Url", "linkLabel": "Alert history"}}


def with_link(fmt: dict) -> dict:
    f = {"gridSettings": dict(fmt["gridSettings"])}
    f["gridSettings"]["formatters"] = [*fmt["gridSettings"]["formatters"], LINK_FORMAT]
    return f


# ---------------------------------------------------------------------------------------------- top

TOP_PARAMS = params("parameters", [
    {"id": "b8a1c6f0-0000-4000-8000-000000000010", "version": "KqlParameterItem/1.0", "name": "TimeRange",
     "label": "Time range", "type": 4, "isRequired": True, "value": {"durationMs": 2592000000},
     "typeSettings": {"selectableValues": [{"durationMs": 86400000}, {"durationMs": 604800000},
                                           {"durationMs": 1209600000}, {"durationMs": 2592000000}],
                      "allowCustom": True}},
    dropdown("Repository", "Repository", [], "", multi=True, all_value=True, pid="b8a1c6f0-0000-4000-8000-000000000011",
             kql=f"{T} | where isnotempty(repo) | distinct repo | order by repo asc"),
    dropdown("Workflow", "Workflow", [], "", multi=True, all_value=True, pid="b8a1c6f0-0000-4000-8000-000000000012",
             kql=f"{T} | where isnotempty(workflow) | distinct workflow | order by workflow asc"),
    dropdown("Status", "Status", ["PASS", "WARN", "BLOCK", "FAIL", "INFRA", "NOT_CONFIGURED"], "", multi=True,
             all_value=True, pid="b8a1c6f0-0000-4000-8000-000000000013"),
])

TAB_LINKS = {"type": 11, "content": {"version": "LinkItem/1.0", "style": "tabs", "links": [
    {"id": f"b8a1c6f0-0000-4000-8000-0000000001{i:02d}", "cellValue": "selectedTab", "linkTarget": "parameter",
     "linkLabel": label, "subTarget": tab, "style": "link"} for i, (tab, label) in enumerate(TABS)]}, "name": "tabs"}

# ---------------------------------------------------------------------------------------------- Overview

OVERVIEW = [
    params("state", [dropdown("State", "State", ["Open", "Acknowledged", "Resolved", "All"], "Open",
                              pid="b8a1c6f0-0000-4000-8000-000000000001")]),
    query("recent alerts", "Recent important alerts", f"""
{T}
| where RecordType == "alert"
{F_ALL}
| summarize arg_max(TimeGenerated, *) by dedup_key
| where "{{State}}" == "All" or state == "{{State}}"
| join kind=leftouter ({DELIVERED}) on dedup_key
{WITH_AZURE}
| extend Rank = {SEVERITY_RANK}
| order by Rank asc, TimeGenerated desc
| project Severity = severity, When = TimeGenerated, Alert = alert_title, Source = source, ["Sent to"] = SentTo,
    ["Azure alert"], ["What to do"] = summary, State = state, Route = route, Status = status""",
          fixed_ms=604800000, extra=with_link(STATUS_FORMAT),
          subtitle="Last 7 days, most urgent first. Sent to: the latest delivery per channel. Pages go through Azure Monitor: see Alert history."),
    query("summary", "Summary: latest run per workflow (enabled checks only)", f"""
{T}
| where RecordType == "check"
{F_ALL}
| summarize arg_max(TimeGenerated, *) by workflow, check_id
| summarize LastRun = max(TimeGenerated), Overall = take_anyif(overall, isnotempty(overall)),
    Enabled = countif(outcome != "NOT_CONFIGURED"), Passed = countif(outcome == "PASS") by workflow
| extend Detail = strcat(Passed, " of ", Enabled, " enabled checks passed, last run ", format_datetime(LastRun, "yyyy-MM-dd HH:mm"))
| project workflow, Overall, Detail""", viz="tiles", extra={"tileSettings": {
        "titleContent": {"columnMatch": "workflow", "formatter": 1},
        "leftContent": {"columnMatch": "Overall", "formatter": 1},
        "secondaryContent": {"columnMatch": "Detail", "formatter": 1},
        "showBorder": True}}),
    query("results over time", "Check results over time (per status per day)", f"""
{T}
| where RecordType == "check"
{F_ALL}
| where '*' in ({{Status}}) or outcome in ({{Status}})
| summarize count() by bin(TimeGenerated, 1d), outcome""", viz="barchart", width="50"),
    query("heartbeat", "Heartbeat: last successful run per workflow", f"""
{T}
| where RecordType == "check"
{F_ALL}
| summarize LastRun = max(TimeGenerated), LastCompleted = maxif(TimeGenerated, overall in ("PASS", "FAIL")) by workflow
| extend ExpectedHours = iff(workflow == "advisory-watch", 10, 26)
| extend HoursSince = round(datetime_diff('minute', now(), LastCompleted) / 60.0, 1)
| extend Freshness = iff(isnull(LastCompleted) or HoursSince > ExpectedHours, "LATE", "OK")
| join kind=leftouter ({T} | where RecordType == "delivery" and channel == "heartbeat" | summarize arg_max(TimeGenerated, outcome) by workflow) on workflow
| project Workflow = workflow, ["Expected every (h)"] = ExpectedHours, ["Last success"] = LastCompleted, HoursSince,
    Freshness, ["Last heartbeat"] = TimeGenerated, ["Heartbeat outcome"] = outcome""", width="50", extra=STATUS_FORMAT),
    query("latest per check", "Latest status per check (disabled checks listed as NOT_CONFIGURED; a skip never counts as a pass)", f"""
{T}
| where RecordType == "check"
{F_ALL}
| summarize arg_max(TimeGenerated, *) by check_id, workflow
| join kind=leftouter ({T} | where RecordType == "check" | summarize Runs = count(), Passes = countif(outcome == "PASS") by check_id, workflow) on check_id, workflow
| where '*' in ({{Status}}) or outcome in ({{Status}})
| project Check = check_id, Name = alert_title, Workflow = workflow, Status = outcome,
    ["Pass rate %"] = iff(Runs > 0, round(100.0 * Passes / Runs, 0), real(null)), Detail = reason, Mode = mode, Owner = owner,
    ["New findings"] = new_findings, Backlog = backlog_findings, ["Harness version"] = harness_version, ["Last run"] = TimeGenerated
| order by Status asc, Check asc""", extra=STATUS_FORMAT),
]

# ---------------------------------------------------------------------------------------------- PR gates

GATES = [
    query("warn gates", "Gates in warn mode (each flips to blocking on its date)", f"""
{T}
| where RecordType == "warn_gate"
{F_REPO}
| summarize arg_max(TimeGenerated, *) by check_id
| where todatetime(flip_date) > now()
| join kind=leftouter ({T} | where RecordType == "check" | summarize arg_max(TimeGenerated, backlog_findings) by check_id) on check_id
| project Gate = check_id, Mode = mode, ["Flips on"] = flip_date, ["Days left"] = datetime_diff('day', todatetime(flip_date), startofday(now())),
    Backlog = backlog_findings, Owner = owner
| order by ["Days left"] asc""", width="50"),
    query("suppressions", "Suppressions expiring in 14 days (an expired suppression fails its gate)", f"""
{T}
| where RecordType == "suppression_expiring"
{F_REPO}
| summarize arg_max(TimeGenerated, *) by suppression_id
| where todatetime(expires) >= startofday(now())
| project Id = suppression_id, Gate = check_id, Owner = owner, Expires = expires, Days = datetime_diff('day', todatetime(expires), startofday(now()))
| order by Days asc""", width="50"),
    query("pr verdicts", "PR verdicts (pr-gate runs, newest first)", f"""
{T}
| where RecordType == "check" and workflow == "pr-gate"
{F_REPO}
| summarize Finished = max(TimeGenerated), Verdict = take_anyif(overall, isnotempty(overall)),
    FailedGates = strcat_array(make_set_if(check_id, outcome in ("BLOCK", "FAIL", "INFRA")), ", "), Commit = take_any(commit) by run_id, repo
| order by Finished desc
| project Run = run_id, Repository = repo, Commit = substring(Commit, 0, 7), Verdict, ["Failed gates"] = FailedGates, Finished""",
          extra=STATUS_FORMAT, subtitle="The rows carry the run id and commit; the pull request number and author are not sent."),
]

# ---------------------------------------------------------------------------------------------- Advisories

ADVISORIES = [
    query("matches by severity", "Matches by severity (new matches, high confidence)", f"""
{T}
| where RecordType == "alert" and isnotempty(advisory_id) and status == "FAIL" and confidence == "high"
{F_REPO}
| summarize Matches = dcount(dedup_key) by Severity = severity
| extend Rank = case(Severity == "critical", 0, Severity == "high", 1, Severity == "medium", 2, Severity == "low", 3, 4)
| order by Rank asc
| project Severity, Matches""", width="33"),
    query("matches by component", "Matches by component (all severities)", f"""
{T}
| where RecordType == "alert" and isnotempty(advisory_id) and status == "FAIL"
{F_REPO}
| summarize Matches = dcount(dedup_key), Critical = dcountif(dedup_key, severity == "critical"), High = dcountif(dedup_key, severity == "high")
    by Component = component_id
| order by Critical desc, High desc, Matches desc""", width="33"),
    query("pages sent", "Pages sent (alerts that paged the on-duty person)", f"""
{T}
| where RecordType == "alert" and route == "page"
{F_ALL}
| join kind=leftouter ({DELIVERED}) on dedup_key
{WITH_AZURE}
| project Time = TimeGenerated, Source = source, Title = alert_title, State = state, ["Sent to"] = SentTo, ["Azure alert"]
| order by Time desc""", width="34", extra=with_link(STATUS_FORMAT)),
]

# ---------------------------------------------------------------------------------------------- Identity

IDENTITY = [
    text("Fired by the Azure Monitor alert rules in `azure-monitoring/` on Entra audit logs and the Activity Log "
         "(separate from GitHub). Acknowledge a page in **Azure Monitor > Alerts** (Change state) or the Azure mobile "
         "app; the escalation Logic App pages the backup when nobody does. Alert history keeps 30 days. Delivery of an "
         "SMS or voice call to a handset is not confirmed anywhere (VERIFY).", "identity intro"),
    query("identity alerts", "Azure identity and control-plane alerts (30 days)", """
alertsmanagementresources
| where type =~ "microsoft.alertsmanagement/alerts"
| extend RuleId = tostring(properties.essentials.alertRule)
| extend Rule = extract(@"(?i)/scheduledqueryrules/([^/]+)$", 1, RuleId)
| where Rule startswith "harness-"
| extend Severity = tostring(properties.essentials.severity), State = tostring(properties.essentials.alertState),
    Condition = tostring(properties.essentials.monitorCondition), Fired = todatetime(properties.essentials.startDateTime)
| summarize Fired30d = count(), LastFired = max(Fired), Severity = take_any(Severity),
    StillOpen = countif(State == "New"), Acknowledged = countif(State == "Acknowledged") by Rule
| extend State = iff(StillOpen > 0, "New", iff(Acknowledged > 0, "Acknowledged", "Closed"))
| project Rule, Severity, ["Fired (30 d)"] = Fired30d, ["Last fired"] = LastFired, State, ["Not acknowledged"] = StillOpen
| order by ["Last fired"] desc""", resource=ARG, extra=STATUS_FORMAT),
    query("entra changes", "Entra changes on the alert list (AuditLogs)", """
AuditLogs
| where OperationName in ("Add member to role", "Add eligible member to role", "Add member to role completed (PIM activation)",
    "Add scoped member to role", "Add service principal credentials", "Update service principal credentials", "Add application",
    "Consent to application", "Add delegated permission grant", "Add app role assignment to service principal", "Add user", "Invite external user")
    or (OperationName startswith "Update application" and OperationName has "Certificates and secrets management")
| summarize count() by OperationName, bin(TimeGenerated, 1d)""", viz="barchart", width="50",
          subtitle="Needs the Entra export (setup stage B)."),
    query("control plane changes", "Control-plane changes on the alert list (AzureActivity)", """
AzureActivity
| where ActivityStatusValue in~ ("Success", "Succeeded")
| where OperationNameValue in~ ("MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/DELETE",
    "MICROSOFT.KEYVAULT/VAULTS/ACCESSPOLICIES/WRITE", "MICROSOFT.KEYVAULT/VAULTS/WRITE", "MICROSOFT.WEB/SITES/WRITE",
    "MICROSOFT.WEB/SITES/CONFIG/WRITE", "MICROSOFT.WEB/SITES/EXTENSIONS/WRITE", "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/WRITE",
    "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE", "MICROSOFT.INSIGHTS/SCHEDULEDQUERYRULES/WRITE", "MICROSOFT.INSIGHTS/ACTIONGROUPS/WRITE")
| summarize Count = count(), Last = max(TimeGenerated) by OperationNameValue, Caller
| order by Last desc""", width="50", subtitle="Needs the Activity Log export (setup stage B)."),
    query("escalation steps", "Escalation steps (escalation Logic App)", f"""
{T}
| where RecordType == "delivery" and channel == "escalation"
| project Time = TimeGenerated, Rule = check_id, Outcome = outcome, State = state, Alert = dedup_key
| order by Time desc""", subtitle="Only when the escalation Logic App is deployed: pending, then sent (backup paged) or cancelled."),
]

# ---------------------------------------------------------------------------------------------- Versions

VERSIONS = [
    text("From the nightly check HX-VERSIONS: the harness version, every Dependabot update job "
         "(a missed weekly run is a failure, not silence) and every pinned component in `harness/versions.yml`. "
         "BEHIND: a newer release exists. NOT_TRACKED: no lookup source. Auto-merge is set per update job in "
         "`harness/config/updates.yml` and is off unless switched on.", "versions intro"),
    query("harness version", "Harness version and update health", f"""
{T}
| where RecordType in ("version_component", "update_job")
{F_REPO}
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
    query("update jobs", "Update jobs (Dependabot must run every week)", f"""
{T}
| where RecordType == "update_job"
{F_REPO}
| summarize arg_max(TimeGenerated, *) by component_id
| project ["Update job"] = alert_title, Covers = summary, Schedule = schedule, ["Last run"] = last_run,
    ["Open PRs"] = open_prs, ["Auto-merge"] = auto_merge, State = status, Note = reason
| order by ["Update job"] asc""", extra=STATUS_FORMAT),
    params("show", [dropdown("Show", "Show", ["Needs attention", "All"], "Needs attention",
                             pid="b8a1c6f0-0000-4000-8000-000000000002")]),
    query("pinned components", "Pinned components (everything the harness runs, from harness/versions.yml)", f"""
{T}
| where RecordType == "version_component"
{F_REPO}
| summarize arg_max(TimeGenerated, *) by component_id
| where "{{Show}}" == "All" or status !in ("PASS", "BEHIND", "NOT_TRACKED")
| project Component = alert_title, Type = component_type, Pinned = pinned, Latest = latest_version, ["Days behind"] = days_behind,
    ["Updated by"] = updated_by, ["Pending PR"] = pending_pr, State = status, Note = summary
| order by State asc, Component asc""", extra=STATUS_FORMAT),
]

ITEMS = [
    text("# Security harness\nGitHub Actions results (`HarnessResults_CL`) and Azure identity and control-plane alerts "
         "in one view. Statuses: PASS, WARN (warn mode, flips on a date), BLOCK/FAIL, INFRA (could not finish, never a "
         "pass), NOT_CONFIGURED. Without Azure, every nightly and watch run archive has the same views in "
         "`dashboard.html`.", "header"),
    TOP_PARAMS,
    TAB_LINKS,
    group("overview", OVERVIEW),
    group("gates", GATES),
    group("adv", ADVISORIES),
    group("identity", IDENTITY),
    group("versions", VERSIONS),
]

# Default parameter values, for checking the queries outside the portal (--queries).
DEFAULTS = {"{Repository}": "'*'", "{Workflow}": "'*'", "{Status}": "'*'", "{State}": "Open", "{Show}": "Needs attention"}


def build() -> dict:
    return {"version": "Notebook/1.0", "items": ITEMS, "fallbackResourceIds": [],
            "$schema": "https://github.com/Microsoft/Application-Insights-Workbooks/blob/master/schema/workbook.json"}


def queries(items: list[dict] | None = None, tab: str = ""):
    """Every query in the workbook: (tab, name, kind 'la' or 'arg', query with defaults filled in)."""
    for it in items if items is not None else ITEMS:
        if it["type"] == 12:
            yield from queries(it["content"]["items"], it["conditionalVisibility"]["value"])
        elif it["type"] == 9:
            for p in it["content"]["parameters"]:
                if p.get("query"):
                    yield tab or "top", f"parameter {p['name']}", "la", p["query"]
        elif it["type"] == 3:
            q = it["content"]["query"]
            for k, v in DEFAULTS.items():
                q = q.replace(k, v)
            yield tab or "top", it["name"], "arg" if it["content"]["queryType"] == 1 else "la", q


if __name__ == "__main__":
    if "--queries" in sys.argv:
        for tab, name, kind, q in queries():
            print(json.dumps({"tab": tab, "name": name, "kind": kind, "query": q}))
        sys.exit(0)
    out = Path(__file__).with_name("workbook.json")
    out.write_text(json.dumps(build(), indent=1) + "\n", encoding="utf-8")
    print(f"wrote {out}")
