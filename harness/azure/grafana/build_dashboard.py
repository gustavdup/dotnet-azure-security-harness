#!/usr/bin/env python3
"""Generate dashboard.json, the harness dashboard for Azure Monitor dashboards with Grafana.

Azure Monitor dashboards with Grafana are the free Grafana dashboards built into the Azure portal
(Monitor > Dashboards with Grafana), not Azure Managed Grafana. Each dashboard is an Azure resource
(Microsoft.Dashboard/dashboards with a dashboardDefinitions child that holds this JSON), deployed by
harness/azure/grafana/dashboard.bicep. The same file can be imported by hand (New > Import).

This script is the only source: never edit dashboard.json by hand. Layout follows
harness/docs/dashboard-mockup.html:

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
  - AuditLogs and AzureActivity: Entra and control-plane events exported by harness/azure/alerts/;
  - Azure Resource Graph (alertsmanagementresources): alerts fired by the Azure alert rules (harness/azure/alerts),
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

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib"))
from harnesslib import doclinks  # noqa: E402  (every linked repo path and anchor, one map)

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
              '| extend AzureAlert = iff(route == "page", "Alert history", ""), '
              f'link_azure = iff(route == "page", "{ALERT_HISTORY_URL}", "")')

# ---------------------------------------------------------------------------------------------- links
#
# Every link is a Grafana data link on a visible column, built from a hidden column named link_*
# that the query computes from the row (repo, commit, run_id, run_url, url, advisory_id,
# pending_pr, component_id, workflow). Links open in a new tab. The data source's own "View in
# Azure Portal" link (it opens the Logs query blade) is removed from every column.
LINK_PREFIX = "link_"
GH = 'strcat("https://github.com/", repo'
# The GitHub Actions run of the row (alert rows carry run_url; every row carries repo and run_id).
# A run id that is not a number (a replayed or hand-made row) links to the workflow's runs instead.
RUN_URL = (f'case(isnotempty(run_url), run_url, isnotempty(repo) and run_id matches regex @"^[0-9]+$", '
           f'{GH}, "/actions/runs/", run_id), isnotempty(repo) and isnotempty(workflow), '
           f'{GH}, "/actions/workflows/", workflow, ".yml"), isnotempty(repo), {GH}, "/actions"), "")')
COMMIT_URL = f'iff(isnotempty(repo) and isnotempty(commit), {GH}, "/commit/", commit), "")'
REPO_URL = f'iff(isnotempty(repo), {GH}), "")'


def doc_url(key: str) -> str:
    """A repo file (and anchor) from harnesslib.doclinks, at HEAD (the default branch). Not at the
    row's commit: rows older than a file move carry commits where the new path does not exist."""
    return f'iff(isnotempty(repo), {GH}, "/blob/{doclinks.REF}/{doclinks.path(key)}"), "")'


# Each check's response card is in harness/README.md#response-cards.
CHECK_DOC = doc_url("response-cards")
ROLLOUT_DOC = doc_url("rollout-dates")
SUPPRESSIONS_FILE = doc_url("suppressions-file")
# An advisory: the row's url, else the GitHub advisory (GHSA) or the NVD entry (CVE).
ADVISORY_URL = ('case(isnotempty(url), url, advisory_id startswith "GHSA-", strcat("https://github.com/advisories/", advisory_id), '
                'advisory_id startswith "CVE-", strcat("https://nvd.nist.gov/vuln/detail/", advisory_id), "")')
WORKFLOW_URL = f'iff(isnotempty(repo) and isnotempty(workflow), {GH}, "/actions/workflows/", workflow, ".yml"), "")'
# Dependabot pull requests: one update job's (its groups are named after the job id), or all open ones.
DEPENDABOT_PRS = f'{GH}, "/pulls?q=is%3Apr+is%3Aopen+author%3Aapp%2Fdependabot")'
JOB_PRS = f'iff(isnotempty(repo), strcat({DEPENDABOT_PRS}, "+", component_id), "")'
# pending_pr reads "#51 (group), open 3 days": the pull request itself.
PENDING_PR_URL = f'iff(isnotempty(repo) and pending_pr matches regex @"#[0-9]+", {GH}, "/pull/", extract(@"#([0-9]+)", 1, pending_pr)), "")'
# A pinned component's release page: url when HX-VERSIONS sent one, else derived for actions and PyPI packages.
# Else harness/versions.yml, where the component is listed.
RELEASE_URL = ('case(isnotempty(url), url, component_type == "action", strcat("https://github.com/", component_id, "/releases"), '
               'component_type == "python-requirements", strcat("https://pypi.org/project/", tostring(split(component_id, ":")[1]), "/"), '
               + doc_url("versions-file") + ')')
AZURE_RESOURCE = "https://portal.azure.com/#@/resource"
ACTIVITY_LOG_URL = "https://portal.azure.com/#view/Microsoft_Azure_ActivityLog/ActivityLogBlade"  # VERIFY link
ENTRA_AUDIT_URL = "https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/Audit"  # VERIFY link
ALERTS_URL = "https://portal.azure.com/#view/Microsoft_Azure_Monitoring_Alerts/AlertsManagementSummaryBlade"  # VERIFY link

# ---------------------------------------------------------------------------------------------- styling

# Colours for every status word the harness and Azure write, by value (never by threshold: a
# threshold on text makes every unmapped word the base colour, green). Grafana colour names. A
# word that is not listed gets no colour.
STATUS_COLOURS = {
    # check results
    "PASS": "green", "OK": "green", "FAIL": "red", "BLOCK": "red", "LATE": "red", "CONFIG_ERROR": "red",
    "INFRA": "orange", "WARN": "yellow", "BEHIND": "blue", "NOT_CONFIGURED": "text", "NOT_TRACKED": "text",
    # alert state: harness alerts (Open, Acknowledged, Resolved) and Azure alerts (New, Acknowledged, Closed)
    "Open": "red", "New": "red", "Acknowledged": "orange", "Resolved": "green", "Closed": "green",
    # severity: harness words and Azure Sev0 (most severe) to Sev4
    "critical": "dark-red", "high": "red", "medium": "orange", "low": "blue",
    "Sev0": "red", "Sev1": "orange", "Sev2": "yellow", "Sev3": "blue", "Sev4": "text",
    # delivery and escalation outcomes
    "sent": "green", "failed": "red", "pending": "orange", "skipped": "text", "cancelled": "text",
}
# Shown text for a stored word. INFRA is stored by the harness but shown as ERROR: the check could
# not run (permission, outage, timeout, no results); never a pass.
DISPLAY = {"INFRA": "ERROR"}
STATUS_MAPPINGS = [{"type": "value", "options": {
    k: {"color": c, "index": i, **({"text": DISPLAY[k]} if k in DISPLAY else {})}
    for i, (k, c) in enumerate(STATUS_COLOURS.items())}}]
STATUS_COLUMNS = "/^(Status|State|Verdict|Freshness|Latest result|Severity|Heartbeat outcome|Outcome)$/"
LONG_TEXT = "/^(Alert|Title|What to do|Sent to|Detail|Failed gates|Note|Covers|Rule|Operation)$/"
TIME_COLUMNS = ("When", "Time", "Finished", "Last fired", "Last", "Last run", "Last success", "Latest run")


def no_source_links() -> dict:
    """Override that removes the data source's own links (they open the Logs query blade)."""
    return {"matcher": {"id": "byRegexp", "options": "/.*/"}, "properties": [{"id": "links", "value": []}]}


def data_link(column: str, link_field: str, title: str) -> dict:
    return {"matcher": {"id": "byName", "options": column}, "properties": [
        {"id": "links", "value": [{"title": title, "url": "${__data.fields." + link_field + "}", "targetBlank": True}]}]}


def table_field_config(links: dict[str, tuple[str, str]] | None = None) -> dict:
    """links: visible column -> (hidden link_* column, link title)."""
    overrides = [
        no_source_links(),
        {"matcher": {"id": "byRegexp", "options": STATUS_COLUMNS},
         "properties": [{"id": "custom.cellOptions", "value": {"type": "color-background", "mode": "basic"}},
                        {"id": "custom.width", "value": 130}]},
        {"matcher": {"id": "byRegexp", "options": LONG_TEXT},
         "properties": [{"id": "custom.cellOptions", "value": {"type": "auto", "wrapText": True}},
                        {"id": "custom.minWidth", "value": 220}]},
        {"matcher": {"id": "byRegexp", "options": f"/^{LINK_PREFIX}/"},
         "properties": [{"id": "custom.hidden", "value": True}]},
    ]
    for column, (field, title) in (links or {}).items():
        assert field.startswith(LINK_PREFIX), field
        overrides.append(data_link(column, field, title))
    return {"defaults": {"mappings": STATUS_MAPPINGS, "color": {"mode": "fixed", "fixedColor": "transparent"},
                         "custom": {"align": "auto", "filterable": True, "inspect": True, "cellOptions": {"type": "auto"}}},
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


def panel_links(links: list[tuple[str, str]] | None) -> list[dict]:
    return [{"title": t, "url": u, "targetBlank": True} for t, u in links or []]


def table(title: str, kql: str, grid: dict, description: str = "", dashboard_time: bool = True,
          links: dict[str, tuple[str, str]] | None = None, arg: bool = False,
          header_links: list[tuple[str, str]] | None = None) -> dict:
    sort = sort_column(kql)
    opts = {"showHeader": True, "cellHeight": "sm", "footer": {"show": False, "reducer": ["sum"], "countRows": False,
                                                                "enablePagination": True}}
    if sort:
        opts["sortBy"] = [{"displayName": sort, "desc": True}]
    return {"id": next(_ids), "type": "table", "title": title, "description": description, "datasource": DS,
            "gridPos": grid, "targets": [arg_target(kql) if arg else la_target(kql, dashboard_time)],
            "fieldConfig": table_field_config(links), "options": opts, "links": panel_links(header_links)}


def stat(title: str, kql: str, grid: dict, description: str, link_title: str, warn_at: int = 1, colour: str = "red",
         unit: str = "none") -> dict:
    """A tile. The query returns Value and link_value (where a click on the tile goes)."""
    return {"id": next(_ids), "type": "stat", "title": title, "description": description, "datasource": DS,
            "gridPos": grid, "targets": [la_target(kql)],
            "fieldConfig": {"defaults": {"unit": unit, "decimals": 0, "noValue": "0", "color": {"mode": "thresholds"},
                                         "thresholds": {"mode": "absolute", "steps": [
                                             {"color": "green", "value": None}, {"color": colour, "value": warn_at}]}},
                            "overrides": [no_source_links(), data_link("Value", "link_value", link_title)]},
            "options": {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "/^Value$/", "values": True, "limit": 1},
                        "colorMode": "background", "graphMode": "none", "justifyMode": "center",
                        "textMode": "value", "orientation": "auto"}}


# Series of a chart of check results: the shown name (DISPLAY applied in the query) and its colour.
OUTCOME_SERIES = [("PASS", "green"), ("FAIL", "red"), ("BLOCK", "red"), ("ERROR", "orange"), ("WARN", "yellow"),
                  ("NOT_CONFIGURED", "text")]


def series_colour(name: str, colour: str) -> dict:
    return {"matcher": {"id": "byName", "options": name},
            "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": colour}}]}


def bars(title: str, kql: str, grid: dict, description: str = "", stacked: bool = True,
         header_links: list[tuple[str, str]] | None = None, series: str | None = None) -> dict:
    """Stacked bars. series: the label column that names each series (check outcomes are coloured)."""
    return {"id": next(_ids), "type": "timeseries", "title": title, "description": description, "datasource": DS,
            "gridPos": grid, "targets": [la_target(kql, fmt="time_series")],
            "fieldConfig": {"defaults": {"custom": {"drawStyle": "bars", "fillOpacity": 80, "lineWidth": 1,
                                                    "stacking": {"mode": "normal" if stacked else "none", "group": "A"}},
                                         "color": {"mode": "palette-classic"},
                                         **({"displayName": f"${{__field.labels.{series}}}"} if series else {})},
                            "overrides": [no_source_links()] + ([series_colour(k, c) for k, c in OUTCOME_SERIES]
                                                                if series else [])},
            "options": {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
                        "tooltip": {"mode": "multi", "sort": "desc"}}, "links": panel_links(header_links)}


def text(title: str, md: str, grid: dict) -> dict:
    return {"id": next(_ids), "type": "text", "title": title, "gridPos": grid,
            "options": {"mode": "markdown", "content": md}}


def row(title: str, y: int, collapsed: bool = False) -> dict:
    return {"id": next(_ids), "type": "row", "title": title, "collapsed": collapsed, "gridPos": pos(0, y, 24, 1),
            "panels": []}


# ---------------------------------------------------------------------------------------------- tiles

# The newest row in the time range: where a tile links when its own rows do not say.
LAST_ROW = f"""let newest = {T}
{F_TIME}
| where isnotempty(repo)
{F_REPO}
| top 1 by TimeGenerated;"""

TILES = [
    stat("Open page alerts", f"""{T}
{F_TIME}
| where RecordType == "alert" and route == "page"
{F_ALL}
| summarize arg_max(TimeGenerated, state) by dedup_key
| where state == "Open"
| summarize Value = count()
| extend link_value = "{ALERTS_URL}\"""", pos(0, 0, 4, 4), "Alerts that paged the on-duty person and are still open. "
         "Click: Azure Monitor alerts.", "Azure Monitor alerts"),
    stat("Checks failing", f"""{LAST_ROW}
{T}
{F_TIME}
| where RecordType == "check"
{F_ALL}
| summarize arg_max(TimeGenerated, outcome, repo, run_id, run_url) by workflow, check_id
| where outcome in ("FAIL", "BLOCK")
| summarize Value = count(), link_value = take_any({RUN_URL})
| extend link_value = iff(isnotempty(link_value), link_value, toscalar(newest | project strcat("https://github.com/", repo, "/actions")))""",
         pos(4, 0, 4, 4), "Checks whose latest run failed (FAIL or BLOCK). Click: the run of a failing check.",
         "GitHub Actions run"),
    stat("Checks in ERROR", f"""{LAST_ROW}
{T}
{F_TIME}
| where RecordType == "check"
{F_ALL}
| summarize arg_max(TimeGenerated, outcome, repo, run_id, run_url) by workflow, check_id
| where outcome == "INFRA"
| summarize Value = count(), link_value = take_any({RUN_URL})
| extend link_value = iff(isnotempty(link_value), link_value, toscalar(newest | project strcat("https://github.com/", repo, "/actions")))""",
         pos(8, 0, 4, 4), "Checks that could not run on their latest run (ERROR, stored as INFRA: permission, outage, "
         "timeout, no results). Never a pass; fix the setup, not the code. Click: the run of such a check.", "GitHub Actions run", colour="orange"),
    stat("Warn gates due in 14 days", f"""{LAST_ROW}
{T}
{F_TIME}
| where RecordType == "warn_gate"
{F_REPO}
| summarize arg_max(TimeGenerated, flip_date) by check_id
| extend DaysLeft = datetime_diff('day', todatetime(flip_date), startofday(now()))
| where DaysLeft between (0 .. 14)
| summarize Value = count()
| extend link_value = toscalar(newest | project {ROLLOUT_DOC})""", pos(12, 0, 4, 4),
         "Gates in warn mode that flip to blocking within 14 days. Click: the rollout dates.", "Rollout dates",
         colour="yellow"),
    stat("Components behind", f"""{LAST_ROW}
{T}
{F_TIME}
| where RecordType == "version_component"
{F_REPO}
| summarize arg_max(TimeGenerated, status, days_behind) by component_id
| where status in ("BEHIND", "WARN", "FAIL") and isnotnull(days_behind)
| summarize Value = count()
| extend link_value = toscalar(newest | project {DEPENDABOT_PRS})""", pos(16, 0, 4, 4),
         "Pinned components with a newer release (HX-VERSIONS). Click: open Dependabot pull requests.",
         "Dependabot pull requests", colour="blue"),
    stat("Security update waiting", f"""{LAST_ROW}
{T}
{F_TIME}
| where RecordType == "version_component"
{F_REPO}
| summarize arg_max(TimeGenerated, status) by component_id
| where status == "FAIL"
| summarize Value = count()
| extend link_value = toscalar(newest | project {DEPENDABOT_PRS})""", pos(20, 0, 4, 4),
         "Pinned components with a security fix not yet applied. Click: open Dependabot pull requests.",
         "Dependabot pull requests"),
]

# ---------------------------------------------------------------------------------------------- overview

RUN_LINK = ("link_run", "GitHub Actions run")
ALERT_LINKS = {"Alert": ("link_alert", "Advisory or run"), "Source": ("link_doc", "Response card"),
               "When": RUN_LINK, "Azure alert": ("link_azure", "Azure alert history")}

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
    ["Azure alert"] = AzureAlert, ["What to do"] = summary, State = state, Route = route, Status = status,
    link_alert = iff(isnotempty({ADVISORY_URL}), {ADVISORY_URL}, {RUN_URL}), link_run = {RUN_URL}, link_doc = {CHECK_DOC},
    link_azure""",
          pos(0, 4, 24, 9), "Last 7 days, most urgent first. State: the State variable (default Open). Sent to: the "
          "latest delivery per channel. Pages go through Azure Monitor: see Alert history. Click Alert for the "
          "advisory or the run, Source for the response card, When for the run.",
          dashboard_time=False, links=ALERT_LINKS, header_links=[("Azure Monitor alerts", ALERTS_URL)]),
    table("Latest status per check", f"""{T}
{F_TIME}
| where RecordType == "check"
{F_ALL}
| summarize arg_max(TimeGenerated, *) by check_id, workflow
| join kind=leftouter ({T} {F_TIME} | where RecordType == "check" | summarize Runs = count(), Passes = countif(outcome == "PASS") by check_id, workflow) on check_id, workflow
{F_STATUS}
| project Check = check_id, Name = alert_title, Workflow = workflow, Status = outcome,
    ["Pass rate %"] = iff(Runs > 0, round(100.0 * Passes / Runs, 0), real(null)), Detail = reason, Mode = mode, Owner = owner,
    ["New findings"] = new_findings, Backlog = backlog_findings, ["Harness version"] = harness_version, ["Last run"] = TimeGenerated,
    link_doc = {CHECK_DOC}, link_run = {RUN_URL}, link_workflow = {WORKFLOW_URL}
| order by Status asc, Check asc""", pos(0, 13, 24, 10),
          "Disabled checks are listed as NOT_CONFIGURED. A skip never counts as a pass. Click Check for its response "
          "card, Name, Status or Last run for the run (job logs), Workflow for its run history.",
          links={"Check": ("link_doc", "Response card"), "Name": RUN_LINK, "Status": RUN_LINK, "Last run": RUN_LINK,
                 "Workflow": ("link_workflow", "Workflow runs")}),
    bars("Check results over time", f"""{T}
{F_TIME}
| where RecordType == "check"
{F_ALL}
{F_STATUS}
| extend outcome = iff(outcome == "INFRA", "ERROR", outcome)
| summarize Results = count() by bin(TimeGenerated, 1d), outcome
| order by TimeGenerated asc""", pos(0, 23, 14, 8), "Check results per status per day. ERROR is stored as INFRA.",
         series="outcome"),
    table("Heartbeat: latest run and last success per workflow", f"""{T}
{F_TIME}
| where RecordType == "check" and isnotempty(run_id)
{F_ALL}
| summarize arg_max(TimeGenerated, repo, run_url), Overall = take_anyif(overall, isnotempty(overall)) by workflow, run_id
| summarize arg_max(TimeGenerated, run_id, Overall, repo, run_url),
    LastSuccess = maxif(TimeGenerated, Overall == "PASS"), LastCompleted = maxif(TimeGenerated, Overall in ("PASS", "FAIL")) by workflow
| extend ExpectedHours = iff(workflow == "advisory-watch", 10, 26)
| extend HoursSince = round((now() - LastCompleted) / 1h, 1)
| extend Freshness = iff(isnull(LastCompleted) or HoursSince > ExpectedHours, "LATE", "OK")
| join kind=leftouter ({T} {F_TIME} | where RecordType == "delivery" and channel == "heartbeat" | summarize arg_max(TimeGenerated, outcome) by workflow) on workflow
| project Workflow = workflow, ["Latest run"] = TimeGenerated, ["Latest result"] = Overall, ["Last success"] = LastSuccess,
    ["Hours since last completed run"] = HoursSince, ["Expected every (h)"] = ExpectedHours, Freshness,
    ["Heartbeat outcome"] = outcome, link_workflow = {WORKFLOW_URL}, link_run = {RUN_URL},
    link_success = iff(isnotnull(LastSuccess), strcat({WORKFLOW_URL}, "?query=is%3Asuccess"), "")""", pos(14, 23, 10, 8),
          "Latest run: the newest run of the workflow and its overall result (ERROR is stored as INFRA). Last "
          "success: the newest run whose overall result is PASS. LATE: no completed run (PASS or FAIL) within the "
          "expected interval. Click Workflow for its run history, Latest run or Latest result for that run, Last "
          "success for its successful runs.",
          links={"Workflow": ("link_workflow", "Workflow runs"), "Latest run": RUN_LINK, "Latest result": RUN_LINK,
                 "Last success": ("link_success", "Successful runs")}),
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
    Backlog = backlog_findings, Owner = owner, link_doc = {CHECK_DOC}, link_rollout = {ROLLOUT_DOC}
| order by ["Days left"] asc""", pos(0, 0, 12, 8), "Click Gate for its response card, Flips on for the rollout dates.",
          links={"Gate": ("link_doc", "Response card"), "Flips on": ("link_rollout", "Rollout dates")}),
    table("Suppressions expiring in 14 days", f"""{T}
{F_TIME}
| where RecordType == "suppression_expiring"
{F_REPO}
| summarize arg_max(TimeGenerated, *) by suppression_id
| where todatetime(expires) >= startofday(now())
| project Id = suppression_id, Gate = check_id, Owner = owner, Expires = expires, Days = datetime_diff('day', todatetime(expires), startofday(now())),
    link_file = {SUPPRESSIONS_FILE}, link_doc = {CHECK_DOC}
| order by Days asc""", pos(12, 0, 12, 8), "An expired suppression fails its gate. Click Id for suppressions.yml.",
          links={"Id": ("link_file", "suppressions.yml"), "Gate": ("link_doc", "Response card")}),
    table("PR verdicts (pr-gate runs)", f"""{T}
{F_TIME}
| where RecordType == "check" and workflow == "pr-gate"
{F_REPO}
| summarize Finished = max(TimeGenerated), Verdict = take_anyif(overall, isnotempty(overall)),
    FailedGates = strcat_array(make_set_if(check_id, outcome in ("BLOCK", "FAIL", "INFRA")), ", "), commit = take_any(commit),
    run_url = take_anyif(run_url, isnotempty(run_url)), workflow = take_any(workflow) by run_id, repo
| order by Finished desc
| project Run = run_id, Repository = repo, Commit = substring(commit, 0, 7), Verdict, ["Failed gates"] = FailedGates, Finished,
    link_run = {RUN_URL}, link_commit = {COMMIT_URL}, link_repo = {REPO_URL}""",
          pos(0, 8, 24, 8), "The rows carry the run id and commit; the pull request number and author are not sent. "
          "Click Run or Verdict for the run, Commit for the commit.",
          links={"Run": RUN_LINK, "Verdict": RUN_LINK, "Commit": ("link_commit", "Commit"),
                 "Repository": ("link_repo", "Repository")}),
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
| summarize Matches = dcount(dedup_key), Critical = dcountif(dedup_key, severity == "critical"), High = dcountif(dedup_key, severity == "high"),
    Advisories = strcat_array(make_set(advisory_id, 5), ", "), arg_max(TimeGenerated, url, advisory_id)
    by Component = component_id
| order by Critical desc, High desc, Matches desc
| project Component, Matches, Critical, High, Advisories, link_advisory = {ADVISORY_URL}""", pos(8, 0, 16, 8),
          "Click Advisories for the newest advisory (GitHub advisory, NVD or the feed's own page).",
          links={"Advisories": ("link_advisory", "Advisory")}),
    table("Pages sent (alerts that paged the on-duty person)", f"""{T}
{F_TIME}
| where RecordType == "alert" and route == "page"
{F_ALL}
| join kind=leftouter ({DELIVERED}) on dedup_key
{WITH_AZURE}
| project Time = TimeGenerated, Source = source, Title = alert_title, State = state, ["Sent to"] = SentTo, ["Azure alert"] = AzureAlert,
    link_alert = iff(isnotempty({ADVISORY_URL}), {ADVISORY_URL}, {RUN_URL}), link_run = {RUN_URL}, link_doc = {CHECK_DOC}, link_azure
| order by Time desc""", pos(0, 8, 24, 8),
          links={"Title": ("link_alert", "Advisory or run"), "Time": RUN_LINK, "Source": ("link_doc", "Response card"),
                 "Azure alert": ("link_azure", "Azure alert history")}),
]

# ---------------------------------------------------------------------------------------------- Identity

IDENTITY = [
    text("About these alerts", "Fired by the Azure Monitor alert rules in `harness/azure/alerts/` on Entra audit logs and "
         "the Activity Log (separate from GitHub). Acknowledge a page in **Azure Monitor > Alerts** (Change state) or "
         "the Azure mobile app; the escalation Logic App pages the backup when nobody does. Alert history keeps 30 "
         "days. Delivery of an SMS or voice call to a handset is not confirmed anywhere (VERIFY).", pos(0, 0, 24, 3)),
    table("Azure identity and control-plane alerts (30 days)", f"""
alertsmanagementresources
| where type =~ "microsoft.alertsmanagement/alerts"
| extend RuleId = tostring(properties.essentials.alertRule)
| extend Rule = extract(@"(?i)/scheduledqueryrules/([^/]+)$", 1, RuleId)
| where Rule startswith "harness-" or (Rule startswith "alert-" and Rule contains "harness")
| extend Severity = tostring(properties.essentials.severity), State = tostring(properties.essentials.alertState),
    Fired = todatetime(properties.essentials.startDateTime)
| summarize Fired30d = count(), StillNew = countif(State == "New"), arg_max(Fired, State, Severity, id), RuleId = take_any(RuleId) by Rule
| project Rule, Severity, ["Fired (30 d)"] = Fired30d, ["Last fired"] = Fired, State, ["Still new"] = StillNew,
    link_rule = strcat("{AZURE_RESOURCE}", RuleId), link_alert = strcat("{AZURE_RESOURCE}", id)
| order by ["Last fired"] desc""", pos(0, 3, 24, 8), "Azure Resource Graph, subscription from the Subscription "
          "variable. State: the current state of the newest alert of the rule (New: nobody acknowledged it). Still new: "
          "alerts of the rule nobody acknowledged or closed. Click Rule for the alert rule, Last fired or State for the "
          "newest alert (acknowledge or close it there).",
          arg=True, links={"Rule": ("link_rule", "Alert rule"), "Last fired": ("link_alert", "Newest alert"),
                           "State": ("link_alert", "Newest alert")},
          header_links=[("Azure Monitor alerts", ALERTS_URL)]),
    bars("Entra changes on the alert list (AuditLogs)", """AuditLogs
| where $__timeFilter(TimeGenerated)
| where OperationName in ("Add member to role", "Add eligible member to role", "Add member to role completed (PIM activation)",
    "Add scoped member to role", "Add service principal credentials", "Update service principal credentials", "Add application",
    "Consent to application", "Add delegated permission grant", "Add app role assignment to service principal", "Add user", "Invite external user")
    or (OperationName startswith "Update application" and OperationName has "Certificates and secrets management")
| summarize Events = count() by bin(TimeGenerated, 1d), OperationName
| order by TimeGenerated asc""", pos(0, 11, 12, 8), "Needs the Entra export (setup stage B). The panel link opens "
         "the Entra audit log.", header_links=[("Entra audit log", ENTRA_AUDIT_URL)]),
    table("Control-plane changes on the alert list (AzureActivity)", f"""AzureActivity
| where $__timeFilter(TimeGenerated)
| where ActivityStatusValue in~ ("Success", "Succeeded")
| where OperationNameValue in~ ("MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/DELETE",
    "MICROSOFT.KEYVAULT/VAULTS/ACCESSPOLICIES/WRITE", "MICROSOFT.KEYVAULT/VAULTS/WRITE", "MICROSOFT.WEB/SITES/WRITE",
    "MICROSOFT.WEB/SITES/CONFIG/WRITE", "MICROSOFT.WEB/SITES/EXTENSIONS/WRITE", "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/WRITE",
    "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE", "MICROSOFT.INSIGHTS/SCHEDULEDQUERYRULES/WRITE", "MICROSOFT.INSIGHTS/ACTIONGROUPS/WRITE")
| summarize Count = count(), arg_max(TimeGenerated, _ResourceId) by Operation = OperationNameValue, Caller
| project Operation, Caller, Count, Last = TimeGenerated,
    link_resource = iff(isnotempty(_ResourceId), strcat("{AZURE_RESOURCE}", _ResourceId, "/eventlogs"), "{ACTIVITY_LOG_URL}")
| order by Last desc""", pos(12, 11, 12, 8), "Needs the Activity Log export (setup stage B). Click Operation for the "
          "Activity log of the newest resource it changed.",
          links={"Operation": ("link_resource", "Activity log of the resource")},
          header_links=[("Activity log", ACTIVITY_LOG_URL)]),
    table("Escalation steps (escalation Logic App)", f"""{T}
{F_TIME}
| where RecordType == "delivery" and channel == "escalation"
| project Time = TimeGenerated, Rule = check_id, Outcome = outcome, State = state, Alert = dedup_key,
    link_alert = iff(dedup_key startswith "/subscriptions/", strcat("{AZURE_RESOURCE}", dedup_key), "{ALERTS_URL}")
| order by Time desc""", pos(0, 19, 24, 6),
          "Only when the escalation Logic App is deployed: pending, then sent (backup paged) or cancelled. Click Alert "
          "for the Azure alert.", links={"Alert": ("link_alert", "Azure alert")}),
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
| summarize
    ["Components behind"] = countif(RecordType == "version_component" and status in ("BEHIND", "WARN", "FAIL") and isnotnull(days_behind)),
    Tracked = countif(RecordType == "version_component" and status != "NOT_TRACKED"),
    ["Security update waiting"] = countif(RecordType == "version_component" and status == "FAIL"),
    ["Update jobs ran"] = countif(RecordType == "update_job" and status in ("PASS", "WARN")),
    ["Update jobs"] = countif(RecordType == "update_job"), arg_max(TimeGenerated, repo, commit, run_id, run_url, workflow, harness_version)
| project ["Harness version"] = harness_version, ["Components behind"], Tracked, ["Security update waiting"], ["Update jobs ran"], ["Update jobs"],
    link_changelog = {doc_url("changelog")}, link_prs = iff(isnotempty(repo), {DEPENDABOT_PRS}, ""),
    link_run = {RUN_URL}""", pos(0, 3, 24, 4),
          "Click Harness version for the changelog, the counts for open Dependabot pull requests, Update jobs ran "
          "for the nightly run.",
          links={"Harness version": ("link_changelog", "Changelog"), "Components behind": ("link_prs", "Dependabot pull requests"),
                 "Security update waiting": ("link_prs", "Dependabot pull requests"), "Update jobs ran": RUN_LINK}),
    table("Update jobs (Dependabot must run every week)", f"""{T}
{F_TIME}
| where RecordType == "update_job"
{F_REPO}
| summarize arg_max(TimeGenerated, *) by component_id
| project ["Update job"] = alert_title, Covers = summary, Schedule = schedule, ["Last run"] = last_run,
    ["Open PRs"] = open_prs, ["Auto-merge"] = auto_merge, State = status, Note = reason,
    link_prs = {JOB_PRS}, link_config = {doc_url("updates-file")}
| order by ["Update job"] asc""", pos(0, 7, 24, 8),
          "Click Update job or Open PRs for its open Dependabot pull requests, Auto-merge for updates.yml.",
          links={"Update job": ("link_prs", "Open Dependabot pull requests"), "Open PRs": ("link_prs", "Open Dependabot pull requests"),
                 "Auto-merge": ("link_config", "updates.yml")}),
    table("Pinned components (everything the harness runs, from harness/versions.yml)", f"""{T}
{F_TIME}
| where RecordType == "version_component"
{F_REPO}
| summarize arg_max(TimeGenerated, *) by component_id
| where "$show" == "All" or status !in ("PASS", "BEHIND", "NOT_TRACKED")
| project Component = alert_title, Type = component_type, Pinned = pinned, Latest = latest_version, ["Days behind"] = days_behind,
    ["Updated by"] = updated_by, ["Pending PR"] = pending_pr, State = status, Note = summary,
    link_release = {RELEASE_URL}, link_pr = iff(isempty(pending_pr), "", coalesce({PENDING_PR_URL}, {DEPENDABOT_PRS})), link_inventory = {doc_url("versions-file")}
| order by State asc, Component asc""", pos(0, 15, 24, 10), "Show variable: Needs attention (default) or All. Click "
          "Component or Latest for its releases, Pending PR for the pull request, Pinned for harness/versions.yml.",
          links={"Component": ("link_release", "Releases"), "Latest": ("link_release", "Releases"),
                 "Pending PR": ("link_pr", "Pull request"), "Pinned": ("link_inventory", "harness/versions.yml")}),
]

GLOSSARY = """\
| Word | Means |
| --- | --- |
| **PASS** | The check ran and found nothing that blocks. |
| **FAIL** / **BLOCK** | The check found a problem. In the PR gate, BLOCK stops the merge. |
| **ERROR** (stored as INFRA) | The check could not run (permission, outage, timeout, no results). Never a pass: fix the setup, not the code. |
| **WARN** | A gate in warn mode: it reports but does not block yet. It blocks from its date ("Flips on"). |
| **NOT_CONFIGURED** | The check is switched off for this repo. A skipped check never counts as a pass. |
| **Open / Acknowledged / Resolved** | A harness alert: still active / someone took it / the cause is gone. Azure alerts say **New** (nobody acknowledged it yet), **Acknowledged** and **Closed**. |
| **Sev0 to Sev4** | Azure alert severity: Sev0 is the most urgent (wakes someone up), Sev4 the least. |
| **page / notify** | page: SMS and voice call to the on-duty person, any hour. notify: Teams or e-mail, working hours. |
| **New findings / Backlog** | Findings introduced by this change / findings that were already there (a backlog can be in warn mode until its date). |
| **KEV** | CISA's list of vulnerabilities attackers are known to exploit. A KEV match on something we run pages. |
| **GHSA / CVE** | Advisory ids: GitHub Advisory Database (GHSA-...) and the public vulnerability list (CVE-...). |
| **Check ids** | PR-: pull request gate. EST-: nightly estate check. GH-: GitHub settings. HX-: the harness itself. AW-: advisory watch. WF-: workflow hardening. |

Click a blue cell to open what it names: the GitHub run or commit, the advisory, the update pull request, the response card or the Azure alert. Links open in a new tab.
"""

SECTIONS = [("PR gates", GATES), ("Advisories", ADVISORIES), ("Identity (Azure alerts)", IDENTITY),
            ("Versions and updates", VERSIONS)]


def layout() -> list[dict]:
    """Rows layout: a folded glossary row, the top panels, then one open row per section."""
    glossary = row("What the words mean", 0, collapsed=True)
    glossary["panels"] = [text("Glossary", GLOSSARY, pos(0, 1, 24, 13))]
    panels = [glossary]
    for p in [*TILES, *OVERVIEW]:
        panels.append(dict(p, gridPos=dict(p["gridPos"], y=p["gridPos"]["y"] + 1)))
    y = max(p["gridPos"]["y"] + p["gridPos"]["h"] for p in panels)
    for title, items in SECTIONS:
        panels.append(row(title, y))
        y += 1
        for p in items:
            panels.append(dict(p, gridPos=dict(p["gridPos"], y=p["gridPos"]["y"] + y)))
        y = max(p["gridPos"]["y"] + p["gridPos"]["h"] for p in panels)
    return panels


# ---------------------------------------------------------------------------------------------- variables

# "All" in a multi-value variable is sent as the word all: the data source's $__contains(col, $var)
# then becomes 1 == 1 (pkg/tsdb/azuremonitor/macros/macros.go). Without it "All" is the list of
# values in the variable, which drops rows with an empty column and fails when the list is empty.
ALL = "all"


def la_var(name: str, label: str, kql: str) -> dict:
    return {"name": name, "label": label, "type": "query", "datasource": DS, "multi": True, "includeAll": True,
            "allValue": ALL,
            "refresh": 2, "sort": 1, "current": {"text": ["All"], "value": ["$__all"]}, "options": [],
            "query": {"refId": "A", "datasource": DS, "queryType": "Azure Log Analytics",
                      "azureLogAnalytics": {"query": kql, "resources": ["$workspace"], "resultFormat": "table"}}}


def custom_var(name: str, label: str, values: list[str], default: str | None, multi: bool = False,
               labels: dict | None = None) -> dict:
    labels = labels or {}
    v = {"name": name, "label": label, "type": "custom", "multi": multi,
         "query": ",".join(f"{labels[x]} : {x}" if x in labels else x for x in values),
         "includeAll": multi, **({"allValue": ALL} if multi else {}),
         "options": [{"text": labels.get(x, x), "value": x, "selected": x == default} for x in values]}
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
    custom_var("status", "Status", ["PASS", "WARN", "BLOCK", "FAIL", "INFRA", "NOT_CONFIGURED"], None, multi=True,
               labels=DISPLAY),
    custom_var("state", "State", ["Open", "Acknowledged", "Resolved", "All"], "Open"),
    custom_var("show", "Show", ["Needs attention", "All"], "Needs attention"),
]


# Layout: "rows" (classic collapsible rows) or "tabs" (Grafana dynamic dashboards, schema v2: an
# Overview tab and one tab per section). Azure Monitor dashboards with Grafana has temporarily
# disabled dynamic dashboards (the portal shows "The Dynamic Dashboard feature is temporarily
# disabled ... All tabs and rows will appear as classic rows"), so the default is rows. Switch to
# tabs here (or --layout tabs) when Azure turns them back on, then redeploy.
LAYOUT = "rows"


def build(layout_kind: str | None = None) -> dict:
    global _ids
    _ids = iter(range(1, 1000))
    panels = layout()
    for i, p in enumerate(all_panels(panels), start=1):
        p["id"] = i
    v1 = {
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
    kind = layout_kind or LAYOUT
    if kind == "rows":
        return v1
    if kind == "tabs":
        return to_v2_tabs(v1)
    raise ValueError(f"layout must be rows or tabs, not {kind!r}")


def all_panels(panels: list[dict]):
    for p in panels:
        yield p
        yield from all_panels(p.get("panels", []))


# ---------------------------------------------------------------------------------------------- schema v2 tabs

def _v2_query(t: dict) -> dict:
    spec = {k: v for k, v in t.items() if k not in ("refId", "datasource")}
    return {"kind": "PanelQuery", "spec": {"refId": t.get("refId", "A"), "hidden": False, "query": {
        "kind": "DataQuery", "group": DS_TYPE, "version": "v0", "datasource": {"name": "${ds}"}, "spec": spec}}}


def _v2_panel(p: dict) -> dict:
    options = p.get("options", {})
    return {"kind": "Panel", "spec": {
        "id": p["id"], "title": p.get("title", ""), "description": p.get("description", ""), "links": p.get("links", []),
        "data": {"kind": "QueryGroup", "spec": {"queries": [_v2_query(t) for t in p.get("targets", [])],
                                                "transformations": [], "queryOptions": {}}},
        "vizConfig": {"kind": "VizConfig", "group": p["type"], "version": "", "spec": {
            "options": options, "fieldConfig": p.get("fieldConfig", {"defaults": {}, "overrides": []})}}}}


def _v2_grid(items: list[dict], elements: dict) -> dict:
    top = min((p["gridPos"]["y"] for p in items), default=0)
    out = []
    for p in items:
        name = f"panel-{p['id']}"
        elements[name] = _v2_panel(p)
        g = p["gridPos"]
        out.append({"kind": "GridLayoutItem", "spec": {"x": g["x"], "y": g["y"] - top, "width": g["w"], "height": g["h"],
                                                       "element": {"kind": "ElementReference", "name": name}}})
    return {"kind": "GridLayout", "spec": {"items": out}}


def _v2_variable(v: dict) -> dict:
    common = {"name": v["name"], "label": v.get("label", v["name"]), "hide": "dontHide", "skipUrlSync": False,
              "current": v.get("current") or {"text": "", "value": ""}, "options": v.get("options", []),
              "multi": v.get("multi", False), "includeAll": v.get("includeAll", False),
              **({"allValue": v["allValue"]} if "allValue" in v else {})}
    if v["type"] == "datasource":
        return {"kind": "DatasourceVariable", "spec": {**common, "pluginId": v["query"], "refresh": "onDashboardLoad",
                                                       "regex": "", "allowCustomValue": False}}
    if v["type"] == "custom":
        return {"kind": "CustomVariable", "spec": {**common, "query": v["query"], "allowCustomValue": False}}
    q = dict(v["query"])
    q.pop("refId", None)
    q.pop("datasource", None)
    return {"kind": "QueryVariable", "spec": {
        **common, "refresh": "onTimeRangeChanged" if v.get("refresh") == 2 else "onDashboardLoad", "regex": "",
        "sort": "alphabeticalAsc" if v.get("sort") == 1 else "disabled", "allowCustomValue": False,
        "query": {"kind": "DataQuery", "group": DS_TYPE, "version": "v0", "datasource": {"name": "${ds}"}, "spec": q}}}


def to_v2_tabs(v1: dict) -> dict:
    """The same panels as schema v2 (the bare spec, as Azure stores it): Overview, one tab per section, glossary."""
    elements: dict = {}
    top, sections, current = [], [], None
    for p in v1["panels"]:
        if p["type"] == "row":
            if p.get("panels"):                       # the folded glossary row
                sections.append((p["title"], p["panels"]))
            else:
                current = (p["title"], [])
                sections.append(current)
        elif current is None:
            top.append(p)
        else:
            current[1].append(p)
    glossary = [s_ for s_ in sections if s_[1] and s_[1][0]["type"] == "text" and s_[1][0]["title"] == "Glossary"]
    rest = [s_ for s_ in sections if s_ not in glossary]
    tabs = [("Overview", top), *rest, *glossary]
    return {
        "title": v1["title"], "description": v1["description"], "tags": v1["tags"], "editable": True,
        "cursorSync": "Crosshair", "preload": False, "liveNow": False, "links": [], "annotations": [],
        "timeSettings": {"timezone": v1["timezone"], "from": v1["time"]["from"], "to": v1["time"]["to"],
                         "autoRefresh": "", "autoRefreshIntervals": v1["timepicker"]["refresh_intervals"],
                         "hideTimepicker": False, "fiscalYearStartMonth": 0},
        "variables": [_v2_variable(v) for v in v1["templating"]["list"]],
        "elements": elements,
        "layout": {"kind": "TabsLayout", "spec": {"tabs": [
            {"kind": "TabsLayoutTab", "spec": {"title": t, "layout": _v2_grid(items, elements)}} for t, items in tabs]}},
    }


# ---------------------------------------------------------------------------------------------- --queries

DEFAULTS = [
    (re.compile(r"\$__timeFilter\((\w+)\)"), r"\1 > ago(30d)"),
    (re.compile(r"\$__contains\(\w+, \$\w+\)"), "1 == 1"),
    (re.compile(r"\$state\b"), "Open"),
    (re.compile(r"\$show\b"), "Needs attention"),
]


def queries(dash: dict | None = None):
    """Every query: (panel title, kind 'la' or 'arg', query with the defaults filled in)."""
    dash = dash or build("rows")
    for v in dash["templating"]["list"]:
        q = v.get("query")
        if isinstance(q, dict) and q.get("azureLogAnalytics"):
            yield f"variable {v['name']}", "la", q["azureLogAnalytics"]["query"]
    for p in all_panels(dash["panels"]):
        for t in p.get("targets", []):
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
    kind = sys.argv[sys.argv.index("--layout") + 1] if "--layout" in sys.argv else LAYOUT
    out = Path(__file__).with_name("dashboard.json")
    out.write_text(json.dumps(build(kind), indent=1) + "\n", encoding="utf-8")
    print(f"wrote {out} ({out.stat().st_size} bytes)")
