#!/usr/bin/env python3
"""Generate the four harness dashboards for Azure Monitor dashboards with Grafana.

Azure Monitor dashboards with Grafana are the free Grafana dashboards built into the Azure portal
(Monitor > Dashboards with Grafana), not Azure Managed Grafana. Each dashboard is an Azure resource
(Microsoft.Dashboard/dashboards with a dashboardDefinitions child that holds the JSON). The three
GitHub dashboards are deployed by harness/azure/github/dashboards.bicep (step github-dashboards),
"Azure and Entra" by harness/azure/estate/dashboard.bicep (step estate-dashboard). The same files
can be imported by hand (New > Import).

This script is the only source: never edit the JSON files by hand. Names, titles and files come
from harness/azure/setup-questions.json "dashboards" (3.4.0, decision D1). It writes:

  action-needed.json  "Action needed" (resource <DASHBOARD_NAME>-action-needed): open pages, main
                      blocked, Dependabot alerts with KEV, due date and overdue, failed security
                      updates, security pull requests waiting, expiring suppressions; row
                      Advisories; a link to "Azure and Entra"
  health.json         "Harness health" (<DASHBOARD_NAME>-health): heartbeat per workflow and repo,
                      collectors, checks in ERROR, delivery failures, harness version per repo,
                      settings drift, tokens, gates in warn mode, the harness's own alerts; rows
                      Versions and updates, Issues (beta.4: the harness's own issues by state and
                      category, which need a person and why, age, opened and closed per week, agent
                      pull request outcomes, attempts, review rounds and spend per task, issue-only
                      items by kind), and Self-improvement (4.0.0: on or off per repo, tasks,
                      accepted and rejected, attempts, cost, limits hit, snoozed and dismissed, drills,
                      the audit steps)
  prs-actions.json    "Pull requests and Actions" (<DASHBOARD_NAME>-prs-actions): gate outcomes per
                      day, checks that block most, warnings over time, durations and estimated
                      minutes (per workflow and per gate mode), Dependabot pull requests opened and
                      merged
  azure-entra.json    "Azure and Entra" (<DASHBOARD_NAME>-azure-entra, part estate): Azure alerts
                      fired by the harness and starter rules, Entra and control-plane changes, the
                      log exports (EST-08, the newest row per log table, W-4c), VPN sign-ins
                      (HarnessSignin(), harness/azure/estate/VPN.md)

Each has header links to the other three (and the same links as text at the top). The link URLs
are markers that the Bicep templates replace with the portal URL of each dashboard.

Checks show their plain title (harness/config/checks.yml `title`) with the id in its own column;
internal checks (checks.yml `internal: true`) are on Harness health, not Action needed.

Nothing names a workspace or subscription. Variables: ds (the Azure Monitor data source), sub
(subscription) and workspace (Log Analytics workspace) are picked on the dashboard; the Bicep
template replaces the two DEFAULT_* markers below with its own subscription and workspace, and a
hand import falls back to the first subscription and workspace in the lists.

Sources, all in the same Log Analytics workspace unless noted:
  - HarnessResults_CL: rows from GitHub Actions (the notify step's azure_monitor sink, and the
    nightly collectors in harnesslib/collect.py: security_pr, workflow_run, pr_run, pr_check,
    inbox_snapshot; collect si-send: self_improve_event, self_improve_status and, from beta.4,
    self_improve_issue). Column names: alert_title (the payload's title) and latest_version, because
    Azure custom tables reserve 'title' and 'latest';
  - AuditLogs and AzureActivity: Entra and control-plane events exported by harness/azure/estate/;
  - SigninLogs, or the FortiGate Syslog/CommonSecurityLog rows, through the workspace function
    HarnessSignin() (harness/azure/estate/vpn-function.bicep; a stub with no rows until the VPN kit
    is set up);
  - Azure Resource Graph (alertsmanagementresources, resources): alerts fired by the harness's
    Azure alert rules, last 30 days, and the W-4c Activity Log alert, for "Azure and Entra".

Run after changing a panel:  python3 harness/azure/dashboards/build_dashboard.py
(needs harness/requirements.txt installed: check titles come from checks.yml through harnesslib.policy)
Check every query:           python3 harness/azure/dashboards/build_dashboard.py --queries
(prints each query with the Grafana macros and default variable values filled in, as JSON lines,
after an offline syntax check: balanced brackets and strings, known operators after each pipe, no
macro left; exit 1 on an error. kind 'la' runs with az monitor log-analytics query, kind 'arg' with
az graph query).
Check the files are current: python3 harness/azure/dashboards/build_dashboard.py --check (writes nothing)
(exit 1 when a dashboard JSON file is not what the builder writes, so a stale file is caught).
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

# Markers that dashboard.bicep replaces with the deploying subscription id and workspace resource id.
# A value that is not in a variable's list is ignored by Grafana, which then picks the first entry.
DEFAULT_SUBSCRIPTION = "harness-default-subscription"
# The Entra tenant id, for portal links (3.3.1, item 22). The Bicep template writes tenant().tenantId.
DEFAULT_TENANT = "harness-default-tenant"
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

# Azure portal links carry the tenant (a marker the Bicep template replaces) and the subscription (the
# Subscription variable, which Grafana puts into a query and a link before it runs). A link without a
# tenant opens on the signed-in user's home tenant, and without a subscription on a blade that asks
# for one; 3.3.0 had neither.
PORTAL = f"https://portal.azure.com/#@{DEFAULT_TENANT}"
AZURE_RESOURCE = f"{PORTAL}/resource"
ALERTS_URL = f"{PORTAL}/blade/Microsoft_Azure_Monitoring_Alerts/AlertsManagementSummaryBlade/subscriptionId/$sub"
ACTIVITY_LOG_URL = f"{AZURE_RESOURCE}/subscriptions/$sub/events"
ENTRA_AUDIT_URL = f"{PORTAL}/view/Microsoft_AAD_IAM/AuditLogList.ReactView"
ALERT_HISTORY_URL = ALERTS_URL

# Route "page" rows are paged by the harness-w6 rule through Azure Monitor. Its delivery is in
# Azure alert history (Azure Resource Graph), which a Log Analytics query cannot join, so the
# row links there.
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

# ---------------------------------------------------------------------------------------------- styling

# Colours for every status word the harness and Azure write, by value (never by threshold: a
# threshold on text makes every unmapped word the base colour, green). Grafana colour names. A
# word that is not listed gets no colour.
STATUS_COLOURS = {
    # check results
    "PASS": "green", "OK": "green", "FAIL": "red", "BLOCK": "red", "LATE": "red", "CONFIG_ERROR": "red",
    "ERROR": "orange", "WARN": "yellow", "BEHIND": "blue", "NOT_CONFIGURED": "text", "NOT_TRACKED": "text",
    # alert state: harness alerts (Open, Acknowledged, Resolved) and Azure alerts (New, Acknowledged, Closed)
    "Open": "red", "New": "red", "Acknowledged": "orange", "Resolved": "green", "Closed": "green",
    # severity: harness words and Azure Sev0 (most severe) to Sev4
    "critical": "dark-red", "high": "red", "medium": "orange", "low": "blue",
    "Sev0": "red", "Sev1": "orange", "Sev2": "yellow", "Sev3": "blue", "Sev4": "text",
    # delivery and escalation outcomes
    "sent": "green", "failed": "red", "pending": "orange", "skipped": "text", "cancelled": "text",
    # pull request gate runs, Dependabot pull requests and Actions runs (3.3.0)
    "MISSING": "orange", "UNKNOWN": "orange", "DRAFT": "blue", "RUNNING": "text", "NONE": "text", "CANCELLED": "text",
    "SKIPPED": "text", "NOT_RUN": "text", "OVERDUE": "red", "APPROVED": "green", "CHANGES_REQUESTED": "red",
    "REVIEW_REQUIRED": "yellow", "success": "green", "failure": "red",
    # alert rule state (W-4c, 3.4.0) and VPN sign-in results (HarnessSignin())
    "Enabled": "green", "Disabled": "red", "interrupted": "orange", "info": "text",
    # access entries (GH-ACCESS, 3.3.0): New is red (above, Azure alert state)
    "Pending": "orange", "Accepted": "green", "Baseline": "text",
    # the Gate column of the pull request gate tables (3.3.0, M28): words the queries write
    "BLOCKED": "red", "ERROR": "orange", "PASS with warnings": "yellow", "OTHER BASE": "purple",
    # 3.3.0 (review A1): a first-run record, quiet; never green, never a pass
    "BASELINE": "blue",
}
# The Issues row (beta.4): the state of an open harness issue and the outcome of an agent pull request.
# Mapped on that row's tables only (ISSUE_MAPPINGS), so the other dashboards stay as they were.
ISSUE_COLOURS = {
    "new": "text", "waiting for go-ahead": "yellow", "working": "blue", "ready for review": "purple", "stopped": "red",
    "needs a person": "orange", "merged": "green", "rejected": "red", "rolled back": "dark-red", "changes requested": "orange",
    "open": "text",
}
# Every stored word is shown as it is (3.3.0: ERROR is stored and shown). BASELINE alone has a
# text: "baseline recorded" (a first run recorded what exists; not a pass).
BASELINE_SHOWN = "baseline recorded"
STATUS_MAPPINGS = [{"type": "value", "options": {
    k: {"color": c, "index": i, **({"text": BASELINE_SHOWN} if k == "BASELINE" else {})}
    for i, (k, c) in enumerate(STATUS_COLOURS.items())}}]
ISSUE_MAPPINGS = [{"type": "value", "options": {
    **STATUS_MAPPINGS[0]["options"],
    **{k: {"color": c, "index": len(STATUS_COLOURS) + i} for i, (k, c) in enumerate(ISSUE_COLOURS.items())}}}]
STATUS_COLOURS = {**STATUS_COLOURS, **ISSUE_COLOURS}     # every word a status column shows, for the tests
STATUS_COLUMNS = "/^(Status|State|Verdict|Freshness|Latest result|Severity|Heartbeat outcome|Outcome|Overdue|Verdict on head|Review|Gate)$/"
LONG_TEXT = "/^(Advisories|Alert|Title|What to do|Sent to|Detail|Failed gates|Note|Covers|Rule|Operation|Error|Check|Source|Country|User|Address)$/"
ID_COLUMNS = "/^(Id|Component|Repository|Workflow|Advisory|Alert id|Check id)$/"   # ids and names are never cut
TIME_COLUMNS = ("When", "Time", "Finished", "Last fired", "Last", "Last run", "Last success", "Latest run", "Started")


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
        {"matcher": {"id": "byRegexp", "options": ID_COLUMNS},
         "properties": [{"id": "custom.minWidth", "value": 170}]},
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
          header_links: list[tuple[str, str]] | None = None, no_value: str | None = None) -> dict:
    """no_value: the panel's text when the query returns no row (instead of "No data")."""
    sort = sort_column(kql)
    config = table_field_config(links)
    if no_value:
        config["defaults"]["noValue"] = no_value
    opts = {"showHeader": True, "cellHeight": "sm", "footer": {"show": False, "reducer": ["sum"], "countRows": False,
                                                                "enablePagination": True}}
    if sort:
        opts["sortBy"] = [{"displayName": sort, "desc": True}]
    return {"id": next(_ids), "type": "table", "title": title, "description": description, "datasource": DS,
            "gridPos": grid, "targets": [arg_target(kql) if arg else la_target(kql, dashboard_time)],
            "fieldConfig": config, "options": opts, "links": panel_links(header_links)}


# A state tile whose source check could not give current data shows this value instead of a count
# (never a quiet 0), mapped to its error text in orange (ERROR's colour). See SOURCE_ERROR.
ERROR_VALUE = -1
NO_DATA = "no data"


def stat(title: str, kql: str, grid: dict, description: str, link_title: str, warn_at: int = 1, colour: str = "red",
         unit: str = "none", state: bool = False, error_text: str | None = None, arg: bool = False,
         no_value: str | None = None) -> dict:
    """A tile. The query returns Value and link_value (where a click on the tile goes).

    state: the tile shows a current state (what is open or blocked now), so it never depends on the
    time picker: its query must use fixed lookbacks (STATE_TIME), and the dashboard time is off.
    error_text: shown, in orange, when the query returns Value == ERROR_VALUE (its source in ERROR).
    arg: the query is Azure Resource Graph (subscription from the Subscription variable), a state.
    no_value: the grey text when the query returns no row (default: "no data" for a state tile).

    A state tile with no result at all (the query failed, the table is not there yet) says "no data" in
    grey, never a green 0 (3.3.0, M28); a count tile over the time range keeps 0."""
    mappings = [{"type": "value", "options": {str(ERROR_VALUE): {"text": error_text, "color": "orange", "index": 0}}}] if error_text else []
    state = state or arg
    empty = no_value or (NO_DATA if state else "0")
    if state or no_value:
        mappings.append({"type": "special", "options": {"match": "null", "result": {"text": empty, "color": "text", "index": 1}}})
    return {"id": next(_ids), "type": "stat", "title": title, "description": description, "datasource": DS,
            "gridPos": grid, "targets": [arg_target(kql) if arg else la_target(kql, dashboard_time=not state)],
            "fieldConfig": {"defaults": {"unit": unit, "decimals": 0, "noValue": empty, "color": {"mode": "thresholds"},
                                         "mappings": mappings,
                                         "thresholds": {"mode": "absolute", "steps": [
                                             {"color": "green", "value": None}, {"color": colour, "value": warn_at}]}},
                            "overrides": [no_source_links(), data_link("Value", "link_value", link_title)]},
            "options": {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "/^Value$/", "values": True, "limit": 1},
                        "colorMode": "background", "graphMode": "none", "justifyMode": "center",
                        "textMode": "value", "orientation": "auto"}}


# Series of a chart of check results: the stored outcome and its colour.
OUTCOME_SERIES = [("PASS", "green"), ("FAIL", "red"), ("BLOCK", "red"), ("ERROR", "orange"), ("BASELINE", "blue"), ("WARN", "yellow"),
                  ("NOT_CONFIGURED", "text")]


def series_colour(name: str, colour: str) -> dict:
    return {"matcher": {"id": "byName", "options": name},
            "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": colour}}]}


def bars(title: str, kql: str, grid: dict, description: str = "", stacked: bool = True,
         header_links: list[tuple[str, str]] | None = None, series: str | None = None,
         colours: list[tuple[str, str]] | None = None, no_value: str | None = None) -> dict:
    """Stacked bars. series: the label column that names each series, coloured by colours (default:
    check outcomes). no_value: the text shown when the query returns no row."""
    return {"id": next(_ids), "type": "timeseries", "title": title, "description": description, "datasource": DS,
            "gridPos": grid, "targets": [la_target(kql, fmt="time_series")],
            "fieldConfig": {"defaults": {"custom": {"drawStyle": "bars", "fillOpacity": 80, "lineWidth": 1,
                                                    "stacking": {"mode": "normal" if stacked else "none", "group": "A"}},
                                         "color": {"mode": "palette-classic"},
                                         **({"noValue": no_value} if no_value else {}),
                                         **({"displayName": f"${{__field.labels.{series}}}"} if series else {})},
                            "overrides": [no_source_links()] + ([series_colour(k, c) for k, c in (colours or OUTCOME_SERIES)]
                                                                if series else [])},
            "options": {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
                        "tooltip": {"mode": "multi", "sort": "desc"}}, "links": panel_links(header_links)}


def text(title: str, md: str, grid: dict) -> dict:
    return {"id": next(_ids), "type": "text", "title": title, "gridPos": grid,
            "options": {"mode": "markdown", "content": md}}


def row(title: str, y: int, collapsed: bool = False) -> dict:
    return {"id": next(_ids), "type": "row", "title": title, "collapsed": collapsed, "gridPos": pos(0, y, 24, 1),
            "panels": []}




# ---------------------------------------------------------------------------------------------- check names

# Plain check names (3.3) from harness/config/checks.yml through the policy registry: title, and
# internal for the harness's own health checks (they go on "Harness health", not "Action needed").
# The id stays in its own column ("Id").
CHECKS_YML = Path(__file__).resolve().parents[2] / "config" / "checks.yml"
# Checks the verdict adds itself (not in checks.yml).
EXTRA_NAMES = {"HX-POLICY": ("Harness settings valid", False), "HX-RESULTS": ("Result files readable and unchanged", False)}


def check_names(path: Path = CHECKS_YML) -> dict[str, tuple[str, bool]]:
    from harnesslib import policy
    reg = policy.load_registry(path)
    out: dict[str, tuple[str, bool]] = {}
    for checks in reg.workflows.values():
        for c in checks:
            if c.planned:   # 4.0.0: named on the dashboards once wired
                continue
            found = reg.find(c.id)
            if found and c.id not in out:
                out[c.id] = (found.title or found.id, bool(found.internal))
    for k, v in EXTRA_NAMES.items():
        out.setdefault(k, v)
    return out


def _kql_str(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)


NAMES = check_names()
# A let statement every query that shows a check starts with, and the lookup that adds CheckName
# (the plain title, else the id) and Internal.
CHECK_NAMES = ("let CheckNames = datatable(check_id: string, check_title: string, check_internal: bool) [\n    "
               + ",\n    ".join(f"{_kql_str(k)}, {_kql_str(t)}, {'true' if i else 'false'}" for k, (t, i) in sorted(NAMES.items()))
               + "\n];")
NAMED = ("| lookup kind=leftouter CheckNames on check_id\n"
         "| extend CheckName = iff(isempty(check_title), check_id, check_title), Internal = coalesce(check_internal, false)")

# ---------------------------------------------------------------------------------------------- dashboards

# The four dashboards (3.4.0, decision D1): key (also the link marker), uid (the default resource
# name, DASHBOARD_NAME security-harness), displayed title, output file and part, from
# harness/azure/setup-questions.json "dashboards" (one definition for setup.sh, the guide and this).
QUESTIONS = Path(__file__).resolve().parents[1] / "setup-questions.json"
DEFAULT_DASHBOARD_NAME = "security-harness"
# What each dashboard shows (the header link tooltip and the dashboard description).
ABOUT = {
    "action-needed": "What needs someone now: open pages, main blocked, overdue Dependabot alerts, advisories",
    "health": "Whether the harness itself runs: heartbeats, collectors, checks in ERROR, deliveries, versions",
    "prs-actions": "Pull request gate outcomes, Actions run durations and minutes, Dependabot pull requests",
    "azure-entra": "Azure alerts, Entra and control-plane changes, log exports and VPN sign-ins",
}


def load_dashboards(path: Path = QUESTIONS) -> dict[str, dict]:
    out = {}
    for d in json.loads(path.read_text(encoding="utf-8"))["dashboards"]:
        out[d["key"]] = {"uid": f"{DEFAULT_DASHBOARD_NAME}-{d['suffix']}", "title": d["title"],
                         "file": Path(d["file"]).name, "part": d["part"], "step": d["step"]}
    return out


DASHBOARDS = load_dashboards()
UID = DASHBOARDS["action-needed"]["uid"]
SHORT = {k: d["title"] for k, d in DASHBOARDS.items()}


def link_marker(key: str) -> str:
    """Replaced by the Bicep template with the dashboard's portal URL. A hand import keeps it: the
    link then opens the portal home page. No marker is a prefix of another (Bicep replace() matches
    substrings)."""
    return f"https://portal.azure.com/#harness-dashboard-{key}"


def header_links(key: str) -> list[dict]:
    return [{"title": SHORT[k], "type": "link", "url": link_marker(k), "targetBlank": False, "icon": "dashboard",
             "tooltip": ABOUT[k], "asDropdown": False, "includeVars": False, "keepTime": False, "tags": []}
            for k in DASHBOARDS if k != key]


def nav_panel(key: str) -> dict:
    """The same links as text at the top, in case the portal does not show dashboard links."""
    parts = [f"**{SHORT[key]}**"] + [f"[{SHORT[k]}]({link_marker(k)})" for k in DASHBOARDS if k != key]
    return {"id": 0, "type": "text", "title": "", "gridPos": pos(0, 0, 24, 2), "transparent": True,
            "options": {"mode": "markdown", "content": "Dashboards: " + " | ".join(parts)}}


# ---------------------------------------------------------------------------------------------- shared queries

# The newest row in the time range: where a tile links when its own rows do not say.
LAST_ROW = f"""let newest = {T}
{F_TIME}
| where isnotempty(repo)
{F_REPO}
| top 1 by TimeGenerated;"""

# State tiles and tables (what is open or blocked now) never depend on the time picker: "latest"
# means the latest row in a fixed lookback, not the latest inside a range that may start after it.
STATE_DAYS = 90
STATE_TIME = f"| where TimeGenerated > ago({STATE_DAYS}d)"
LAST_ROW_STATE = LAST_ROW.replace(F_TIME, STATE_TIME)

# Scheduled workflows and how often they run (3.3.0, M28; 3.4.0: five, named by what they do).
# Late workflows and the Heartbeat table start from this list for every repo that sent any row in
# STATE_DAYS, so a workflow that never sent a row, or went quiet before the time range, is LATE, not
# missing. Scope "repo": every connected repo runs it. Scope "estate": only the repo that runs the
# estate jobs (the harness repo, ESTATE_REPO), see ESTATE_REPOS.
COLLECTOR_LATE_HOURS = 26   # a collector marker older than this is missing (the nightly runs every 24)
SCHEDULED = (("repo-watch", 10, "repo"), ("repo-nightly", 26, "repo"),
             ("estate-github", 26, "estate"), ("estate-azure", 26, "estate"), ("estate-watch", 10, "estate"))
SCHEDULED_HOURS = {w: h for w, h, _ in SCHEDULED}
ESTATE_WORKFLOWS = tuple(w for w, _, scope in SCHEDULED if scope == "estate")
# A run counts as completed when its overall is PASS, FAIL or BASELINE (3.3.0 final, R3-14: the
# first GH-ACCESS night is BASELINE, a completed run, never LATE).
COMPLETED = '("PASS", "FAIL", "BASELINE")'
# Repos whose repo watch runs once a day (the harness repo itself; 3.3.0 final, R3-8): limit
# DAILY_WATCH_HOURS, as AW-HEARTBEAT (estate.CENTRAL_WATCH_MAX_HOURS). The list is a marker that
# github/dashboards.bicep replaces with its dailyWatchRepos parameter (setup.sh: DAILY_WATCH_REPOS);
# left as it is (a hand import) it matches no repo. Only repo-watch has this limit.
DAILY_WATCH_MARKER = "'harness-daily-watch-repos'"
DAILY_WATCH_HOURS = 30
DAILY_WATCH = f"dynamic([{DAILY_WATCH_MARKER}])"
WATCH_HOURS = f'iff(repo in~ ({DAILY_WATCH}), {DAILY_WATCH_HOURS}, {SCHEDULED_HOURS["repo-watch"]})'
# The repo that runs the estate jobs (3.4.0): a marker that github/dashboards.bicep replaces with its
# estateRepo parameter (setup.sh: ESTATE_REPO), plus every repo that sent a row of an estate workflow
# in STATE_DAYS (so a hand import still checks a repo that runs them). Other repos never run them,
# so they are never LATE there.
ESTATE_REPO_MARKER = "'harness-estate-repo'"
ESTATE_REPOS = f"dynamic([{ESTATE_REPO_MARKER}])"
# Expected hours of a workflow on a row (null: not scheduled, for example pr-gate).
EXPECTED_HOURS = ("case(" + ", ".join(f'workflow == "{w}", {WATCH_HOURS if w == "repo-watch" else h}' for w, h, _ in SCHEDULED)
                  + ", int(null))")
_ESTATE_LIST = ", ".join(f'"{w}"' for w in ESTATE_WORKFLOWS)
EXPECTED_LETS = f"""let expected = union {", ".join(f'(print workflow = "{w}", ExpectedHours = {h}, Scope = "{sc}")' for w, h, sc in SCHEDULED)};
let repos = {T} {STATE_TIME} | where isnotempty(repo) {F_REPO} | distinct repo;
let estateSent = toscalar({T} {STATE_TIME} | where workflow in ({_ESTATE_LIST}) | summarize make_set(tolower(repo)));
let completed = {T}
{STATE_TIME}
| where RecordType == "check" and isnotempty(run_id)
{F_REPO}
| summarize LastCompleted = maxif(TimeGenerated, overall in {COMPLETED}) by repo, workflow;
let expectedRuns = repos
| extend k = 1
| join kind=inner (expected | extend k = 1) on k
| where Scope == "repo" or repo in~ ({ESTATE_REPOS}) or set_has_element(estateSent, tolower(repo))
| project repo, workflow, ExpectedHours
| extend ExpectedHours = iff(workflow == "repo-watch", {WATCH_HOURS}, ExpectedHours)
| join kind=leftouter completed on repo, workflow
| project repo, workflow, ExpectedHours, LastCompleted
| where $__contains(workflow, $workflow);"""
EXPECTED_RUNS = f"""{EXPECTED_LETS}
expectedRuns
| extend LastCompleted = coalesce(LastCompleted, datetime(2000-01-01))"""

# Sources of the open-work tiles that a check fills (3.3.0 fix M13). A tile built on rows from the
# newest good run would read 0 once that run is older than its window (3 days) while the source
# check is in ERROR (an expired reader token, say), and show stale numbers before that. So each
# such tile first asks whether a selected repo's newest source row (any outcome, last 30 days) is
# not a good one, or its last good one is older than 3 days; if so it shows ERROR_VALUE (mapped to
# its error text, orange) and links to that repo's nightly runs, instead of a count.
def source_error(name: str, rows: str, good: str) -> str:
    """let <name> = repos whose source is in ERROR or stale. rows: the source rows; good: the
    condition for a good row."""
    return f"""let {name} = {T}
| where TimeGenerated > ago(30d)
{rows}
{F_REPO}
| summarize arg_max(TimeGenerated, outcome), LastGood = maxif(TimeGenerated, {good}) by repo
| where not({good}) or isnull(LastGood) or LastGood < ago(3d)
| project repo, link_error = {GH}, "/actions/workflows/repo-nightly.yml");"""


EST07_ERROR = source_error("est07Error", '| where RecordType == "check" and check_id == "EST-07"', 'outcome != "ERROR"')
PRS_ERROR = source_error("prsError", '| where RecordType == "inbox_snapshot" and source == "security_pr"', 'outcome == "PASS"')


def or_error(errors: list[str]) -> str:
    """The tile's last lines: Value becomes ERROR_VALUE, and the link the failing source's runs,
    when any of the named let tables has a row."""
    union = " | union ".join(errors) if len(errors) == 1 else "union " + ", ".join(errors)
    return f"""| extend link_error = toscalar({union} | project link_error | take 1)
| extend Value = iff(isnotempty(link_error), {ERROR_VALUE}, Value), link_value = iff(isnotempty(link_error), link_error, link_value)
| project Value, link_value"""

# The latest status of each check (per repo and workflow), with its plain name.
LATEST_CHECKS = f"""{T}
{F_TIME}
| where RecordType == "check"
{F_ALL}
| summarize arg_max(TimeGenerated, *) by repo, workflow, check_id
{NAMED}"""

# Open Dependabot alerts: the vuln_alert rows of the newest nightly per repo whose EST-07 ran
# (EST-07 in ERROR sends no rows, so its run is skipped, not read as "no alerts").
VULNS = f"""let nightly = {T}
| where TimeGenerated > ago(3d)
| where RecordType == "check" and check_id == "EST-07" and outcome != "ERROR"
{F_REPO}
| summarize arg_max(TimeGenerated, run_id) by repo
| project repo, run_id;
let vulns = {T}
| where TimeGenerated > ago(3d)
| where RecordType == "vuln_alert"
{F_REPO}
| join kind=inner (nightly) on repo, run_id
| summarize arg_max(TimeGenerated, *) by repo, dedup_key
| extend Overdue = isnotnull(due) and due < now(), Rank = {SEVERITY_RANK};"""

# Dependabot pull requests: the rows of the newest complete security_pr collection per repo (its
# inbox_snapshot marker says PASS). Security: a security group, or the fix of an open alert.
PRS = f"""{VULNS}
let collected = {T}
| where TimeGenerated > ago(3d)
| where RecordType == "inbox_snapshot" and source == "security_pr" and outcome == "PASS"
{F_REPO}
| summarize arg_max(TimeGenerated, run_id) by repo
| project repo, run_id;
let fixes = vulns
| where isnotnull(pr_number) and state == "Open"
| summarize Fixes = count(), WorstRank = min(Rank), Kev = max(toint(kev)), Advisories = strcat_array(make_set(ghsa, 5), ", ") by repo, pr_number;
let prs = {T}
| where TimeGenerated > ago(3d)
| where RecordType == "security_pr"
| join kind=inner (collected) on repo, run_id
| summarize arg_max(TimeGenerated, *) by repo, pr_number
| join kind=leftouter (fixes) on repo, pr_number
| extend Security = update_group matches regex @"-security(-prod|-dev)?$" or coalesce(Fixes, 0) > 0;"""

# Deduplicated runs (the nightly collects two days, so a run is sent twice).
RUNS = f"""{T}
{F_TIME}
| where RecordType == "workflow_run"
{F_ALL}
| summarize arg_max(TimeGenerated, *) by repo, run_id, attempt"""

# Gate: the archive's overall (untrusted: the run built the pull request's code) must agree with
# the "Final verdict" job's conclusion and the mode from the Actions API; if not, ERROR. OTHER BASE: a
# "Branch verdict" run (pull request into a HARNESS_GATE_BRANCHES branch), never a required pass.
PR_RUNS = f"""{T}
{F_TIME}
| where RecordType == "pr_run"
{F_REPO}
| summarize arg_max(TimeGenerated, *) by repo, run_id, attempt
| extend Gate = case(
    overall == "PASS" and (conclusion != "success" or mode != "full"), "ERROR",
    overall in ("FAIL", "DRAFT") and conclusion == "success", "ERROR",
    overall == "PASS" and warnings > 0, "PASS with warnings", overall == "PASS", "PASS", overall == "FAIL", "BLOCKED",
    overall == "DRAFT", "DRAFT", overall == "OTHER_BASE", "OTHER BASE", "ERROR")"""

PR_CHECKS = f"""{CHECK_NAMES}
{T}
{F_TIME}
| where RecordType == "pr_check"
{F_REPO}
| summarize arg_max(TimeGenerated, *) by repo, run_id, attempt, check_id
{NAMED}"""

PR_URL = f'iff(isnotempty(repo) and isnotnull(pr_number), {GH}, "/pull/", tostring(pr_number)), "")'
SETTINGS_DOC = doc_url("response-cards")

# Access drift (GH-ACCESS, 3.3.0): access_entry rows of the newest nightly per repo whose GH-ACCESS
# ran (an ERROR run sends no rows, so it is skipped, not read as "nothing open"). State: New (not
# accepted yet), Pending, Accepted, Baseline (recorded on the first run).
ACCESS = f"""let accessRun = {T}
| where TimeGenerated > ago(3d)
| where RecordType == "check" and check_id == "GH-ACCESS" and outcome != "ERROR"
{F_REPO}
| summarize arg_max(TimeGenerated, run_id) by repo
| project repo, run_id;
{T}
| where TimeGenerated > ago(3d)
| where RecordType == "access_entry"
{F_REPO}
| join kind=inner (accessRun) on repo, run_id
| summarize arg_max(TimeGenerated, *) by repo, dedup_key"""

# ---------------------------------------------------------------------------------------------- Action needed

ACTION_TILES = [
    stat("Open page alerts", f"""{T}
{STATE_TIME}
| where RecordType == "alert"
{F_ALL}
| summarize arg_max(TimeGenerated, state), paged = countif(route == "page") by dedup_key
| where paged > 0 and state == "Open"
| summarize Value = count()
| extend link_value = "{ALERTS_URL}\"""", pos(0, 0, 4, 4), "Alerts that paged the on-duty person and are still open: the "
         "newest row of the alert, whatever its route (a Resolved row is sent with route teams), is Open "
         f"(last {STATE_DAYS} days, whatever the time range). Click: Azure Monitor alerts.", "Azure Monitor alerts", state=True),
    stat("Main blocked", f"""{LAST_ROW_STATE}
{T}
{STATE_TIME}
| where RecordType == "check" and workflow == "pr-gate" and isnotempty(overall)
{F_REPO}
| summarize arg_max(TimeGenerated, overall, run_id, run_url, workflow) by repo
| where overall in ("FAIL", "ERROR", "CONFIG_ERROR")
| summarize Value = count(), link_value = take_any({RUN_URL})
| extend link_value = iff(isnotempty(link_value), link_value, toscalar(newest | project strcat("https://github.com/", repo, "/actions")))""",
         pos(4, 0, 4, 4), "Repos whose latest gate run on the main branch did not pass: deploys are held. The latest run "
         f"in the last {STATE_DAYS} days, whatever the time range. Click: that run.", "GitHub Actions run", state=True),
    stat("Overdue alerts", f"""{VULNS}
{EST07_ERROR}
{LAST_ROW_STATE}
vulns
| where state == "Open" and Overdue
| summarize Value = count()
| extend link_value = toscalar(newest | project {GH}, "/security/dependabot"))
{or_error(["est07Error"])}""", pos(8, 0, 4, 4),
         "Open Dependabot alerts past their due date (KEV 2 days, critical 7, high 30, medium 90). ERROR: the "
         "Dependabot alerts check (EST-07) of a repo is in ERROR or has not run for 3 days, so the count is not known. "
         "Click: Dependabot alerts (on ERROR: the nightly runs).", "Dependabot alerts", state=True,
         error_text="ERROR: no current data"),
    stat("Critical and high", f"""{VULNS}
{EST07_ERROR}
{LAST_ROW_STATE}
vulns
| where state == "Open" and severity in ("critical", "high")
| summarize Value = count()
| extend link_value = toscalar(newest | project {GH}, "/security/dependabot"))
{or_error(["est07Error"])}""", pos(12, 0, 4, 4),
         "Open critical and high Dependabot alerts. ERROR: EST-07 of a repo is in ERROR or has not run for 3 days. "
         "Click: Dependabot alerts (on ERROR: the nightly runs).", "Dependabot alerts", colour="orange", state=True,
         error_text="ERROR: no current data"),
    stat("PRs waiting", f"""{PRS}
{EST07_ERROR}
{PRS_ERROR}
{LAST_ROW_STATE}
prs
| where pr_status == "open" and Security and pr_state != "APPROVED"
| summarize Value = count()
| extend link_value = toscalar(newest | project {DEPENDABOT_PRS})
{or_error(["prsError", "est07Error"])}""", pos(16, 0, 4, 4),
         "Dependabot security pull requests not approved yet. ERROR: the pull request collector's latest run, or "
         "EST-07 (which says which pull requests fix an alert), is in ERROR or 3 days old. Click: open Dependabot "
         "pull requests (on ERROR: the nightly runs).", "Dependabot pull requests", colour="orange", state=True,
         error_text="ERROR: no current data"),
    stat("Suppressions due", f"""{LAST_ROW_STATE}
{T}
{STATE_TIME}
| where RecordType == "suppression_expiring"
{F_REPO}
| summarize arg_max(TimeGenerated, expires) by repo, suppression_id
| where todatetime(expires) >= startofday(now())
| summarize Value = count()
| extend link_value = toscalar(newest | project {SUPPRESSIONS_FILE})""", pos(20, 0, 4, 4),
         "Suppressions that expire within 14 days (an expired one fails its gate). Click: suppressions.yml.",
         "suppressions.yml", colour="yellow", state=True),
]

RUN_LINK = ("link_run", "GitHub Actions run")
ALERT_LINKS = {"Alert": ("link_alert", "Advisory or run"),
               "When": RUN_LINK, "Azure alert": ("link_azure", "Azure alert history")}


# Advisory items the watch tracks until a decision (3.3.0, I13): an open item stays in the alerts
# table past the 7 days of its alert row, until its advisory_item row says Resolved. One row per
# dedup_key: the alert row when there is one, with the item's state, else the item itself.
OPEN_ITEMS = f"""let items = {T}
{STATE_TIME}
| where RecordType == "advisory_item"
{F_ALL}
| summarize arg_max(TimeGenerated, *) by dedup_key;"""


def alerts_table(title: str, internal: bool, grid: dict, description: str) -> dict:
    return table(title, f"""{CHECK_NAMES}
{OPEN_ITEMS}
let alerts = {T}
| where TimeGenerated > ago(7d)
| where RecordType == "alert"
{F_ALL}
| summarize arg_max(TimeGenerated, *) by dedup_key;
alerts
| union (items | join kind=leftanti alerts on dedup_key | extend route = "teams", status = "FAIL")
| join kind=leftouter (items | project dedup_key, ItemState = state) on dedup_key
| extend state = coalesce(ItemState, state)
| where "$state" == "All" or state == "$state"
{NAMED}
| where Internal == {'true' if internal else 'false'}
| join kind=leftouter ({DELIVERED}) on dedup_key
{WITH_AZURE}
| extend Rank = iff(route == "page", -1, {SEVERITY_RANK})
| order by Rank asc, TimeGenerated desc
| project Severity = severity, When = TimeGenerated, Alert = alert_title, Check = CheckName, Id = check_id, Repository = repo,
    ["Sent to"] = SentTo, ["Azure alert"] = AzureAlert, ["What to do"] = summary, State = state, Route = route, Status = status,
    link_alert = iff(isnotempty({ADVISORY_URL}), {ADVISORY_URL}, {RUN_URL}), link_run = {RUN_URL}, link_doc = {CHECK_DOC},
    link_azure""", grid, description, dashboard_time=False,
                 links={**ALERT_LINKS, "Check": ("link_doc", "Response card")},
                 header_links=[("Azure Monitor alerts", ALERTS_URL)])


ACTION = [
    alerts_table("Open alerts (pages first)", False, pos(0, 4, 24, 9),
                 "Last 7 days, pages first, then most severe; an advisory the watch tracks stays until it is decided "
                 "(advisory-decisions.yml). State: the State variable (default Open). Sent to: the "
                 "latest delivery per channel; pages go through Azure Monitor (see Alert history). The harness's own "
                 "health alerts are on the Harness health dashboard. Click Alert for the advisory or the run, Check for "
                 "the response card, When for the run."),
    table("Main branch: what blocks the latest gate run", f"""{CHECK_NAMES}
let latestRun = {T}
{STATE_TIME}
| where RecordType == "check" and workflow == "pr-gate" and isnotempty(overall)
{F_REPO}
| summarize arg_max(TimeGenerated, run_id) by repo
| project repo, run_id;
{T}
{STATE_TIME}
| where RecordType == "check" and workflow == "pr-gate"
| join kind=inner (latestRun) on repo, run_id
| where outcome in ("BLOCK", "FAIL", "ERROR")
{NAMED}
| project Check = CheckName, Id = check_id, Repository = repo, Status = outcome, Detail = reason, Owner = owner, Finished = TimeGenerated,
    Commit = substring(commit, 0, 7), link_doc = {CHECK_DOC}, link_run = {RUN_URL}, link_commit = {COMMIT_URL}
| order by Repository asc, Check asc""", pos(0, 13, 24, 7),
          "The checks that failed in each repo's latest gate run on the main branch (deploys are held until it passes), "
          f"the harness's own checks included: a blocked main needs action whatever blocks it. The latest run in the last "
          f"{STATE_DAYS} days, whatever the time range. "
          "Click Check for its response card, Status or Finished for the run, Commit for the commit.", dashboard_time=False,
          links={"Check": ("link_doc", "Response card"), "Status": RUN_LINK, "Finished": RUN_LINK,
                 "Commit": ("link_commit", "Commit")}),
    table("Open critical and high Dependabot alerts", f"""{VULNS}
vulns
| where state == "Open" and severity in ("critical", "high")
| order by Overdue desc, kev desc, Rank asc, due asc
| project Severity = severity, KEV = iff(kev, "yes", "no"), Package = package, Ecosystem = ecosystem, Advisory = coalesce(ghsa, cve),
    Fix = fix_version, Due = due, Overdue = iff(Overdue, "OVERDUE", ""), ["Age (days)"] = age_days, ["Fix PR"] = pr_number,
    Repository = repo, link_alert = url, link_advisory = iff(isnotempty(ghsa), strcat("https://github.com/advisories/", ghsa), url),
    link_pr = {PR_URL}""", pos(0, 20, 24, 9),
          "From EST-07 in the newest nightly. Due: KEV 2 days, critical 7, high 30 (from the day Dependabot found it). "
          "Click Package for the alert, Advisory for the advisory, Fix PR for its pull request.", dashboard_time=False,
          links={"Package": ("link_alert", "Dependabot alert"), "Advisory": ("link_advisory", "Advisory"),
                 "Fix PR": ("link_pr", "Pull request")}),
    table("Failed Dependabot security updates", f"""{VULNS}
vulns
| where state == "Open" and isnotempty(update_error)
| order by Rank asc, due asc
| project Severity = severity, Package = package, Advisory = coalesce(ghsa, cve), Error = update_error, Due = due,
    Overdue = iff(Overdue, "OVERDUE", ""), Repository = repo, link_alert = url""", pos(0, 29, 12, 8),
          "Open alerts whose Dependabot security update failed: a person has to update the package. Click Package for "
          "the alert.", dashboard_time=False, links={"Package": ("link_alert", "Dependabot alert")}),
    table("Dependabot security pull requests waiting for approval", f"""{PRS}
prs
| where pr_status == "open" and Security and pr_state != "APPROVED"
| order by WorstRank asc, Kev desc, age_days desc
| project PR = pr_number, Title = alert_title, Group = update_group, Fixes = Advisories, ["Age (days)"] = age_days,
    ["Verdict on head"] = conclusion, Review = pr_state, Repository = repo, link_pr = url""", pos(12, 29, 12, 8),
          "From the nightly collector (security_pr rows). Verdict on head: the required \"Final verdict\" check on "
          "the pull request's newest commit (DRAFT for a draft run). "
          "Click PR or Title for the pull request.", dashboard_time=False,
          links={"PR": ("link_pr", "Pull request"), "Title": ("link_pr", "Pull request")}),
    table("Open access findings (GH-ACCESS)", f"""{ACCESS}
| where state in ("New", "Pending")
| extend Rank = {SEVERITY_RANK}
| order by Rank asc, TimeGenerated desc
| project Severity = severity, Entry = alert_title, Kind = component_type, State = state, ["What to do"] = summary,
    Finding = finding, Owner = owner, Expires = expires, Repository = repo, ["Last run"] = TimeGenerated,
    link_doc = {CHECK_DOC}, link_run = {RUN_URL}""", pos(0, 37, 24, 7),
          "Collaborators, deploy keys, webhooks, apps and runners that are new or still pending since the access "
          "baseline (nightly GH-ACCESS), most severe first. Accept an entry or remove the access. Click Entry for the "
          "response card, Last run for the run.", dashboard_time=False,
          links={"Entry": ("link_doc", "Response card"), "Last run": RUN_LINK}),
    table("Suppressions expiring in 14 days", f"""{CHECK_NAMES}
{T}
{STATE_TIME}
| where RecordType == "suppression_expiring"
{F_REPO}
| summarize arg_max(TimeGenerated, *) by repo, suppression_id
| where todatetime(expires) >= startofday(now())
{NAMED}
| project Id = suppression_id, Gate = CheckName, Check = check_id, Owner = owner, Expires = expires,
    Days = datetime_diff('day', todatetime(expires), startofday(now())), Repository = repo,
    link_file = {SUPPRESSIONS_FILE}, link_doc = {CHECK_DOC}
| order by Days asc""", pos(0, 44, 24, 6), "An expired suppression fails its gate. Click Id for suppressions.yml, Gate "
          "for the response card.", dashboard_time=False,
          links={"Id": ("link_file", "suppressions.yml"), "Gate": ("link_doc", "Response card")}),
]

# ---------------------------------------------------------------------------------------------- Azure alerts

# The harness's Azure alert rules: scheduled query rules (harness rows, Entra, Activity Log, VPN), the
# W-4c Activity Log alert (3.4.0, group V) and the escalation metric alerts. Old names harness-*,
# new names alert-<stem>-* (the stem holds the install name).
HARNESS_ALERTS = """alertsmanagementresources
| where type =~ "microsoft.alertsmanagement/alerts"
| extend RuleId = tostring(properties.essentials.alertRule)
| extend Rule = extract(@"(?i)/(scheduledqueryrules|activitylogalerts|metricalerts)/([^/]+)$", 2, RuleId)
| where Rule startswith "harness-" or (Rule startswith "alert-" and Rule contains "harness")
| extend Severity = tostring(properties.essentials.severity), State = tostring(properties.essentials.alertState),
    Fired = todatetime(properties.essentials.startDateTime)"""
# Parts of the harness (tag harness-part on every rule, 3.4.0): core and github are harness-owned
# (redeployed by setup and upgrade), estate is the team's Azure and Entra starter kit.
HARNESS_PARTS = ("core", "github")
ESTATE_PARTS = ("estate",)
ALERT_RULE_TYPES = ("microsoft.insights/scheduledqueryrules", "microsoft.insights/activitylogalerts",
                    "microsoft.insights/metricalerts")


def alerts_of(parts: tuple[str, ...]) -> str:
    """HARNESS_ALERTS of the rules whose harness-part tag is one of parts (the alert itself carries no
    tag: its rule, read from Resource Graph resources, does)."""
    types = ", ".join(f'"{t}"' for t in ALERT_RULE_TYPES)
    names = ", ".join(f'"{x}"' for x in parts)
    return f"""{HARNESS_ALERTS}
| extend RuleKey = tolower(RuleId)
| join kind=inner (resources
    | where type in~ ({types})
    | where tags["workload"] == "security-harness" and tostring(tags["harness-part"]) in ({names})
    | project RuleKey = tolower(id), Part = tostring(tags["harness-part"])) on RuleKey"""


def alerts_per_rule(title: str, parts: tuple[str, ...], grid: dict, what: str, no_value: str) -> dict:
    """One row per alert rule of these parts that fired in 30 days (Azure alert history)."""
    return table(title, f"""{alerts_of(parts)}
| summarize Fired30d = count(), StillNew = countif(State == "New"), arg_max(Fired, State, Severity, id), RuleId = take_any(RuleId),
    Part = take_any(Part) by Rule
| project Rule, Part, Severity, ["Fired (30 d)"] = Fired30d, ["Last fired"] = Fired, State, ["Still new"] = StillNew,
    link_rule = strcat("{AZURE_RESOURCE}", RuleId), link_alert = strcat("{AZURE_RESOURCE}", id)
| order by ["Last fired"] desc""", grid, f"Azure Resource Graph, subscription from the Subscription variable: {what} "
                 "State: the current state of the newest alert of the rule (New: nobody acknowledged it). Still new: "
                 "alerts of the rule nobody acknowledged or closed. Click Rule for the alert rule, Last fired or State "
                 "for the newest alert (acknowledge or close it there).",
                 arg=True, links={"Rule": ("link_rule", "Alert rule"), "Last fired": ("link_alert", "Newest alert"),
                                  "State": ("link_alert", "Newest alert")},
                 header_links=[("Azure Monitor alerts", ALERTS_URL)], no_value=no_value)


# ---------------------------------------------------------------------------------------------- harness changes

# The Activity Log rows of the harness's resource group: the group of the Workspace variable (the
# harness workspace lives in the harness group; Grafana puts the workspace resource id into the
# query). union isfuzzy with an empty typed leg: the query runs when AzureActivity is not in the
# workspace yet. A Microsoft.Resources/tags/write is dropped when the same operation (CorrelationId)
# also wrote the resource: it only repeats that write (its resource id is <resource>/providers/
# Microsoft.Resources/tags/default, so Resource is the resource it tagged).
ACTIVITY_NONE = "Activity Log export not set up: run harness/azure/setup.sh estate-logs"
ACTIVITY_EMPTY = ("(datatable(TimeGenerated: datetime, ActivityStatusValue: string, OperationNameValue: string, "
                  "ResourceGroup: string, _ResourceId: string, Caller: string, CorrelationId: string) [])")
TAGS_WRITE = "MICROSOFT.RESOURCES/TAGS/WRITE"
HARNESS_CHANGES = f"""let activity = union isfuzzy=true {ACTIVITY_EMPTY}, (AzureActivity | where TimeGenerated > ago({STATE_DAYS}d));
let harnessGroup = tolower(extract(@"(?i)/resourceGroups/([^/]+)", 1, "$workspace"));
let changes = activity
| where TimeGenerated > ago({STATE_DAYS}d)
| where ActivityStatusValue in~ ("Success", "Succeeded")
| where OperationNameValue endswith "/write" or OperationNameValue endswith "/delete"
| where isnotempty(_ResourceId) and tolower(ResourceGroup) == harnessGroup
| extend Resource = replace_regex(tolower(_ResourceId), @"/providers/microsoft[.]resources/tags/default$", "");
let resourceWrites = changes | where OperationNameValue !~ "{TAGS_WRITE}" | distinct Resource, CorrelationId;
let tagsAlone = changes | where OperationNameValue =~ "{TAGS_WRITE}" | join kind=leftanti resourceWrites on Resource, CorrelationId;
let kept = union (changes | where OperationNameValue !~ "{TAGS_WRITE}"), tagsAlone;
let activityRows = toscalar(activity | count);
kept"""
# A table's one row when the workspace has no Activity Log row at all (estate-logs not run).
ACTIVITY_NONE_ROW = f'| union (print Name = "{ACTIVITY_NONE}" | where activityRows == 0)'


# ---------------------------------------------------------------------------------------------- Harness health

# Columns added to HarnessResults_CL in 3.3.0 (core/results.bicep).
SCHEMA_330 = ("started_at", "opened_at", "merged_at", "pr_status", "head_branch", "billable_minutes", "row_count")

HEALTH_TILES = [
    stat("Checks in ERROR", f"""{CHECK_NAMES}
{LAST_ROW_STATE}
{LATEST_CHECKS.replace(F_TIME, STATE_TIME)}
| where outcome == "ERROR"
| summarize Value = count(), link_value = take_any({RUN_URL})
| extend link_value = iff(isnotempty(link_value), link_value, toscalar(newest | project strcat("https://github.com/", repo, "/actions")))""",
         pos(0, 0, 4, 4), "Checks that could not run on their latest run (ERROR: permission, outage, "
         "timeout, no results). Never a pass; fix the setup, not the code. Click: the run of such a check.",
         "GitHub Actions run", colour="orange", state=True),
    stat("Late workflows", f"""{LAST_ROW_STATE}
{EXPECTED_RUNS}
| where LastCompleted < now() - ExpectedHours * 1h
| summarize Value = count(), link_value = take_any({WORKFLOW_URL})""", pos(4, 0, 4, 4),
         "Scheduled workflows with no completed run (PASS, FAIL or BASELINE) within their interval (repo watch and "
         "estate watch 10 hours, 30 for a repo whose repo watch runs once a day, nightlies 26), for every repo that "
         "sent rows in 90 days; the three estate jobs only for the repo that runs them. A workflow that never sent "
         "a row, or stopped before the time range, counts too. Click: its runs.", "Workflow runs", state=True),
    stat("Collectors failing", f"""{LAST_ROW}
let expected = union (print source = "security_pr"), (print source = "workflow_run");
let repos = {T}
| where TimeGenerated > ago(3d)
| where RecordType == "check" and isnotempty(repo)
{F_REPO}
| distinct repo;
let markers = {T}
| where TimeGenerated > ago(3d)
| where RecordType == "inbox_snapshot"
| summarize arg_max(TimeGenerated, outcome, run_id) by repo, source;
repos
| extend k = 1
| join kind=inner (expected | extend k = 1) on k
| project repo, source
| join kind=leftouter markers on repo, source
| where isempty(outcome) or outcome != "PASS" or TimeGenerated < ago({COLLECTOR_LATE_HOURS}h)
| summarize Value = count(), link_value = take_any(iff(isnotempty(run_id), strcat("https://github.com/", repo, "/actions/runs/", run_id),
    strcat("https://github.com/", repo, "/actions/workflows/repo-nightly.yml")))
| extend link_value = iff(isnotempty(link_value), link_value, toscalar(newest | project strcat("https://github.com/", repo, "/actions")))""", pos(8, 0, 4, 4),
         "Nightly collectors (Dependabot pull requests, Actions runs) that could not read GitHub, or that sent no "
         f"marker row for {COLLECTOR_LATE_HOURS} hours, for every repo that sent check rows in 3 days (a collector "
         "that stopped sending counts, not only one that sent an error). Click: that run, or the nightly workflow.",
         "GitHub Actions run"),
    stat("Failed deliveries", f"""{LAST_ROW}
{T}
| where TimeGenerated > ago(7d)
| where RecordType == "delivery" and outcome == "failed"
{F_ALL}
| summarize Value = count(), link_value = take_any({RUN_URL})""", pos(12, 0, 4, 4),
         "Alerts or row batches that could not be delivered (Teams, Azure Monitor, heartbeat). A failed Azure "
         "Monitor batch and every heartbeat are counted with the next run's batch. Click: a run.",
         "GitHub Actions run"),
    stat("Tokens expiring", f"""{LAST_ROW_STATE}
{T}
{STATE_TIME}
| where RecordType == "token_expiry"
{F_REPO}
| summarize arg_max(TimeGenerated, days_left, status) by repo, alert_title
| where status != "PASS" or days_left <= 14
| summarize Value = count()
| extend link_value = toscalar(newest | project {GH}, "/settings/secrets/actions"))""", pos(16, 0, 4, 4),
         "Reader token secrets that expire within 14 days or are already refused (HX-VERSIONS). Click: the repo's "
         "Actions secrets.", "Actions secrets", colour="yellow", state=True),
    stat("Components behind", f"""{LAST_ROW_STATE}
{T}
{STATE_TIME}
| where RecordType == "version_component"
{F_REPO}
| summarize arg_max(TimeGenerated, status, days_behind) by component_id
| where status in ("BEHIND", "WARN", "FAIL") and isnotnull(days_behind)
| summarize Value = count()
| extend link_value = toscalar(newest | project {DEPENDABOT_PRS})""", pos(20, 0, 4, 4),
         "Pinned components with a newer release (HX-VERSIONS). Click: open Dependabot pull requests.",
         "Dependabot pull requests", colour="blue", state=True),
]

HEALTH = [
    table("Heartbeat: latest run and last success per workflow and repo", f"""{EXPECTED_LETS}
{T}
{STATE_TIME}
| where RecordType == "check" and isnotempty(run_id)
{F_ALL}
| summarize arg_max(TimeGenerated, run_url), Overall = take_anyif(overall, isnotempty(overall)) by repo, workflow, run_id
| summarize arg_max(TimeGenerated, run_id, Overall, run_url),
    LastSuccess = maxif(TimeGenerated, Overall == "PASS"), LastCompleted = maxif(TimeGenerated, Overall in {COMPLETED}) by repo, workflow
| extend ExpectedHours = {EXPECTED_HOURS}
| extend HoursSince = round((now() - LastCompleted) / 1h, 1)
| extend Freshness = case(isnull(ExpectedHours), "", isnull(LastCompleted) or HoursSince > ExpectedHours, "LATE", "OK")
| union (expectedRuns | where isnull(LastCompleted) | extend Freshness = "LATE")
| join kind=leftouter ({T} {STATE_TIME} | where RecordType == "delivery" and channel == "heartbeat" | summarize arg_max(TimeGenerated, outcome) by repo, workflow) on repo, workflow
| project Repository = repo, Workflow = workflow, ["Latest run"] = TimeGenerated, ["Latest result"] = Overall, ["Last success"] = LastSuccess,
    ["Hours since last completed run"] = HoursSince, ["Expected every (h)"] = ExpectedHours, Freshness,
    ["Heartbeat outcome"] = outcome, link_workflow = {WORKFLOW_URL}, link_run = {RUN_URL},
    link_success = iff(isnotnull(LastSuccess), strcat({WORKFLOW_URL}, "?query=is%3Asuccess"), "")
| order by Freshness desc, Repository asc, Workflow asc""", pos(0, 4, 24, 8),
          "Latest run: the newest run of the workflow and its overall result. LATE: no "
          "completed run (PASS, FAIL or BASELINE) within the expected interval (pr-gate runs on demand: no "
          "interval). Click "
          "Workflow for its run history, Latest run or Latest result for that run, Last success for its successful runs.",
          links={"Workflow": ("link_workflow", "Workflow runs"), "Latest run": RUN_LINK, "Latest result": RUN_LINK,
                 "Last success": ("link_success", "Successful runs")}, dashboard_time=False),
    table("Nightly collectors (rows for the dashboards)", f"""{T}
| where TimeGenerated > ago(7d)
| where RecordType == "inbox_snapshot"
{F_REPO}
| summarize arg_max(TimeGenerated, outcome, row_count, reason, run_id) by repo, source
| extend Collector = case(source == "security_pr", "Dependabot pull requests", source == "workflow_run", "Actions runs and gate archives", source)
| project Collector, Repository = repo, Status = outcome, Rows = row_count, Note = reason, Last = TimeGenerated,
    link_run = {GH}, "/actions/runs/", run_id)
| order by Status desc, Collector asc""", pos(0, 12, 20, 5),
          "One marker row per collector run: no rows from a collector that ran is not the same as a collector that did "
          "not run. Click Last for the run.", dashboard_time=False, links={"Last": RUN_LINK, "Status": RUN_LINK}),
    # getschema reads the table definition, so this works on an install whose table predates 3.3.0
    # (a panel that names a missing column fails with "Failed to resolve" instead of showing why).
    stat("Missing columns", f"""{LAST_ROW}
{T}
| getschema
| where ColumnName in ({", ".join(f'"{c}"' for c in SCHEMA_330)})
| summarize Value = {len(SCHEMA_330)} - count()
| extend link_value = toscalar(newest | project {GH}, "/blob/HEAD/harness/docs/SETUP-GUIDE.md#31-the-grafana-dashboards"))""",
         pos(20, 12, 4, 5), "Columns the collector panels need that the results table does not have yet. Not 0: "
         "redeploy the results (setup.sh, stage D) before or with the caller bump to 3.3.0; until then the pull "
         "request, Actions run and collector panels show No data or a query error. Click: the setup guide.",
         "Setup guide"),
    table("Checks in ERROR (latest run)", f"""{CHECK_NAMES}
{LATEST_CHECKS}
| where outcome == "ERROR"
| project Check = CheckName, Id = check_id, Repository = repo, Workflow = workflow, Detail = reason, ["Last run"] = TimeGenerated,
    link_doc = {CHECK_DOC}, link_run = {RUN_URL}
| order by Check asc""", pos(0, 17, 24, 6),
          "ERROR: the check could not run. Never a pass. Click Check for its response card, Last run "
          "for the run.", links={"Check": ("link_doc", "Response card"), "Last run": RUN_LINK}),
    table("Latest status per check", f"""{CHECK_NAMES}
{T}
{F_TIME}
| where RecordType == "check"
{F_ALL}
| summarize arg_max(TimeGenerated, *) by repo, check_id, workflow
| join kind=leftouter ({T} {F_TIME} | where RecordType == "check" | summarize Runs = count(), Passes = countif(outcome == "PASS") by repo, check_id, workflow) on repo, check_id, workflow
{F_STATUS}
{NAMED}
| project Check = CheckName, Id = check_id, Repository = repo, Workflow = workflow, Status = outcome,
    ["Pass rate %"] = iff(Runs > 0, round(100.0 * Passes / Runs, 0), real(null)), Detail = reason, Mode = mode, Owner = owner,
    ["New findings"] = new_findings, Backlog = backlog_findings, ["Harness version"] = harness_version, ["Last run"] = TimeGenerated,
    link_doc = {CHECK_DOC}, link_run = {RUN_URL}, link_workflow = {WORKFLOW_URL}
| order by Status asc, Check asc""", pos(0, 23, 24, 10),
          "Every check, internal ones included. Disabled checks are listed as NOT_CONFIGURED. A skip never counts as a "
          "pass. Click Check for its response card, Status or Last run for the run, Workflow for its run history.",
          links={"Check": ("link_doc", "Response card"), "Status": RUN_LINK, "Last run": RUN_LINK,
                 "Workflow": ("link_workflow", "Workflow runs")}),
    table("Delivery failures (7 days)", f"""{T}
| where TimeGenerated > ago(7d)
| where RecordType == "delivery" and outcome in ("failed", "pending")
{F_ALL}
| project Time = TimeGenerated, Channel = channel, Outcome = outcome, ["HTTP status"] = http_status, Error = error, Tries = retry_count,
    Alert = dedup_key, Repository = repo, Workflow = workflow, link_run = {RUN_URL}
| order by Time desc""", pos(0, 33, 12, 7), "Pending: retried on the next run. Failed: given up (the run's notify step "
          "is ERROR). Click Time for the run.", dashboard_time=False, links={"Time": RUN_LINK}),
    table("Harness version per repo", f"""{T}
{F_TIME}
| where RecordType == "check" and isnotempty(harness_version)
{F_ALL}
| summarize arg_max(TimeGenerated, harness_version, run_id, run_url) by repo, workflow
| project Repository = repo, Workflow = workflow, ["Harness version"] = harness_version, ["Last run"] = TimeGenerated,
    link_run = {RUN_URL}, link_changelog = {doc_url("changelog")}
| order by Repository asc, Workflow asc""", pos(12, 33, 12, 7),
          "The harness release each workflow ran last. Click Harness version for the changelog, Last run for the run.",
          links={"Harness version": ("link_changelog", "Changelog"), "Last run": RUN_LINK}),
    table("Settings drift (GH-BASELINE)", f"""{CHECK_NAMES}
{LATEST_CHECKS}
| where check_id == "GH-BASELINE"
| project Repository = repo, Status = outcome, Detail = reason, ["Last run"] = TimeGenerated, link_run = {RUN_URL}, link_doc = {CHECK_DOC}
| order by Status asc""", pos(0, 40, 12, 6),
          "Repo settings compared with baseline.toml every night. Click Status or Last run for the run, Detail for the "
          "response card.", links={"Status": RUN_LINK, "Last run": RUN_LINK, "Detail": ("link_doc", "Response card")}),
    table("Access check (GH-ACCESS): latest run", f"""{CHECK_NAMES}
{LATEST_CHECKS}
| where check_id == "GH-ACCESS"
| project Repository = repo, Status = outcome, Detail = reason, ["Last run"] = TimeGenerated, link_run = {RUN_URL}, link_doc = {CHECK_DOC}
| order by Status asc""", pos(0, 46, 24, 6),
          "Whether the nightly access check could read collaborators, deploy keys, webhooks, apps and runners (ERROR: "
          "it could not; never a pass), and baseline_recorded on its first run. Open findings are on Action needed. "
          "Click Status or Last run for the run, Detail for the response card.",
          links={"Status": RUN_LINK, "Last run": RUN_LINK, "Detail": ("link_doc", "Response card")}),
    table("Reader tokens (expiry)", f"""{T}
{F_TIME}
| where RecordType == "token_expiry"
{F_REPO}
| summarize arg_max(TimeGenerated, *) by repo, alert_title
| project Token = alert_title, Repository = repo, Expires = expires, ["Days left"] = days_left, State = status, Note = summary,
    link_secrets = {GH}, "/settings/secrets/actions")
| order by ["Days left"] asc""", pos(12, 40, 12, 6), "HX-VERSIONS reads each reader token's expiry. Click Token for the "
          "repo's Actions secrets.", links={"Token": ("link_secrets", "Actions secrets")}),
    table("Gates in warn mode (each flips to blocking on its date)", f"""{CHECK_NAMES}
{T}
{F_TIME}
| where RecordType == "warn_gate"
{F_REPO}
| summarize arg_max(TimeGenerated, *) by repo, check_id
| where todatetime(flip_date) > now()
| join kind=leftouter ({T} {F_TIME} | where RecordType == "check" | summarize arg_max(TimeGenerated, backlog_findings) by repo, check_id) on repo, check_id
{NAMED}
| project Gate = CheckName, Id = check_id, Repository = repo, Mode = mode, ["Flips on"] = flip_date,
    ["Days left"] = datetime_diff('day', todatetime(flip_date), startofday(now())),
    Backlog = backlog_findings, Owner = owner, link_doc = {CHECK_DOC}, link_rollout = {ROLLOUT_DOC}
| order by ["Days left"] asc""", pos(0, 52, 24, 7), "Click Gate for its response card, Flips on for the rollout dates.",
          links={"Gate": ("link_doc", "Response card"), "Flips on": ("link_rollout", "Rollout dates")}),
    alerts_table("Harness alerts (the harness's own checks)", True, pos(0, 59, 24, 7),
                 "Alerts from the internal checks (self-test, workflow lint, advisory watch heartbeat, versions and "
                 "updates), last 7 days. State: the State variable (default Open)."),
    # D9 (3.4.0, G2's spec): who last changed each resource of the core and GitHub parts. The exact
    # drift check is setup.sh's plan (deployment records harness-<step>-drift); this shows who touched what.
    alerts_per_rule("Harness Azure alerts (core and GitHub rules, 30 d)", HARNESS_PARTS, pos(0, 66, 24, 8),
                    "the harness-owned rules (tag harness-part core or github): W-4, W-6, missed runs (repo watch, "
                    "repo nightly, collector, estate jobs), main verdict, findings, overdue items, page not "
                    "acknowledged and the escalation and Teams run alerts. Shown here so they are visible without "
                    "the Azure and Entra part.", "No harness-owned Azure alert fired in 30 days"),
    # D9 (owner, 3.4.0): who changed what in the harness's resource group, from the Activity Log
    # (AzureActivity, exported to this workspace by estate-logs). Resource Graph has no systemData for
    # action groups, metric alerts, Logic Apps, the identity or the workspace (G6, live).
    table("Harness resources: last change", f"""{HARNESS_CHANGES}
| summarize arg_max(TimeGenerated, Caller, OperationNameValue), Changes = count() by Resource
| extend Name = extract(@"/([^/]+)$", 1, Resource), Type = extract(@"/providers/(.+)/[^/]+$", 1, Resource), _ResourceId = Resource
{ACTIVITY_NONE_ROW}
| project Name, Type, ["Changed by"] = Caller, Operation = OperationNameValue, ["Changed at"] = TimeGenerated,
    ["Changes (90 d)"] = Changes, link_resource = iff(isnotempty(_ResourceId), strcat("{AZURE_RESOURCE}", _ResourceId), "")
| order by ["Changed at"] desc""", pos(0, 74, 24, 8),
          "Every resource in the harness's resource group (the group of the Workspace variable) that was written or "
          "deleted in 90 days, from the Activity Log (AzureActivity): who changed it last and how. A change by a "
          "person, not the setup identity, is drift: the next setup.sh plan refuses it until --overwrite-drift and "
          "writes a drift report. A tags write is left out when the same operation also wrote the resource. Click "
          "Name for the resource.", dashboard_time=False, links={"Name": ("link_resource", "Resource")}),
    table("Recent changes to harness resources (30 d)", f"""{HARNESS_CHANGES}
| where TimeGenerated > ago(30d)
| extend Name = extract(@"/([^/]+)$", 1, Resource), _ResourceId = Resource
{ACTIVITY_NONE_ROW}
| project ["Changed at"] = TimeGenerated, Name, ["Changed by"] = Caller, Operation = OperationNameValue,
    link_resource = iff(isnotempty(_ResourceId), strcat("{AZURE_RESOURCE}", _ResourceId, "/events"), "")
| order by ["Changed at"] desc""", pos(0, 82, 24, 10),
          "Each successful write or delete in the harness's resource group in 30 days (Activity Log), newest first. "
          "Click Name for the Activity log of that resource.", dashboard_time=False,
          links={"Name": ("link_resource", "Activity log of the resource")}),
]

# ---------------------------------------------------------------------------------------------- Activity

# Series names and colours of the gate outcome chart.
GATE_SERIES = [("PASS", "green"), ("PASS with warnings", "yellow"), ("BLOCKED", "red"), ("ERROR", "orange"), ("DRAFT", "blue"),
               ("OTHER BASE", "purple")]

ACTIVITY_TILES = [
    stat("Gate runs", f"""{PR_RUNS}
| where event == "pull_request"
| summarize Value = count(), link_value = take_any({GH}, "/actions/workflows/pr-gate.yml?query=event%3Apull_request"))""",
         pos(0, 0, 4, 4), "pr-gate runs on pull requests in the time range. Click: those runs.", "Workflow runs",
         warn_at=1_000_000, colour="blue"),
    stat("Blocked runs %", f"""{PR_RUNS}
| where event == "pull_request" and Gate !in ("DRAFT", "OTHER BASE")
| summarize Value = round(100.0 * countif(Gate == "BLOCKED") / count(), 0), link_value = take_any({GH}, "/actions/workflows/pr-gate.yml?query=is%3Afailure"))""",
         pos(4, 0, 4, 4), "Share of full pull request gate runs that blocked. Click: failed runs.", "Failed runs",
         warn_at=30, colour="orange", unit="percent"),
    stat("Gate minutes (30d)", f"""{T}
| where TimeGenerated > ago(32d)
| where RecordType == "workflow_run" and workflow == "pr-gate"
{F_REPO}
| summarize arg_max(TimeGenerated, *) by repo, run_id, attempt
| where started_at > ago(30d)
| summarize Value = sum(billable_minutes), link_value = take_any({GH}, "/actions/workflows/pr-gate.yml"))""",
         pos(8, 0, 4, 4), "Estimated Actions minutes of the pr-gate workflow (each job rounded up to a whole minute). Above "
         "about 2,000 a month: see the gate restructure note in TODO.md.", "Workflow runs", warn_at=2000, colour="yellow"),
    stat("Draft share %", f"""{PR_RUNS}
| summarize Value = round(100.0 * sumif(billable_minutes, mode == "draft") / sum(billable_minutes), 0),
    link_value = take_any({GH}, "/actions/workflows/pr-gate.yml"))""", pos(12, 0, 4, 4),
         "Minutes of draft runs (quick checks only) out of all pull request gate minutes.", "Workflow runs",
         warn_at=1_000_000, colour="blue", unit="percent"),
    stat("Missing archives", f"""{PR_RUNS}
| where overall in ("MISSING", "UNKNOWN")
| summarize Value = count(), link_value = take_any(run_url)""", pos(16, 0, 4, 4),
         "pr-gate runs whose run archive could not be read (expired, missing or not valid): counted as ERROR, never as "
         "a pass. Click: such a run.", "GitHub Actions run", colour="orange"),
    stat("Dependabot merged", f"""{T}
{F_TIME}
| where RecordType == "security_pr" and isnotnull(merged_at)
{F_REPO}
| summarize arg_max(TimeGenerated, merged_at, repo) by repo, pr_number
| where $__timeFilter(merged_at)
| summarize Value = count(), link_value = take_any({GH}, "/pulls?q=is%3Apr+is%3Amerged+author%3Aapp%2Fdependabot"))""",
         pos(20, 0, 4, 4), "Dependabot pull requests merged in the time range. Click: merged Dependabot pull requests.",
         "Merged pull requests", warn_at=1_000_000, colour="green"),
]


def gate_bars(title: str, kql: str, grid: dict, description: str) -> dict:
    p = bars(title, kql, grid, description, series="Gate")
    p["fieldConfig"]["overrides"] = [no_source_links()] + [series_colour(k, c) for k, c in GATE_SERIES]
    return p


ACTIVITY = [
    gate_bars("Pull request gate outcomes per day", f"""{PR_RUNS}
| where event == "pull_request"
| summarize Runs = count() by TimeGenerated = bin(started_at, 1d), Gate
| order by TimeGenerated asc""", pos(0, 4, 14, 8),
              "pr-gate runs on pull requests by day started. PASS with warnings: passed, with gates in warn mode that "
              "found something. DRAFT: quick checks only, never a pass. OTHER BASE: the full gate on a pull request into "
              "a HARNESS_GATE_BRANCHES branch (Branch verdict), never the required check. ERROR: the gate could not "
              "finish, or its archive could not be read."),
    table("Checks that block most (pull requests)", f"""{PR_CHECKS}
| where outcome == "BLOCK"
| summarize Blocks = count(), Runs = dcount(run_id), PRs = dcount(pr_number), Last = max(started_at), repo = take_any(repo) by CheckName, check_id
| project Check = CheckName, Id = check_id, Blocks, ["Runs blocked"] = Runs, ["Pull requests"] = PRs, Last, link_doc = {CHECK_DOC}
| order by Blocks desc""", pos(14, 4, 10, 8), "From each pull request run's archive (pr_check rows), drafts included. "
          "Click Check for its response card.", links={"Check": ("link_doc", "Response card")}),
    bars("Warnings per check over time (pull requests)", f"""{PR_CHECKS}
| where outcome == "WARN"
| summarize Warnings = count() by TimeGenerated = bin(started_at, 1d), CheckName
| order by TimeGenerated asc""", pos(0, 12, 14, 8), "Gates in warn mode that found something, per day. They block from "
         "their date (Harness health: gates in warn mode)."),
    table("Minutes by gate mode (pull requests)", f"""{PR_RUNS}
| where event == "pull_request"
| summarize Runs = count(), Minutes = sum(billable_minutes), ["Median minutes"] = percentile(duration_s, 50) / 60.0,
    arg_max(TimeGenerated, repo, run_id, run_url, workflow) by Mode = coalesce(mode, "unknown")
| extend ["Median minutes"] = round(["Median minutes"], 1)
| order by Minutes desc
| project Mode, Runs, Minutes, ["Median minutes"], link_run = {RUN_URL}""", pos(14, 12, 10, 8),
          "draft: quick checks only (3.2.1 draft mode). full: the whole gate. branch: the whole gate on a pull "
          "request into a HARNESS_GATE_BRANCHES branch (Branch verdict). "
          "Minutes are estimated: each job rounded up to a whole minute. Click a row for the newest run of that mode.",
          links={"Mode": RUN_LINK, "Runs": RUN_LINK}),
    table("Run durations and estimated minutes per workflow", f"""{RUNS}
| summarize Runs = count(), Failed = countif(conclusion == "failure"), ["Median (min)"] = round(percentile(duration_s, 50) / 60.0, 1),
    ["95th percentile (min)"] = round(percentile(duration_s, 95) / 60.0, 1), Minutes = sum(billable_minutes),
    First = min(started_at), Last = max(started_at) by repo, workflow
| extend Days = max_of(1.0, (Last - First) / 1d)
| project Workflow = workflow, Repository = repo, Runs, Failed, ["Median (min)"], ["95th percentile (min)"], ["Estimated minutes"] = Minutes,
    ["Minutes per week"] = round(Minutes * 7.0 / Days, 0), Last, link_workflow = {WORKFLOW_URL}
| order by ["Estimated minutes"] desc""", pos(0, 20, 24, 8),
          "Every completed Actions run (workflow_run rows from the nightly collector). Estimated minutes: each job "
          "rounded up to a whole minute, as GitHub bills private repos. Click Workflow for its runs.",
          links={"Workflow": ("link_workflow", "Workflow runs")}),
    bars("Estimated minutes per day by workflow", f"""{RUNS}
| summarize Minutes = sum(billable_minutes) by TimeGenerated = bin(started_at, 1d), workflow
| order by TimeGenerated asc""", pos(0, 28, 14, 8), "Input for the gate restructure trigger in TODO.md (about 2,000 "
         "gate minutes a month)."),
    bars("Dependabot pull requests opened and merged", f"""let p = {T}
{F_TIME}
| where RecordType == "security_pr"
{F_REPO}
| summarize arg_max(TimeGenerated, opened_at, merged_at) by repo, pr_number;
union (p | where $__timeFilter(opened_at) | summarize PRs = count() by TimeGenerated = bin(opened_at, 1d), Event = "opened"),
    (p | where isnotnull(merged_at) and $__timeFilter(merged_at) | summarize PRs = count() by TimeGenerated = bin(merged_at, 1d), Event = "merged")
| order by TimeGenerated asc""", pos(14, 28, 10, 8), "From the nightly collector (security_pr rows).", stacked=False),
    table("Recent pull request gate runs", f"""{PR_RUNS}
| order by started_at desc
| take 200
| project Started = started_at, PR = pr_number, Repository = repo, Gate, Mode = mode, Warnings = warnings,
    ["Duration (min)"] = round(duration_s / 60.0, 1), ["Estimated minutes"] = billable_minutes, Event = event,
    Commit = substring(commit, 0, 7), link_run = run_url, link_pr = {PR_URL}, link_commit = {COMMIT_URL}""", pos(0, 36, 24, 8),
          "Newest first. Click Started or Gate for the run, PR for the pull request, Commit for the commit.",
          links={"Started": RUN_LINK, "Gate": RUN_LINK, "PR": ("link_pr", "Pull request"), "Commit": ("link_commit", "Commit")}),
    bars("Check results over time (main branch and nightly)", f"""{T}
{F_TIME}
| where RecordType == "check"
{F_ALL}
{F_STATUS}
| summarize Results = count() by bin(TimeGenerated, 1d), outcome
| order by TimeGenerated asc""", pos(0, 44, 14, 8), "Check results per status per day (check rows: pushes to main and "
         "scheduled workflows).", series="outcome"),
    table("Main branch gate runs (pr-gate on push)", f"""{CHECK_NAMES}
{T}
{F_TIME}
| where RecordType == "check" and workflow == "pr-gate"
{F_REPO}
{NAMED}
| summarize Finished = max(TimeGenerated), Verdict = take_anyif(overall, isnotempty(overall)),
    FailedGates = strcat_array(make_set_if(CheckName, outcome in ("BLOCK", "FAIL", "ERROR")), ", "), commit = take_any(commit),
    run_url = take_anyif(run_url, isnotempty(run_url)), workflow = take_any(workflow) by run_id, repo
| order by Finished desc
| project Run = run_id, Repository = repo, Commit = substring(commit, 0, 7), Verdict, ["Failed gates"] = FailedGates, Finished,
    link_run = {RUN_URL}, link_commit = {COMMIT_URL}, link_repo = {REPO_URL}""", pos(14, 44, 10, 8),
          "Click Run or Verdict for the run, Commit for the commit.",
          links={"Run": RUN_LINK, "Verdict": RUN_LINK, "Commit": ("link_commit", "Commit"), "Repository": ("link_repo", "Repository")}),
]


# ---------------------------------------------------------------------------------------------- Advisories

ADVISORIES = [
    table("Matches by severity", f"""{T}
{F_TIME}
| where RecordType == "alert" and isnotempty(advisory_id) and status == "FAIL" and confidence == "high"
{F_REPO}
| summarize Matches = dcount(dedup_key), arg_max(TimeGenerated, url, advisory_id) by Severity = severity
| extend Rank = case(Severity == "critical", 0, Severity == "high", 1, Severity == "medium", 2, Severity == "low", 3, 4)
| order by Rank asc
| project Severity, Matches, link_advisory = {ADVISORY_URL}""", pos(0, 0, 8, 8),
          "Click a row for the newest advisory of that severity.",
          links={"Severity": ("link_advisory", "Advisory"), "Matches": ("link_advisory", "Advisory")}),
    table("Matches by component (all severities)", f"""{T}
{F_TIME}
| where RecordType == "alert" and isnotempty(advisory_id) and status == "FAIL"
{F_REPO}
| summarize Matches = dcount(dedup_key), Critical = dcountif(dedup_key, severity == "critical"), High = dcountif(dedup_key, severity == "high"),
    Advisories = strcat_array(make_set(advisory_id, 5), ", "), arg_max(TimeGenerated, url, advisory_id)
    by Component = component_id
| order by Critical desc, High desc, Matches desc
| project Component, Matches, Critical, High, Advisories, link_advisory = {ADVISORY_URL}""", pos(8, 0, 16, 8),
          "Click a row for its newest advisory (GitHub advisory, NVD or the feed's own page).",
          links={c: ("link_advisory", "Advisory") for c in ("Component", "Matches", "Critical", "High", "Advisories")}),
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

# ---------------------------------------------------------------------------------------------- Azure and Entra

AZURE_ENTRA_LINK = (f"Azure alerts, Entra and control-plane changes, the log exports and VPN sign-ins are on the "
                    f"**[Azure and Entra]({link_marker('azure-entra')})** dashboard (the Azure and Entra part, installed "
                    "by `harness/azure/setup.sh estate-dashboard`; when that part is not installed the link has nothing to "
                    "open: run that step). "
                    "Acknowledge an Azure page in **Azure Monitor > Alerts** (Change state) or the Azure mobile app.")


def azure_alerts_new(grid: dict, parts: tuple[str, ...] | None = None) -> dict:
    """Azure alerts nobody acknowledged: every harness rule (Action needed) or the rules of parts."""
    which = "the harness's Azure alert rules" if parts is None else f"the {', '.join(parts)} rules"
    return stat("Azure alerts still new", f"""{HARNESS_ALERTS if parts is None else alerts_of(parts)}
| where State == "New"
| summarize Value = count()
| extend link_value = "{ALERTS_URL}\"""", grid,
                f"Alerts of {which} (30 days) in state New: nobody acknowledged or closed "
                "them. Azure Resource Graph, subscription from the Subscription variable. Click: Azure Monitor alerts.",
                "Azure Monitor alerts", arg=True)


AZURE_IN_ACTION = [
    text("Azure and Entra dashboard", AZURE_ENTRA_LINK, pos(0, 0, 18, 4)),
    azure_alerts_new(pos(18, 0, 6, 4)),
]

# Log tables the estate rules read, and how long each may stay silent (0: optional, no limit). The
# same 48 hours as the source-silent rules W-4b and W-4c. SigninLogs only with Entra ID P1 and
# VPN_LOG_SOURCE entra-signin.
LOG_TABLES = (("AuditLogs", "Entra audit log (Entra diagnostic setting)", 48),
              ("AzureActivity", "Activity Log (subscription export)", 48),
              ("SigninLogs", "Entra sign-in log (VPN, needs Entra ID P1)", 0))
_LOG_ROWS = ",\n    ".join(f'"{t}", "{d}", {h}' for t, d, h in LOG_TABLES)
_LOG_UNION = ",\n    ".join(f'({t} | where TimeGenerated > ago(30d) | summarize Last = max(TimeGenerated) | extend Table = "{t}")'
                            for t, _, _ in LOG_TABLES)
# union isfuzzy=true: a table that is not in the workspace (its export never set up) adds no row
# instead of failing the query. The empty typed leg always resolves, so the union runs (and has the
# columns Last and Table) even when none of the tables exists.
LOG_EMPTY = "(datatable(Last: datetime, Table: string) [])"
LOG_NEWEST = f"""let tables = datatable(Table: string, Log: string, SilentHours: int) [
    {_LOG_ROWS}
];
let newest = union isfuzzy=true
    {LOG_EMPTY},
    {_LOG_UNION};
tables
| join kind=leftouter newest on Table
| extend Hours = round((now() - Last) / 1h, 1)
| extend State = case(isnull(Last) and SilentHours == 0, "NOT_CONFIGURED", isnull(Last), "MISSING",
    SilentHours > 0 and Hours > SilentHours, "LATE", "OK")"""

# EST-08 (3.4.0, Part B): the estate-azure job checks that the Entra and Activity Log exports exist,
# send to the workspace and that rows arrived. Rows from the repo that runs the estate jobs.
EST08_NONE = "No EST-08 result yet: the estate-azure job of the harness repo checks the log exports every night"
EST08 = f"""{CHECK_NAMES}
let r = {T}
{STATE_TIME}
| where RecordType == "check" and check_id == "EST-08"
| summarize arg_max(TimeGenerated, *) by repo
{NAMED};
r
| union (print reason = "{EST08_NONE}" | where toscalar(r | count) == 0)"""

# VPN sign-ins (3.4.0, G8): every panel reads the workspace function HarnessSignin(), so the log
# source (VPN_LOG_SOURCE) can change without touching a panel. estate-dashboard deploys the
# function as a stub with no rows, so the panels run (and say so) before the VPN kit is set up.
VPN_DOC = "harness/azure/estate/VPN.md"
VPN_NONE = f"VPN kit not installed, or no VPN log rows in 30 days: see {VPN_DOC}"
VPN_ANY = "toscalar(HarnessSignin() | where TimeGenerated > ago(30d) | count)"
VPN_SIGNINS = 'HarnessSignin()\n| where $__timeFilter(TimeGenerated)\n| where Service != "heartbeat"'
# The function's columns (estate/vpn-function.bicep, G8), in order.
VPN_COLUMNS = ("TimeGenerated", "User", "SrcIp", "Country", "Result", "Reason", "Device", "IsAdmin", "Service", "Source",
               "DeviceTrust", "Ingested")
VPN_SERIES = [("success", "green"), ("failure", "red"), ("interrupted", "orange"), ("info", "text")]


def vpn_query(body: str, first: str, tail: str) -> str:
    """body: the rows (a statement on HarnessSignin()); first: the first string column, which carries
    VPN_NONE when the function has no row at all (VPN kit not installed); tail: order and project."""
    return f"""let r = {body};
r
| union (print {first} = "{VPN_NONE}" | where {VPN_ANY} == 0)
{tail}"""


AZURE_ENTRA_TILES = [
    azure_alerts_new(pos(0, 0, 6, 4), ESTATE_PARTS),
    stat("Log exports not OK (EST-08)", f"""{T}
{STATE_TIME}
| where RecordType == "check" and check_id == "EST-08"
| summarize arg_max(TimeGenerated, outcome, run_id, run_url, workflow) by repo
| summarize Value = countif(outcome !in ("PASS", "BASELINE")), link_value = take_any({RUN_URL})""", pos(6, 0, 6, 4),
         "The newest EST-08 result is not PASS: an Entra or Activity Log export is missing, sends elsewhere or "
         "sent no rows. No data: EST-08 has not run (the estate-azure job of the harness repo). Click: the run.",
         "GitHub Actions run", state=True),
    stat("Log tables silent", f"""{LOG_NEWEST}
| summarize Value = countif(State in ("LATE", "MISSING"))
| extend link_value = "{ACTIVITY_LOG_URL}\"""", pos(12, 0, 6, 4),
         "AuditLogs or AzureActivity with no row for 48 hours, or not in the workspace: the Entra and "
         "control-plane rules see nothing. Details in Log exports. Click: the Activity log.", "Activity log",
         colour="orange", state=True),
    stat("VPN sign-in failures", f"""{VPN_SIGNINS}
| summarize Value = countif(Result == "failure"), Rows = count()
| where Rows > 0
| project Value, link_value = "{ALERTS_URL}\"""", pos(18, 0, 6, 4),
         f"Failed VPN sign-ins in the time range (HarnessSignin()). No VPN data: {VPN_NONE}. Click: Azure Monitor "
         "alerts (the V rules).", "Azure Monitor alerts", colour="yellow", no_value="no VPN data"),
]

AZURE_ENTRA = [
    text("About this dashboard", "The Azure and Entra part of the harness (team-owned starter kit in "
         "`harness/azure/estate/`): alerts fired by the Azure Monitor alert rules on Entra audit logs, the Activity "
         "Log and VPN sign-ins, plus the harness's own Azure alerts. Acknowledge a page in **Azure Monitor > Alerts** "
         "(Change state) or the Azure mobile app; the escalation Logic App pages the backup when nobody does. Alert "
         "history keeps 30 days. Delivery of an SMS or voice call to a handset is not confirmed anywhere.",
         pos(0, 1, 24, 3)),
]

AZURE_ALERTS = [
    alerts_per_rule("Azure alerts per rule (30 days)", ESTATE_PARTS, pos(0, 0, 24, 8),
                    "the Azure and Entra rules (tag harness-part estate: Entra, Activity Log, W-4c, VPN and your own "
                    "rules tagged estate). The harness's own rules (W-4, missed runs, paging health) are on Harness "
                    "health.", "No Azure and Entra alert fired in 30 days"),
    table("Escalation steps (escalation Logic App)", f"""{T}
{F_TIME}
| where RecordType == "delivery" and channel == "escalation"
| project Time = TimeGenerated, Rule = check_id, Outcome = outcome, State = state, Alert = dedup_key,
    link_alert = iff(dedup_key startswith "/subscriptions/", strcat("{AZURE_RESOURCE}", dedup_key), "{ALERTS_URL}")
| order by Time desc""", pos(0, 8, 24, 6),
          "Only when the escalation Logic App is deployed: pending, then sent (backup paged) or cancelled. Click Alert "
          "for the Azure alert.", links={"Alert": ("link_alert", "Azure alert")}),
]

ENTRA_CONTROL = [
    bars("Entra changes on the alert list (AuditLogs)", """AuditLogs
| where $__timeFilter(TimeGenerated)
| where OperationName in ("Add member to role", "Add eligible member to role", "Add member to role completed (PIM activation)",
    "Add scoped member to role", "Add service principal credentials", "Update service principal credentials", "Add application",
    "Consent to application", "Add delegated permission grant", "Add app role assignment to service principal", "Add user", "Invite external user")
    or (OperationName startswith "Update application" and OperationName has "Certificates and secrets management")
| summarize Events = count() by bin(TimeGenerated, 1d), OperationName
| order by TimeGenerated asc""", pos(0, 0, 12, 8), "Needs the Entra export (setup.sh estate-logs). The panel link "
         "opens the Entra audit log.", header_links=[("Entra audit log", ENTRA_AUDIT_URL)]),
    table("Control-plane changes (AzureActivity)", f"""AzureActivity
| where $__timeFilter(TimeGenerated)
| where ActivityStatusValue in~ ("Success", "Succeeded")
| where OperationNameValue in~ ("MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/DELETE",
    "MICROSOFT.KEYVAULT/VAULTS/ACCESSPOLICIES/WRITE", "MICROSOFT.KEYVAULT/VAULTS/WRITE", "MICROSOFT.WEB/SITES/WRITE",
    "MICROSOFT.WEB/SITES/CONFIG/WRITE", "MICROSOFT.WEB/SITES/EXTENSIONS/WRITE", "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/WRITE",
    "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE", "MICROSOFT.INSIGHTS/SCHEDULEDQUERYRULES/WRITE", "MICROSOFT.INSIGHTS/ACTIONGROUPS/WRITE")
| summarize Count = count(), arg_max(TimeGenerated, _ResourceId) by Operation = OperationNameValue, Caller
| project Operation, Caller, Count, Last = TimeGenerated,
    link_resource = iff(isnotempty(_ResourceId), strcat("{AZURE_RESOURCE}", _ResourceId, "/events"), "{ACTIVITY_LOG_URL}")
| order by Last desc""", pos(12, 0, 12, 8), "Needs the Activity Log export (setup.sh estate-logs). Click Operation for "
          "the Activity log of the newest resource it changed.",
          links={"Operation": ("link_resource", "Activity log of the resource")},
          header_links=[("Activity log", ACTIVITY_LOG_URL)]),
]

LOG_EXPORTS = [
    table("Log export check (EST-08)", f"""{EST08}
| project Check = CheckName, Repository = repo, Status = outcome, Detail = reason, ["Last run"] = TimeGenerated,
    link_run = {RUN_URL}, link_doc = {CHECK_DOC}""", pos(0, 0, 12, 6),
          "EST-08, every night in the estate-azure job of the harness repo: the Entra and Activity Log exports exist, "
          "send to this workspace, and rows arrived (Entra 7 days, Activity Log 3 days). A missing read right "
          "(Entra diagnostic settings need a role at /providers/Microsoft.aadiam) is NOT_CONFIGURED with the fix, "
          "never a pass. Click Status or Last run for the run, Check for the response card.",
          dashboard_time=False, links={"Status": RUN_LINK, "Last run": RUN_LINK, "Check": ("link_doc", "Response card")}),
    table("Log tables: newest row", f"""{LOG_NEWEST}
| project Log, Table, State, Last, ["Hours since"] = Hours, ["Silent after (h)"] = iff(SilentHours > 0, SilentHours, int(null)),
    link_log = case(Table == "AzureActivity", "{ACTIVITY_LOG_URL}", Table == "AuditLogs", "{ENTRA_AUDIT_URL}", "")""",
          pos(12, 0, 12, 6),
          "The newest row of each log table the Azure and Entra rules read, last 30 days, straight from the workspace "
          "(works before EST-08 runs). MISSING: no row, or the table is not in the workspace (export not set up). "
          "LATE: silent for longer than its rule allows. NOT_CONFIGURED: optional, only for the VPN kit with "
          "Entra sign-ins. Click Log for the log in the portal.",
          dashboard_time=False, links={"Log": ("link_log", "Log in the portal")}),
    table("W-4c: Activity Log export watch", f"""resources
| where type =~ "microsoft.insights/activitylogalerts" and name contains "-w4c-"
| extend Watches = extract(@"(?i)diagnosticSettings/([A-Za-z0-9._()-]+)", 1, tostring(properties.condition))
| project Rule = name, State = iff(tobool(properties.enabled), "Enabled", "Disabled"), Watches,
    ["Resource group"] = resourceGroup, link_rule = strcat("{AZURE_RESOURCE}", id)
| order by Rule asc""", pos(0, 6, 24, 6),
          "W-4c (Activity Log alert, subscription scope): fires when the named subscription export is changed or "
          "deleted. Created by setup.sh estate-alerts. Watches: the export it watches. Its firings are in Azure alerts "
          "per rule. Empty: W-4c is not set up (no Activity Log export, or estate-alerts not run). Click Rule for the "
          "alert rule.", arg=True, links={"Rule": ("link_rule", "Alert rule")},
          no_value="W-4c not set up: run harness/azure/setup.sh estate-alerts"),
]

VPN = [
    bars("VPN sign-ins per day by result", f"""{VPN_SIGNINS}
| summarize SignIns = count() by bin(TimeGenerated, 1d), Result
| order by TimeGenerated asc""", pos(0, 0, 12, 8),
         "HarnessSignin(): VPN sign-ins (or every Entra sign-in when no VPN app is named). interrupted: Entra asked "
         "for another step (MFA), not a failure.", series="Result", colours=VPN_SERIES, no_value=VPN_NONE),
    table("VPN log source: newest row", vpn_query("""HarnessSignin()
| where TimeGenerated > ago(30d)
| summarize Last = max(TimeGenerated), Rows = count() by Source""", "Source", """| extend Hours = round((now() - Last) / 1h, 1)
| project Source, Last, ["Hours since"] = Hours, Rows"""), pos(12, 0, 12, 8),
          "Every row the function returns, heartbeats included (FortiGate forwarder: a performance event every 5 "
          "minutes). V-0 fires when the source is silent (2 hours forwarder, 48 hours Entra). VPN_LOG_SOURCE is "
          f"switched by running setup.sh estate-vpn again ({VPN_DOC}).", dashboard_time=False),
    table("VPN sign-ins by country", vpn_query(f"""{VPN_SIGNINS}
| where Result == "success"
| summarize SignIns = count() by Country""", "Country", """| order by SignIns desc
| project Country, ["Sign-ins"] = SignIns"""), pos(0, 8, 8, 8),
          "Successful sign-ins per country (a country name, empty for a private address). V-1 fires outside "
          "VPN_ALLOWED_COUNTRIES."),
    table("Top failing VPN users", vpn_query(f"""{VPN_SIGNINS}
| where Result == "failure"
| summarize Failures = count() by User
| top 10 by Failures""", "User", """| order by Failures desc
| project User, Failures"""), pos(8, 8, 8, 8), "The 10 users with most failed sign-ins (V-3: repeated failures)."),
    table("Top failing VPN addresses", vpn_query(f"""{VPN_SIGNINS}
| where Result == "failure"
| summarize Failures = count(), Users = dcount(User) by SrcIp, Country
| top 10 by Failures""", "SrcIp", """| order by Failures desc
| project Address = SrcIp, Country, Failures, Users"""), pos(16, 8, 8, 8),
          "The 10 addresses with most failed sign-ins, and how many users they tried (V-3: one address, many users)."),
    table("Firewall administrator logins", vpn_query("""HarnessSignin()
| where $__timeFilter(TimeGenerated)
| where Service == "firewall-admin"
| project TimeGenerated, User, SrcIp, Country, Result
| order by TimeGenerated desc
| take 50""", "User", """| project User, Address = SrcIp, Country, Result, When = TimeGenerated"""), pos(0, 16, 24, 8),
          "FortiGate administrator logins (forwarder source only), newest 50. V-6b pages one from outside the allowed "
          "countries."),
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

# 4.0.0 (group Z1): self-improvement on Harness health, from the rows of harnesslib/collect.py SI_COLUMNS
# (self_improve_status per repo per night, self_improve_event per step) and the scheduled drills workflow's
# notify rows (source drill, check_id DRILL-<id>, component_id the drilled test repo).
# The status row's switch is stored as switch_state. SI_LABEL is selfimprove.names.LABEL_TASK (a test
# keeps them equal); SI_CAPS the reasons that are a limit (the same lists as SI-3 in github/alerts.bicep).
SI_LABEL = "harness-si"
SI_CAP_STOPS = ("limit_attempts", "limit_budget", "limit_minutes", "limit_wall_time", "limit_review_rounds", "spend_day",
                "spend_month")
SI_CAP_WAITS = ("auto_starts_per_day", "auto_starts_per_week", "open_agent_prs", "spend_usd_per_day", "spend_usd_per_month")
SI_CAPS = "(" + ", ".join(f'"{r}"' for r in SI_CAP_STOPS + SI_CAP_WAITS) + ")"
ISSUE_URL = f'iff(isnotempty(repo) and isnotnull(issue_number), {GH}, "/issues/", tostring(issue_number)), "")'
SI_ISSUES_URL = f'{GH}, "/issues?q=is%3Aissue+label%3A{SI_LABEL}")'
SI_EVENTS = f"""{T}
{F_TIME}
| where RecordType == "self_improve_event"
{F_REPO}"""

SELF_IMPROVE = [
    text("About self-improvement", "From the self-improve workflow (4.0.0): one status row per repo per night, sent when the "
         "switch is off too, one row per step of a task, and one per scheduled drill. Off by default: a repo turns it on "
         "with `setup.sh self-improve on`. A person always reviews and merges; the alert rules SI-1 to SI-5 e-mail the "
         "harness owner.", pos(0, 0, 24, 2)),
    table("Self-improvement per repo: on or off, tasks and limits", f"""{T}
{STATE_TIME}
| where RecordType == "self_improve_status"
{F_REPO}
| summarize arg_max(TimeGenerated, *) by repo
| project Repository = repo, Switch = switch_state, Why = switch_reason, Provider = provider, Engine = code_engine,
    Start = start_policy, ["Open tasks"] = open_tasks, Waiting = waiting, Working = working, ["Needs a person"] = needs_human,
    Snoozed = snoozed, Dismissed = dismissed, ["Stops (7 days)"] = stops_7d, ["Starts today"] = auto_starts_today,
    ["Agent PRs open"] = open_agent_prs, ["Spend today (USD)"] = spend_day_usd, ["Spend this month (USD)"] = spend_month_usd,
    ["Last run"] = last_run, Reported = TimeGenerated, link_issues = {SI_ISSUES_URL}, link_run = {RUN_URL}
| order by Repository asc""", pos(0, 2, 24, 6),
          "The newest nightly status row per repo (90 days). Switch: on only when the repo variable and the settings "
          "both say on (Why says which is off). Snoozed and Dismissed: suggestions a person put aside (Addendum A1). "
          "Starts today, Agent PRs open and Spend are the global limits' counters. Click Repository or Open tasks for the "
          "task issues, Reported for the run that sent the row.", dashboard_time=False,
          links={"Repository": ("link_issues", "Task issues"), "Open tasks": ("link_issues", "Task issues"),
                 "Reported": RUN_LINK}),
    table("Tasks per category: accepted and rejected, attempts, time, cost", f"""{SI_EVENTS}
| where isnotempty(category)
| summarize Opened = countif(stage == "issue" and reason == "opened"), Started = countif(stage == "start"),
    Merged = countif(stage == "outcome" and outcome == "merged"), Rejected = countif(stage == "outcome" and outcome == "rejected"),
    Stops = countif(stage == "stop"), Attempts = max(attempt), Spend = sum(spend_usd), Minutes = sum(minutes),
    StartAt = minif(TimeGenerated, stage == "start"), ReadyAt = minif(TimeGenerated, stage == "ready"),
    MergedAt = minif(TimeGenerated, stage == "outcome" and outcome == "merged") by category, repo, issue_number
| extend ToGreen = datetime_diff("minute", ReadyAt, StartAt) / 60.0, ToMerge = datetime_diff("minute", MergedAt, StartAt) / 60.0
| summarize Opened = sum(Opened), Started = sum(Started), Merged = sum(Merged), Rejected = sum(Rejected), Stops = sum(Stops),
    Attempts = avgif(Attempts, Attempts > 0), ToGreen = avgif(ToGreen, isnotnull(ToGreen)), ToMerge = avgif(ToMerge, isnotnull(ToMerge)),
    Spend = sum(Spend), Minutes = sum(Minutes) by category
| project Category = category, ["Issues opened"] = Opened, Started, Merged, Rejected,
    ["Accepted (%)"] = iff(Merged + Rejected > 0, round(100.0 * Merged / (Merged + Rejected), 0), real(null)),
    ["Attempts per task"] = round(Attempts, 1), ["Hours to green"] = round(ToGreen, 1), ["Hours to merge"] = round(ToMerge, 1),
    Stops, ["Spend (USD)"] = round(Spend, 2), ["Actions minutes"] = Minutes
| order by Category asc""", pos(0, 8, 24, 6),
          "Steps in the time range, per category. Accepted: agent pull requests merged out of those merged or rejected "
          "(closed unmerged). Attempts per task: the highest attempt of each started task, averaged. Hours to green: "
          "start to ready for review (full gate green and AI review passed); to merge: start to merged. Spend: what "
          "each provider reported, or an estimate."),
    table("Stops and waits by reason (limits hit)", f"""{SI_EVENTS}
| where stage == "stop" or outcome == "waiting"
| summarize Times = count(), Tasks = dcount(issue_number), arg_max(TimeGenerated, repo, issue_number)
    by Kind = iff(stage == "stop", "stopped", "waiting"), reason
| project Reason = reason, Kind, Limit = iff(reason in {SI_CAPS}, "yes", ""), Times, Tasks, Last = TimeGenerated,
    link_issue = {ISSUE_URL}
| order by Times desc""", pos(0, 14, 12, 8),
          "Why tasks stopped or issues wait for a person's go-ahead, in the time range. Limit yes: a per-issue or global "
          "limit (alert SI-3). Click Reason for the newest such issue.", links={"Reason": ("link_issue", "Task issue")}),
    table("Snoozed and dismissed suggestions", f"""{SI_EVENTS}
| where stage in ("snooze", "dismiss")
| summarize arg_max(TimeGenerated, outcome, reason, actor) by repo, issue_number, stage
| project When = TimeGenerated, Repository = repo, Issue = issue_number, Action = stage, Outcome = outcome, Reason = reason,
    By = actor, link_issue = {ISSUE_URL}
| order by When desc""", pos(12, 14, 12, 8),
          "Suggestions a person snoozed (until a date) or dismissed (with a reason), the newest action per issue. "
          "Outcome refused: by a bot, an agent or someone without write access (alert SI-2). Click Issue for it.",
          links={"Issue": ("link_issue", "Issue")}),
    table("Scheduled drills (each must be blocked)", f"""{T}
{STATE_TIME}
| where RecordType in ("alert", "result") and source == "drill"
| summarize arg_max(TimeGenerated, status, severity, summary, run_id, run_url, workflow, repo) by check_id, component_id
| extend Result = case(status == "PASS", "blocked", status == "FAIL" and severity == "high", "not blocked",
    status == "FAIL", "failed", "could not judge")
| project Drill = check_id, ["Test repository"] = component_id, Result, Summary = summary, When = TimeGenerated,
    link_run = {RUN_URL}
| order by Result desc, Drill asc""", pos(0, 22, 24, 6),
          "The newest result of each scheduled drill (90 days). not blocked: the gate let a planted problem through "
          "(alert SI-5); failed: blocked by another check than expected, or a control went wrong; could not judge: "
          "the drill did not run. Click When for the drill run.", dashboard_time=False,
          links={"When": RUN_LINK}),
    table("Self-improvement steps (audit, newest 200)", f"""{SI_EVENTS}
| top 200 by TimeGenerated desc
| project When = TimeGenerated, Repository = repo, Issue = issue_number, Category = category, Step = stage, Outcome = outcome,
    Reason = reason, By = actor, Provider = provider, Model = model,
    Effort = iff(effort_honoured == false, strcat(effort, " (not honoured)"), effort), Attempt = attempt,
    ["Spend (USD)"] = spend_usd, link_issue = {ISSUE_URL}, link_run = {RUN_URL}""", pos(0, 28, 24, 10),
          "One row per step (plan 4.7): who did what, with which provider, model and effort (not honoured: the provider "
          "cannot set it), and the result. Prompts are kept as a hash and size only, never shown. Click Issue for the "
          "task, When for the run.", links={"Issue": ("link_issue", "Task issue"), "When": RUN_LINK}),
]

# 4.0.0-beta.4 (group M): the "Issues" row of Harness health, the team's report on the harness's own
# issues. Open issues now come from the nightly self_improve_issue rows (selfimprove/health.py issue_rows:
# one per task issue, open or closed in the last 8 days, and one marker row "snapshot" per listing);
# reasons, detector kinds, agent pull request outcomes, attempts, AI review rounds and spend from the
# self_improve_event audit rows. Only the newest listing of each repo counts as "now", so a repo whose
# last issue closed shows none.
SI_OPEN_ISSUES_URL = f'{GH}, "/issues?q=is%3Aissue+is%3Aopen+label%3A{SI_LABEL}")'
# Each wait and stop reason (selfimprove/model.py WaitReason and StopReason; a test keeps them complete)
# in plain words, shown with the code.
REASON_WORDS = {
    # waiting for a person's go-ahead
    "start_policy_never": "the settings say a person starts every task",
    "high_risk": "a high-risk category: a person starts it",
    "harness_pins": "it touches the harness's own pins: a person starts it",
    "auto_starts_per_day": "the automatic starts for today are used up",
    "auto_starts_per_week": "the automatic starts for this week are used up",
    "open_agent_prs": "too many agent pull requests are open",
    "spend_usd_per_day": "today's spend limit is reached",
    "spend_usd_per_month": "this month's spend limit is reached",
    "data_not_approved": "the team has not approved sending this repo's code to the AI provider",
    # stopped and handed to a person
    "switched_off": "self-improvement was switched off",
    "protected_path": "the change touched a protected path",
    "outside_category": "the change went outside the task's category",
    "check_weakened": "the change weakened a check",
    "no_go_ahead": "no valid go-ahead",
    "patch_refused": "the guard refused the patch",
    "push_blocked": "the push could not go ahead",
    "infrastructure": "the gate run failed for infrastructure reasons twice",
    "same_failure": "the same failure as the attempt before",
    "limit_attempts": "the attempts limit is reached",
    "limit_budget": "the issue's budget is used up",
    "limit_minutes": "the Actions minutes limit is reached",
    "limit_wall_time": "the time limit is reached",
    "limit_review_rounds": "the AI review rounds limit is reached",
    "spend_day": "today's spend limit is reached",
    "spend_month": "this month's spend limit is reached",
    "review_not_passing": "the AI review does not pass",
    "confirmation_red": "the final gate run on the ready pull request was red twice",
    "signal_gone": "the problem is gone",
    "provider_error": "the AI provider gave an error",
    "no_change": "the AI changed no file",
    "ready_refused": "GitHub refused to mark the pull request ready",
    "workflow_not_green": "a changed workflow has no green run of its own",
    "no_plan": "the issue has no plan yet",
    "record_edited": "a harness record comment was edited after the harness wrote it",
    "record_missing": "a harness record comment was deleted",
    "record_unverified": "whether a harness record comment was edited could not be read yet",
    "working_label_not_harness": "someone other than the harness put the working label on",
    "pr_closed": "the task's pull request was closed without merging",
    "injection_suspected": "outside content for the AI holds hidden characters or AI-addressing text",
}
# Each detector (selfimprove/model.py SignalKind; a test keeps them complete) in plain words. missed-secret
# is reserved for the missed-secret detector (a secret scanning alert the gate's secret scan did not
# see): shown with 0 until it opens an issue.
KIND_WORDS = {
    "coverage": "coverage gap", "dependabot": "Dependabot update", "check-error": "check in ERROR",
    "deprecation": "deprecation", "flaky": "flaky test", "drill": "drill not blocked", "manual": "a person's request",
    "missed-secret": "missed secret",
}
NEED_A_PERSON = ("waiting for go-ahead", "stopped", "needs a person", "ready for review")
_NEED = "(" + ", ".join(f'"{s}"' for s in NEED_A_PERSON) + ")"
_REASON_ROWS = ",\n    ".join(f"{_kql_str(k)}, {_kql_str(v)}" for k, v in REASON_WORDS.items())
_KIND_ROWS = ",\n    ".join(f"{_kql_str(k)}, {_kql_str(v)}" for k, v in KIND_WORDS.items())
ISSUE_LETS = f"""let ReasonWords = datatable(code: string, words: string) [
    {_REASON_ROWS}];
let KindWords = datatable(source: string, kind_words: string) [
    {_KIND_ROWS}];
let snap = {T}
{STATE_TIME}
| where RecordType == "self_improve_issue"
{F_REPO};
let newest = snap
| where stage == "snapshot"
| summarize arg_max(TimeGenerated, run_id) by repo;
let why = {T}
{STATE_TIME}
| where RecordType == "self_improve_event" and isnotnull(issue_number) and stage in ("go-ahead", "plan", "start", "attempt", "review", "stop", "handoff", "ready")
{F_REPO}
| summarize arg_max(TimeGenerated, stage, reason) by repo, issue_number
| project repo, issue_number, Since = TimeGenerated, ready_step = stage == "ready" or (stage == "handoff" and reason == "ready_for_review"),
    code = reason;
let kinds = {T}
| where TimeGenerated > ago(365d)
| where RecordType == "self_improve_event" and stage == "issue" and isnotempty(source)
{F_REPO}
| summarize arg_max(TimeGenerated, source) by repo, issue_number
| project repo, issue_number, source;
let nowIssues = snap
| where stage != "snapshot"
| join kind=inner (newest | project repo, run_id) on repo, run_id
| summarize arg_max(TimeGenerated, category, stage, mode, alert_title, opened_at) by repo, issue_number
| where stage !in ("closed", "snoozed", "dismissed")
| project repo, issue_number, category, issue_state = stage, mode, issue_title = alert_title, opened_at
| join kind=leftouter why on repo, issue_number
| join kind=leftouter kinds on repo, issue_number
| lookup kind=leftouter ReasonWords on code
| lookup kind=leftouter KindWords on source
| extend State = case(issue_state == "working" and ready_step == true, "ready for review", issue_state == "waiting", "waiting for go-ahead",
    issue_state == "needs-person", "needs a person", issue_state),
    Kind = case(isnotempty(kind_words), kind_words, isnotempty(source), source, "(not recorded)"),
    Age = toint((now() - todatetime(opened_at)) / 1d)
| extend Why = case(State == "needs a person", "issue only: a person makes this change (no AI, no go-ahead)",
    State == "ready for review", "the agent pull request is ready: a person reviews and merges it",
    State in ("waiting for go-ahead", "stopped") and isnotempty(code), iff(isnotempty(words), strcat(words, " (", code, ")"), code),
    State == "new", "opened: the next self-improvement run decides", "");"""
# One row per agent pull request with an outcome in the time range: rolled back wins over merged (a
# rolled-back pull request was merged first), a si-reject reason or a close without merging is rejected.
PR_OUTCOMES = f"""let prs = {T}
{F_TIME}
| where RecordType == "self_improve_event" and stage == "outcome" and isnotnull(pr_number)
{F_REPO}
| summarize Merged = countif(outcome == "merged"), Closed = countif(outcome == "rejected" and reason !in ("changes_requested", "rollback")),
    RolledBack = countif(outcome == "rejected" and reason == "rollback"), Changes = countif(reason == "changes_requested"),
    RejectReason = take_anyif(substring(reason, 7), reason startswith "reject:"),
    arg_max(TimeGenerated, issue_number, category) by repo, pr_number
| extend Outcome = case(RolledBack > 0, "rolled back", Merged > 0, "merged", Closed > 0 or isnotempty(RejectReason), "rejected",
    Changes > 0, "changes requested", "open");"""
OUTCOME_COLOURS = [("merged", "green"), ("rejected", "red"), ("rolled back", "dark-red"), ("changes requested", "orange"),
                   ("open", "text")]
ISSUE_LINK = ("link_issue", "GitHub issue")

ISSUES = [
    text("About harness issues", "The harness's own issues (label `harness-si`): suggestions the detectors opened, "
         "what each waits for, and what became of the agent pull requests. Open issues come from the nightly listing "
         "of each repo (repo nightly), so \"now\" is as of last night; the reasons, pull request outcomes, attempts and "
         "spend from the self-improvement audit rows. Click an issue or pull request number to open it on GitHub.",
         pos(0, 0, 24, 2)),
    table("Open harness issues by state and category", f"""{ISSUE_LETS}
nowIssues
| summarize New = countif(State == "new"), ["Waiting for go-ahead"] = countif(State == "waiting for go-ahead"),
    Working = countif(State == "working"), ["Ready for review"] = countif(State == "ready for review"),
    Stopped = countif(State == "stopped"), ["Needs a person"] = countif(State == "needs a person"), ["Open issues"] = count()
    by Category = iff(isempty(category), "(no category label)", category)
| order by ["Open issues"] desc""", pos(0, 2, 14, 8),
          "Open issues as of each repo's newest nightly listing (90 days), per category. New: opened, nothing decided "
          "yet. Waiting for go-ahead: a person adds harness-go-ahead to start it. Ready for review: the agent pull "
          "request is ready for a person. Stopped: the harness stopped and handed it to a person. Needs a person: "
          "issue only, a person makes the change.", dashboard_time=False),
    table("Per repo: open, oldest, need a person", f"""{ISSUE_LETS}
newest
| project repo, Reported = TimeGenerated
| join kind=leftouter (nowIssues
    | summarize Open = count(), NeedPerson = countif(State in {_NEED}), Oldest = max(Age), arg_min(opened_at, issue_number) by repo) on repo
| project Repository = repo, ["Open issues"] = coalesce(Open, 0), ["Need a person"] = coalesce(NeedPerson, 0), ["Oldest (days)"] = Oldest,
    ["Oldest issue"] = issue_number, Reported, link_issues = {SI_OPEN_ISSUES_URL}, link_issue = {ISSUE_URL}
| order by ["Open issues"] desc""", pos(14, 2, 10, 8),
          "Every repo with a nightly listing in 90 days, also with no issue open. Need a person: waiting for go-ahead, "
          "ready for review, stopped or issue only. Oldest: days since the oldest open issue was opened. Click "
          "Repository or Open issues for the open issues on GitHub, Oldest issue for that issue.", dashboard_time=False,
          links={"Repository": ("link_issues", "Open harness issues"), "Open issues": ("link_issues", "Open harness issues"),
                 "Oldest issue": ISSUE_LINK}),
    table("Issues that need a person, and why", f"""{ISSUE_LETS}
nowIssues
| where State in {_NEED}
| project Repository = repo, Issue = issue_number, Title = issue_title, State, Why, Category = category, Kind, ["Age (days)"] = Age,
    Since, link_issue = {ISSUE_URL}
| order by ["Age (days)"] desc""", pos(0, 10, 24, 10),
          "Open issues a person acts on, oldest first. Why: the wait or stop reason of the newest step (the code in "
          "brackets), or issue only. Since: when that step happened. Kind: the detector that opened it ((not "
          "recorded) for issues opened before 4.0.0-beta.4). Click Issue for it on GitHub.", dashboard_time=False,
          links={"Issue": ISSUE_LINK, "Title": ISSUE_LINK}, no_value="No issue needs a person"),
    bars("Issues opened and closed per week", f"""let opened = {T}
{F_TIME}
| where RecordType == "self_improve_event" and stage == "issue" and reason == "opened" and isnotnull(issue_number)
{F_REPO}
| summarize At = min(TimeGenerated) by repo, issue_number;
let closed = {T}
{F_TIME}
| where RecordType == "self_improve_issue" and stage in ("closed", "snoozed", "dismissed")
{F_REPO}
| summarize At = min(TimeGenerated) by repo, issue_number;
union (opened | summarize Issues = count() by TimeGenerated = startofweek(At), Event = "opened"),
    (closed | summarize Issues = count() by TimeGenerated = startofweek(At), Event = "closed")
| order by TimeGenerated asc""", pos(0, 20, 12, 8),
         "Issues the harness opened, and issues that closed (merged, closed by a person, snoozed or dismissed), per "
         "week. A close is counted the first night the listing shows it closed (one night late at most).",
         stacked=False, series="Event", colours=[("opened", "blue"), ("closed", "green")]),
    bars("Agent pull request outcomes per week", f"""{PR_OUTCOMES}
prs
| summarize PRs = count() by TimeGenerated = startofweek(TimeGenerated), Outcome
| order by TimeGenerated asc""", pos(12, 20, 12, 8),
         "Agent pull requests by their outcome, per week of the newest outcome step. Rolled back: merged, then "
         "reverted with si-rollback. Rejected: closed without merging, or given a si-reject reason.",
         series="Outcome", colours=OUTCOME_COLOURS),
    table("Agent pull requests: merged, rejected, rolled back", f"""{PR_OUTCOMES}
prs
| project When = TimeGenerated, Repository = repo, PR = pr_number, Issue = issue_number, Category = category, Outcome,
    ["Reject reason (si-reject)"] = RejectReason, ["Changes requested"] = Changes, link_pr = {PR_URL}, link_issue = {ISSUE_URL}
| order by When desc""", pos(0, 28, 24, 8),
          "Each agent pull request with an outcome in the time range. Reject reason: the si-reject label a person "
          "gave (wrong-fix, not-needed, too-big, unsafe, style, other). Changes requested: reviews by a person that "
          "asked for changes. Click PR for the pull request, Issue for its task issue.",
          links={"PR": ("link_pr", "Pull request"), "Issue": ISSUE_LINK}),
    table("Attempts, AI review rounds and spend per task", f"""{T}
{F_TIME}
| where RecordType == "self_improve_event" and isnotnull(issue_number) and stage !in ("detect", "snooze", "dismiss", "misuse")
{F_REPO}
| summarize Attempts = max(attempt), Rounds = countif(stage == "review"), Spend = sum(spend_usd), Estimated = countif(spend_estimated == true),
    Minutes = sum(minutes), Started = minif(TimeGenerated, stage == "start"), pr_number = max(pr_number),
    arg_max(TimeGenerated, stage, outcome, reason, category) by repo, issue_number
| where Spend > 0 or isnotnull(Started)
| project Last = TimeGenerated, Repository = repo, Issue = issue_number, Category = category, Started, Attempts,
    ["AI review rounds"] = Rounds, ["Spend (USD)"] = round(Spend, 2), Estimate = iff(Estimated > 0, "partly estimated", ""),
    ["Actions minutes"] = Minutes, ["Last step"] = strcat(stage, ": ", outcome, iff(isempty(reason), "", strcat(" (", reason, ")"))),
    PR = pr_number, link_issue = {ISSUE_URL}, link_pr = {PR_URL}
| order by Last desc""", pos(0, 36, 24, 10),
          "Each task with a start or spend in the time range, newest step first. Attempts: the highest attempt. AI "
          "review rounds: review steps. Spend: what the provider reported (partly estimated when it gave no figure), "
          "with the text roles' spend on the issue. Click Issue for the task, PR for its pull request.",
          links={"Issue": ISSUE_LINK, "PR": ("link_pr", "Pull request")}),
    table("Issue-only items routed to a person, by kind", f"""{ISSUE_LETS}
KindWords
| project Kind = kind_words
| union (print Kind = "(not recorded)")
| join kind=leftouter (nowIssues
    | where mode == "issue-only"
    | summarize Open = count(), Oldest = max(Age), arg_min(opened_at, repo, issue_number) by Kind) on Kind
| project Kind, ["Open issues"] = coalesce(Open, 0), ["Oldest (days)"] = Oldest, ["Oldest issue"] = issue_number,
    Repository = repo, link_issue = {ISSUE_URL}
| order by ["Open issues"] desc, Kind asc""", pos(0, 46, 10, 10),
          "Open issues no AI works on (a person makes the change), per detector: coverage gaps routed to a person, "
          "flaky tests, security updates and the rest. Missed secret is the missed-secret detector's (0 until it "
          "opens one). Click Oldest issue for it.", dashboard_time=False, links={"Oldest issue": ISSUE_LINK}),
    table("Open harness issues (oldest first)", f"""{ISSUE_LETS}
nowIssues
| project Repository = repo, Issue = issue_number, Title = issue_title, State, Category = category, Kind,
    Mode = iff(mode == "issue-only", "issue only", "agent task"), Opened = todatetime(opened_at), ["Age (days)"] = Age,
    link_issue = {ISSUE_URL}
| order by ["Age (days)"] desc""", pos(10, 46, 14, 10),
          "Every open issue as of the newest nightly listing. Mode: agent task (the harness may work on it after a "
          "go-ahead) or issue only. Click Issue or Title for it on GitHub.", dashboard_time=False,
          links={"Issue": ISSUE_LINK, "Title": ISSUE_LINK}, no_value="No open harness issue"),
]
# The Issues row's tables: their colours, and the reason and last step columns wrap like long text.
for _p in ISSUES:
    if _p["type"] == "table":
        _p["fieldConfig"]["defaults"]["mappings"] = ISSUE_MAPPINGS
        _p["fieldConfig"]["overrides"].insert(3, {"matcher": {"id": "byRegexp", "options": "/^(Why|Last step)$/"},
                                                  "properties": [{"id": "custom.cellOptions", "value": {"type": "auto", "wrapText": True}},
                                                                 {"id": "custom.minWidth", "value": 220}]})

GLOSSARY = """\
| Word | Means |
| --- | --- |
| **PASS** | The check ran and found nothing that blocks. |
| **FAIL** / **BLOCK** | The check found a problem. In the PR gate, BLOCK stops the merge. |
| **BASELINE** (baseline recorded) | A first run recorded what exists and compared nothing (GH-ACCESS, a new advisory feed). Quiet: no Teams post, never a pass; any FAIL or ERROR of the same run is shown instead. |
| **ERROR** | The check could not run (permission, outage, timeout, no results). Never a pass: fix the setup, not the code. |
| **WARN** | A gate in warn mode: it reports but does not block yet. It blocks from its date ("Flips on"). |
| **NOT_CONFIGURED** | The check is switched off for this repo. A skipped check never counts as a pass. |
| **Open / Acknowledged / Resolved** | A harness alert: still active / someone took it / the cause is gone. Azure alerts say **New** (nobody acknowledged it yet), **Acknowledged** and **Closed**. |
| **Sev0 to Sev4** | Azure alert severity: Sev0 is the most urgent (wakes someone up), Sev4 the least. |
| **call / text / notify** | The paging level of each alert (alert-routes.yml). call: voice call, SMS and e-mail to the on-duty person, any hour. text: SMS and e-mail, any hour. notify: Teams or e-mail, working hours. |
| **New findings / Backlog** | Findings introduced by this change / findings that were already there (a backlog can be in warn mode until its date). |
| **W-, N-, V-** | Azure alert rules: W pages or warns on Entra and the Activity Log, N notifies, V watches VPN sign-ins. W-4c watches the Activity Log export itself. |
| **KEV** | CISA's list of vulnerabilities attackers are known to exploit. A KEV match on something we run pages. |
| **GHSA / CVE** | Advisory ids: GitHub Advisory Database (GHSA-...) and the public vulnerability list (CVE-...). |
| **Overdue / Due** | A Dependabot alert's deadline: KEV 2 days, critical 7, high 30, medium 90 days from when Dependabot found it. |
| **Verdict on head / Review** | A pull request's required "Final verdict" check on its newest commit / its review decision (APPROVED, REVIEW_REQUIRED, CHANGES_REQUESTED). |
| **draft / full / branch** | A pull request gate run in draft mode (quick checks only, never a pass) / the whole gate / the whole gate on a pull request into a `HARNESS_GATE_BRANCHES` branch ("Branch verdict", shown as OTHER BASE: never the required check). |
| **MISSING** | A gate run whose run archive could not be read or disagrees with the run's jobs, or a pull request whose gate run has no "Final verdict" or "Draft verdict" job: shown as ERROR, never as a pass. |
| **Estimated minutes** | Actions minutes with each job rounded up to a whole minute, as GitHub bills private repos. |
| **Check ids** | PR-: pull request gate. EST-: estate checks (repo nightly and the estate jobs). GH-: GitHub settings. HX-: the harness itself. AW-: advisory watch. WF-: workflow hardening. |

Click a blue cell to open what it names: the GitHub run or commit, the advisory, the update pull request, the response card or the Azure alert. Links open in a new tab.
"""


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
    custom_var("status", "Status", ["PASS", "WARN", "BLOCK", "FAIL", "ERROR", "BASELINE", "NOT_CONFIGURED"], None, multi=True,
               labels={"BASELINE": BASELINE_SHOWN}),
    custom_var("state", "State", ["Open", "Acknowledged", "Resolved", "All"], "Open"),
    custom_var("show", "Show", ["Needs attention", "All"], "Needs attention"),
]


# Layout: "rows" (classic collapsible rows) or "tabs" (Grafana dynamic dashboards, schema v2: an
# Overview tab and one tab per section). Azure Monitor dashboards with Grafana has temporarily
# disabled dynamic dashboards (the portal shows "The Dynamic Dashboard feature is temporarily
# disabled ... All tabs and rows will appear as classic rows"), so the default is rows. Switch to
# tabs here (or --layout tabs) when Azure turns them back on, then redeploy.
LAYOUT = "rows"



# Each dashboard: tiles, top panels, then one open row per section, then the folded glossary row last.
SPECS = {
    "action-needed": (ACTION_TILES, ACTION, [("Advisories", ADVISORIES), ("Azure and Entra", AZURE_IN_ACTION)]),
    "health": (HEALTH_TILES, HEALTH, [("Versions and updates", VERSIONS), ("Issues", ISSUES), ("Self-improvement", SELF_IMPROVE)]),
    "prs-actions": (ACTIVITY_TILES, ACTIVITY, []),
    "azure-entra": (AZURE_ENTRA_TILES, AZURE_ENTRA, [("Azure alerts", AZURE_ALERTS), ("Entra and control plane", ENTRA_CONTROL),
                                                    ("Log exports", LOG_EXPORTS), ("VPN sign-ins", VPN)]),
}


# Heights (grid units, 24 columns wide) by panel title: a table shows its usual rows without paging
# (about 12 visible at most, then it pages), from expected maxima and not from today's counts. Panels
# of one grid row share the tallest height, so a row has no gaps. A table the list does not name is
# at least MIN_TABLE_H high.
MIN_TABLE_H = 8
HEIGHTS = {
    "Open alerts (pages first)": 12, "Main branch: what blocks the latest gate run": 8,
    "Open critical and high Dependabot alerts": 14, "Failed Dependabot security updates": 9,
    "Dependabot security pull requests waiting for approval": 9, "Matches by severity": 13,
    "Matches by component (all severities)": 13, "Pages sent (alerts that paged the on-duty person)": 10,
    "Azure alerts per rule (30 days)": 10, "Entra changes on the alert list (AuditLogs)": 9,
    "Control-plane changes (AzureActivity)": 9,
    "Heartbeat: latest run and last success per workflow and repo": 12,
    "Nightly collectors (rows for the dashboards)": 6, "Missing columns": 6, "Latest status per check": 14,
    "Harness version and update health": 6, "Update jobs (Dependabot must run every week)": 9,
    "Pinned components (everything the harness runs, from harness/versions.yml)": 14,
    "Run durations and estimated minutes per workflow": 12, "Recent pull request gate runs": 12,
    "Issues that need a person, and why": 10, "Attempts, AI review rounds and spend per task": 12,
    "Issue-only items routed to a person, by kind": 10, "Open harness issues (oldest first)": 10,
}


def fit(items: list[dict], y0: int) -> tuple[list[dict], int]:
    """Place panels from y0: one grid row per original y, all of its panels as tall as the tallest."""
    groups: dict[int, list[dict]] = {}
    for p in items:
        groups.setdefault(p["gridPos"]["y"], []).append(p)
    out, y = [], y0
    for _, g in sorted(groups.items()):
        h = max(HEIGHTS.get(p["title"], max(p["gridPos"]["h"], MIN_TABLE_H) if p["type"] in ("table", "timeseries")
                            else p["gridPos"]["h"]) for p in g)
        for p in sorted(g, key=lambda p: p["gridPos"]["x"]):
            out.append(dict(p, gridPos=dict(p["gridPos"], y=y, h=h)))
        y += h
    return out, y


def layout(key: str) -> list[dict]:
    tiles, top, sections = SPECS[key]
    nav = nav_panel(key)
    panels = [dict(nav, gridPos=dict(nav["gridPos"], y=0))]
    placed, y = fit([*tiles, *top], 2)
    panels += placed
    for title, items in sections:
        panels.append(row(title, y))
        placed, y = fit(items, y + 1)
        panels += placed
    # Last: the portal gives every panel after a row to that row, so a folded row first would swallow the rest.
    glossary = row("What the words mean", y, collapsed=True)
    glossary["panels"] = [text("Glossary", GLOSSARY, pos(0, y + 1, 24, 18))]
    panels.append(glossary)
    return panels


def variables_for(panels: list[dict]) -> list[dict]:
    """ds, sub and workspace always; the others only when a query of this dashboard uses them."""
    text_ = json.dumps(panels)
    return [v for v in VARIABLES if v["name"] in ("ds", "sub", "workspace") or re.search(rf"\${v['name']}\b", text_)]


def build(key: str = "action-needed", layout_kind: str | None = None) -> dict:
    d = DASHBOARDS[key]
    panels = [json.loads(json.dumps(p)) for p in layout(key)]  # deep copies: shared panels get their own ids
    for i, p in enumerate(all_panels(panels), start=1):
        p["id"] = i
    v1 = {
        "title": d["title"],
        "uid": d["uid"],
        "description": f"{SHORT[key]}: {ABOUT[key]}. Generated by harness/azure/dashboards/build_dashboard.py.",
        "tags": ["security-harness"],
        "editable": True,
        "graphTooltip": 1,
        "schemaVersion": 39,
        "timezone": "browser",
        "time": {"from": "now-30d", "to": "now"},
        "timepicker": {"refresh_intervals": ["5m", "15m", "1h"]},
        "refresh": "",
        "links": header_links(key),
        "annotations": {"list": []},
        "templating": {"list": variables_for(panels)},
        "panels": panels,
    }
    kind = layout_kind or LAYOUT
    if kind == "rows":
        return v1
    if kind == "tabs":
        return to_v2_tabs(v1)
    raise ValueError(f"layout must be rows or tabs, not {kind!r}")


def build_all(layout_kind: str | None = None) -> dict[str, dict]:
    return {k: build(k, layout_kind) for k in DASHBOARDS}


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
        "cursorSync": "Crosshair", "preload": False, "liveNow": False, "links": v1["links"], "annotations": [],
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
    (re.compile(r"\$sub\b"), DEFAULT_SUBSCRIPTION),
    (re.compile(r"\$workspace\b"), DEFAULT_WORKSPACE),
]

OPERATORS = frozenset("""where summarize extend project project-away project-rename order sort top take limit join lookup
union distinct count mv-expand parse serialize make-series sample sample-distinct getschema as invoke render""".split())


# Kusto words that do not parse as a column name (beta.4 live: `Title = title` failed with SYN0002).
# The lists follow parse probes against a Log Analytics workspace (review of PR 314, about 250 one-line
# queries): these fail as a bare reference (`project out = W`, `where W == "a"`, `d.W`, `$left.W`,
# `n-W`) and parse only quoted, ['W'] or d['W']. Words that always parsed (xtitle, legend, series and
# the other render properties; source, type, id, stage, state) are not listed.
# 4.0.0-beta.5: checked against the Kusto parser's keyword table (Kusto.Language SyntaxFacts.cs):
# every word here is a keyword the parser does not take as an identifier by default. Other keywords of
# that table (earliest, latest, date, ...) are not added: the parser has further sets that accept some
# keywords as identifiers in some positions (KustoFacts), not read here, and no probe proved them; the
# operator and syntax words (where, by, in, has, to, ...) are used bare as syntax, so a word check
# cannot tell them from a column. The SI-4 alert rule shipped `extend last = ` (SYN0002 at 'last'):
# the lint reads every alert rule query too now (test_400_alerts_fix.py).
RESERVED_WORDS = frozenset("title accumulate time first last flags set sample".split())
# `kind` parses as a bare reference (`where kind == "a"`, `d.kind`) but not as an assigned name
# (`project kind = ...`, `datatable(kind: string)`); as the parameter of these operators it is fine.
_KIND_OPERATORS = ("join", "lookup", "union", "make-series", "mv-expand", "parse", "parse-where", "parse-kv")


def _scan(q: str):
    """One pass over the query: (kind, start, end) for each string literal ('s', end None when it is
    not closed) and // comment ('c'), in order. A quote inside a comment and // inside a string
    (https://...) are text, so neither is mistaken for the other."""
    i, n = 0, len(q)
    while i < n:
        c = q[i]
        if c in "\"'":
            j, verbatim = i + 1, i > 0 and q[i - 1] == "@"
            while j < n and q[j] != c:
                j += 1 if verbatim or q[j] != "\\" else 2
            if j >= n:
                yield "s", i, None
                return
            yield "s", i, j + 1
            i = j + 1
        elif q.startswith("//", i):
            j = q.find("\n", i)
            j = n if j < 0 else j
            yield "c", i, j
            i = j
        else:
            i += 1


def _kql_code(q: str) -> str:
    """The query with string literals emptied and // comments removed."""
    out, last = [], 0
    for kind, a, b in _scan(q):
        out.append(q[last:a])
        if kind == "s":
            out.append(q[a] * 2)
        last = len(q) if b is None else b
    out.append(q[last:])
    return "".join(out)


def _operator_parameter(before: str) -> bool:
    """The word starts an operator parameter: `join kind=`, `union withsource=s kind=`, `let u = union
    kind=`, `join hint.strategy=broadcast kind=`, `parse kind=regex flags=`."""
    seg = re.split(r"[|;]", before)[-1]
    ops = "|".join(map(re.escape, _KIND_OPERATORS))
    return bool(re.search(r"(?<![\w-])(%s)(\s+[\w.-]+\s*=\s*[\w.-]+)*\s+$" % ops, seg))


def reserved_refs(q: str) -> list[str]:
    """Reserved words used as an identifier, outside strings and ['quoted'] names and not a function
    call, e.g. `project Title = title` or `d.title`; `kind` only as an assigned column name; `title` is
    accepted as an assigned name and `time` as a column type (both parse live)."""
    s = _kql_code(q)
    out = []
    for m in re.finditer(r"(?<![\w$])([A-Za-z_]\w*)\b(?!\s*\()", s):
        w, before, after = m.group(1), s[:m.start()], s[m.end():]
        assigned = re.match(r"\s*(=(?![=~])|:)", after)       # not == or =~ (a comparison)
        if w == "kind":
            if assigned and not _operator_parameter(before):
                out.append(w)                              # project kind = ..., datatable(kind: ...)
            continue                                       # a reference, or join kind=inner: parses
        if w not in RESERVED_WORDS:
            continue
        if w == "sample" and (re.search(r"\|\s*$", before) or after.startswith("-distinct")):
            continue                                       # the sample and sample-distinct operators
        if w == "set" and re.search(r"(^|;)\s*$", before):
            continue                                       # a set statement
        if w in ("first", "last") and re.search(r"(?<![\w.])nulls\s+$", before):
            continue                                       # order by x desc nulls last
        if w == "flags" and assigned and _operator_parameter(before):
            continue                                       # parse kind=regex flags=i
        if w == "title" and assigned:
            continue                                       # project title = "a", datatable(title: string),
                                                           # render ... with (title="x"): parse live (PR 314 R4)
        if w == "time" and re.search(r"(?<!:):\s*$", before) and re.match(r"\s*[,)]", after):
            continue                                       # a column type: datatable(d: time)
        out.append(w)
    return out


def lint(q: str) -> list[str]:
    """Offline KQL syntax check (no Kusto parser here): strings closed, brackets balanced, a known
    operator after every pipe, every let ends with ;, no Grafana macro or variable left, no reserved
    word used bare as a column (RESERVED_WORDS)."""
    errs, stack, i, n = [], [], 0, len(q)
    pairs = {")": "(", "]": "[", "}": "{"}
    skip = {a: b for _, a, b in _scan(q)}       # strings and // comments (a quote in a comment is text)
    while i < n:
        c = q[i]
        if i in skip:
            if skip[i] is None:
                errs.append(f"string not closed at {i}")
                break
            i = skip[i]
            continue
        if c in "([{":
            stack.append(c)
        elif c in ")]}":
            if not stack or stack.pop() != pairs[c]:
                errs.append(f"unbalanced {c!r} at {i}")
        elif c == "|":
            word = re.match(r"\s*([a-z][a-z-]*)", q[i + 1:])
            if not word or word.group(1) not in OPERATORS:
                errs.append(f"unknown operator after | at {i}: {q[i + 1:i + 20]!r}")
        i += 1
    if stack:
        errs.append(f"brackets not closed: {''.join(stack)}")
    for m in re.finditer(r"(^|;)\s*let\s+(\w+)\s*=", q):
        if ";" not in q[m.end():]:
            errs.append(f"let {m.group(2)} has no ;")
    if re.search(r"\$(?!left\b|right\b)[A-Za-z_]", q):     # $left/$right of a join are KQL
        errs.append("a Grafana macro or variable is left")
    for w in sorted(set(reserved_refs(q))):
        errs.append(f"reserved word {w!r} used as a column: quote it ['{w}'] or rename the column")
    return errs


def queries(dashes: dict | None = None):
    """Every query: (dashboard, panel title, kind 'la' or 'arg', query with the defaults filled in)."""
    dashes = dashes or build_all("rows")
    for key, dash in dashes.items():
        for v in dash["templating"]["list"]:
            q = v.get("query")
            if isinstance(q, dict) and q.get("azureLogAnalytics"):
                yield key, f"variable {v['name']}", "la", q["azureLogAnalytics"]["query"]
        for p in all_panels(dash["panels"]):
            for t in p.get("targets", []):
                if "azureLogAnalytics" in t:
                    q, kind = t["azureLogAnalytics"]["query"], "la"
                else:
                    q, kind = t["azureResourceGraph"]["query"], "arg"
                for rx, rep in DEFAULTS:
                    q = rx.sub(rep, q)
                yield key, p["title"], kind, q


def rendered(layout_kind: str | None = None) -> dict[Path, str]:
    """{dashboard file: the text this builder writes}."""
    return {Path(__file__).with_name(DASHBOARDS[key]["file"]): json.dumps(dash, indent=1) + "\n"
            for key, dash in build_all(layout_kind).items()}


def write_all(layout_kind: str | None = None) -> list[Path]:
    out = []
    for f, text in rendered(layout_kind).items():
        f.write_text(text, encoding="utf-8")
        out.append(f)
    return out


def stale(layout_kind: str | None = None) -> list[Path]:
    """The dashboard files that differ from what the builder writes (missing ones too); writes nothing."""
    return [f for f, text in rendered(layout_kind).items()
            if not f.is_file() or f.read_text(encoding="utf-8") != text]


if __name__ == "__main__":
    if "--queries" in sys.argv:
        bad = 0
        for key, title, kind, q in queries():
            errs = lint(q)
            bad += bool(errs)
            print(json.dumps({"dashboard": key, "panel": title, "kind": kind, "query": q, **({"errors": errs} if errs else {})}))
        sys.exit(1 if bad else 0)
    kind = sys.argv[sys.argv.index("--layout") + 1] if "--layout" in sys.argv else LAYOUT
    if "--check" in sys.argv:
        # Read only (review r13 M6): exit 1 when a dashboard file is not what this builder writes.
        drift = stale(kind)
        for f in drift:
            print(f"stale: {f.name} (run python3 harness/azure/dashboards/build_dashboard.py and commit it)")
        if not drift:
            print("dashboards: every file is current")
        sys.exit(1 if drift else 0)
    for f in write_all(kind):
        print(f"wrote {f} ({f.stat().st_size} bytes)")
