// Harness results in Azure Monitor: the HarnessResults_CL table, a Direct-kind data collection
// rule (no data collection endpoint needed; VERIFY in the target region), the Monitoring Metrics
// Publisher role on that DCR for the harness identity, the three harness dashboards (Azure Monitor
// dashboards with Grafana, module ../github/dashboards.bicep), and alert rules on the harness rows
// (wake-up item W-6, verdict failed on main, the missed-run alerts and, from 3.2.0, open critical or
// high findings and overdue items).
//
// Deploy into the resource group that holds the Log Analytics workspace. harness/azure/setup.sh
// does it for you; by hand (copy the example parameters first, never edit the committed file):
//   cp harness/azure/core/results.parameters.example.json ~/harness.parameters.json
//   az deployment group create --subscription <sub> -g <rg> -f harness/azure/core/results.bicep -p @$HOME/harness.parameters.json
// Nothing here is deployed by GitHub Actions.

targetScope = 'resourceGroup'

@description('Name of the existing Log Analytics workspace (same one harness/azure/estate/ sends to).')
param workspaceName string

@description('Region for the DCR, dashboard and alert rules. Must match the workspace region.')
param location string = resourceGroup().location

@description('Principal (object) id of the user-assigned managed identity that GitHub Actions logs in as. Empty: no role assignment.')
param harnessPrincipalId string = ''

@description('Resource id of ag-harness-page (from harness/azure/estate/). Empty: the W-6 page rule is not created.')
param pageActionGroupId string = ''

@description('Resource id of ag-harness-notify (from harness/azure/estate/). Empty: the notify rules are not created.')
param notifyActionGroupId string = ''

@description('Days HarnessResults_CL rows stay queryable (interactive retention, table level; also its total retention). The first 31 days are included in the ingestion price; each GB kept longer costs about USD 0.10 a month (VERIFY for your region). Harness rows are small: well under 1 GB a year per repo.')
@minValue(30)
@maxValue(730)
param retentionDays int = 365

@description('Interactive retention for the AzureActivity table, in days. 0: not changed (the workspace default applies).')
@minValue(0)
@maxValue(730)
param activityRetentionDays int = 0

@description('How often the event rule (W-6) and the verdict rule run, in minutes. 5: about USD 1.50 per rule per month. 15: about USD 0.50, alerts up to 15 minutes later.')
@allowed([ 5, 10, 15 ])
param evaluationFrequencyMinutes int = 5

// Names and tags: the defaults are the names of installs from before 3.2.0, so a deploy by hand
// without these parameters keeps an existing install's resources. setup.sh passes derived names for
// a new install (see harness/azure/estate/alerts.bicep).
@description('Stem of this install, e.g. harness-app (derived rule names, harness-install tag).')
param installStem string = 'harness'

@description('legacy: harness-w6-kev-page, ... caf: alert-<installStem>-w6-exploited-vulnerability, ...')
@allowed([ 'legacy', 'caf' ])
param ruleNameStyle string = 'legacy'

@description('Data collection rule name. Changing it on an existing install creates a new DCR with a new immutable id (AZURE_MONITOR_DCR_ID changes in every repo).')
param dcrName string = 'dcr-harness-results'

@description('"Action needed" Grafana dashboard resource name (the single dashboard before 3.3.0), 2 to 30 characters.')
@minLength(2)
@maxLength(30)
param dashboardName string = 'security-harness'

@description('"Harness health" Grafana dashboard resource name, 2 to 30 characters.')
@minLength(2)
@maxLength(30)
#disable-next-line BCP335 // a dashboardName over 23 characters needs this name set (the deploy says so)
param healthDashboardName string = '${dashboardName}-health'

@description('"Pull requests and Actions" Grafana dashboard resource name, 2 to 30 characters.')
@minLength(2)
@maxLength(30)
#disable-next-line BCP335 // a dashboardName over 21 characters needs this name set (the deploy says so)
param activityDashboardName string = '${dashboardName}-activity'

@description('Repos (OWNER/REPO) connected to this install. setup.sh fills it from GITHUB_REPO and the federated credentials on the GitHub identity. The missed-run rules report a listed repo that sent no row in their 2-day window, so a repo that stays silent keeps its alert; a repo that is not listed is still watched from its first row on, until it has been silent for 2 days.')
param expectedRepos array = []

@description('Repos (OWNER/REPO) whose advisory watch runs once a day, not every 4 hours: the harness repo itself, when it is connected. Its watch-missed limit and its Grafana freshness limit are 30 hours instead of 10. setup.sh: DAILY_WATCH_REPOS.')
param dailyWatchRepos array = []

param tags object = {
  workload: 'security-harness'
  'harness-install': installStem
  'managed-by': 'harness-setup'
}

var tableName = 'HarnessResults_CL'
var streamName = 'Custom-${tableName}'
var monitoringMetricsPublisher = '3913510d-42f4-4e42-8a64-420c390055eb'

// Columns: the alert payload schema 2.0 (harness/github/advisory-watch/alert-payload.schema.json), the
// envelope (RecordType, state, route, workflow, run_id, repo, commit), delivery records and the
// dashboard rows (check, warn_gate, suppression_expiring, version_component, update_job, token_expiry).
// Reserved names: custom tables refuse 'title' and 'latest' ("invalid or reserved"), and the
// system columns (TenantId, Type, _ResourceId, anything starting with '_'). The harness sends the
// payload's title as alert_title and a component's latest release as latest_version
// (harnesslib/notify.py AZURE_COLUMN_RENAMES), so the DCR needs no rename transform. The same
// renames turn a row's group into update_group and scope into dependency_scope ('group' and
// 'scope' are not known to be reserved, but are not worth a failed deploy to find out).
//
// RecordTypes. Schema 1 (3.1.x): alert, result, check, warn_gate, suppression_expiring,
// version_component, update_job, token_expiry, delivery. Schema 2 (3.2.0) adds:
//   security_pr     Dependabot pull request, open or merged/closed in the last 2 days (3.3.0 nightly
//                   collector): pr_number, update_group, package, age_days, opened_at, merged_at,
//                   pr_status (open, merged, closed), conclusion ("Final verdict" job on the head),
//                   pr_state (review decision)
//   vuln_alert      open Dependabot alert: package, ecosystem, ghsa, cve, severity, fix_version,
//                   dependency_scope, age_days, pr_number or update_error, kev, due, state
//                   (EST-07, nightly; dedup_key EST-07:dependabot:<alert number>; due is the end
//                   of the due day, so due < TimeGenerated turns true the night EST-07 calls it
//                   overdue; suppressed alerts are sent as Acknowledged)
//   inbox_snapshot  one marker row per collector run (no rows is not the same as did not run):
//                   source (the collector), outcome (PASS or ERROR), row_count, reason
//   workflow_run    an Actions run: workflow_file, event, conclusion, attempt, duration_s,
//                   billable_minutes (estimated), started_at, head_branch, pr_number
//   pr_run          a pull request gate run: pr_number, overall, warnings, duration_s, event,
//                   mode (draft or full), billable_minutes, started_at
//   pr_check        one check of a pull request gate run: pr_number, check_id, outcome, mode
// The collector rows (security_pr, inbox_snapshot, workflow_run, pr_run, pr_check) never carry
// due, dedup_key or route, so the overdue and paging rules cannot match them either
// (harnesslib/collect.py SEND_COLUMNS, tested in test_collect.py).
//   finding_issue   the GitHub issue for a finding: issue_number, check_id, severity, kev, due, state
// Rules below that read check rows (verdict failed on main, missed runs) filter on
// RecordType == "check", so none of these new types can fire them or keep them quiet. One rule
// (main-verdict-missing, 3.3.0) fires on a workflow_run row of a pr-gate push with no check row:
// a collector row can fire it, never keep it or another rule quiet. One rule (collector-missed,
// 3.3.1) reads inbox_snapshot markers: a PASS or WARN marker keeps it quiet for that repo and
// collector only, and it can never page.
var columns = [
  { name: 'TimeGenerated', type: 'datetime' }
  { name: 'RecordType', type: 'string' }
  { name: 'schema_version', type: 'string' }
  { name: 'check_id', type: 'string' }
  { name: 'source', type: 'string' }
  { name: 'severity', type: 'string' }
  { name: 'status', type: 'string' }
  { name: 'confidence', type: 'string' }
  { name: 'alert_title', type: 'string' }
  { name: 'summary', type: 'string' }
  { name: 'component_id', type: 'string' }
  { name: 'advisory_id', type: 'string' }
  { name: 'url', type: 'string' }
  { name: 'run_url', type: 'string' }
  { name: 'dedup_key', type: 'string' }
  { name: 'page', type: 'boolean' }
  { name: 'timestamp', type: 'string' }
  { name: 'state', type: 'string' }
  { name: 'route', type: 'string' }
  { name: 'workflow', type: 'string' }
  { name: 'run_id', type: 'string' }
  { name: 'repo', type: 'string' }
  { name: 'commit', type: 'string' }
  { name: 'channel', type: 'string' }
  { name: 'outcome', type: 'string' }
  { name: 'http_status', type: 'int' }
  { name: 'error', type: 'string' }
  { name: 'retry_count', type: 'int' }
  { name: 'reason', type: 'string' }
  { name: 'mode', type: 'string' }
  { name: 'owner', type: 'string' }
  { name: 'overall', type: 'string' }
  { name: 'new_findings', type: 'int' }
  { name: 'backlog_findings', type: 'int' }
  { name: 'flip_date', type: 'string' }
  { name: 'days_left', type: 'int' }
  { name: 'suppression_id', type: 'string' }
  { name: 'finding', type: 'string' }
  { name: 'expires', type: 'string' }
  // Versions and updates (HX-VERSIONS) and the harness version on every row
  { name: 'harness_version', type: 'string' }
  { name: 'component_type', type: 'string' }
  { name: 'pinned', type: 'string' }
  { name: 'latest_version', type: 'string' }
  { name: 'days_behind', type: 'int' }
  { name: 'updated_by', type: 'string' }
  { name: 'pending_pr', type: 'string' }
  { name: 'schedule', type: 'string' }
  { name: 'last_run', type: 'string' }
  { name: 'open_prs', type: 'int' }
  { name: 'auto_merge', type: 'string' }
  // Schema 2 (harness 3.2.0): columns for the new RecordTypes below. Additive only; rows from
  // 3.1.x never set them. A repo sends them only when its Actions variable HARNESS_AZURE_SCHEMA is
  // 2 or more (setup.sh sets it after this template is deployed), because the ingestion API drops
  // fields the stream does not declare.
  { name: 'event', type: 'string' }
  { name: 'pr_number', type: 'int' }
  { name: 'duration_s', type: 'int' }
  { name: 'conclusion', type: 'string' }
  { name: 'age_days', type: 'int' }
  { name: 'kev', type: 'boolean' }
  { name: 'fix_version', type: 'string' }
  { name: 'pr_state', type: 'string' }
  { name: 'due', type: 'datetime' }
  { name: 'warnings', type: 'int' }
  { name: 'package', type: 'string' }
  { name: 'ecosystem', type: 'string' }
  { name: 'ghsa', type: 'string' }
  { name: 'cve', type: 'string' }
  { name: 'dependency_scope', type: 'string' }
  { name: 'update_error', type: 'string' }
  { name: 'issue_number', type: 'int' }
  { name: 'workflow_file', type: 'string' }
  { name: 'attempt', type: 'int' }
  { name: 'update_group', type: 'string' }
  // 3.3.0: the nightly collectors (harnesslib/collect.py). With the ERROR rename and payload 2.0
  // they make schema 3 (output schemaVersion below). A row reaching an older stream loses only these columns.
  { name: 'started_at', type: 'datetime' }
  { name: 'opened_at', type: 'datetime' }
  { name: 'merged_at', type: 'datetime' }
  { name: 'pr_status', type: 'string' }
  { name: 'head_branch', type: 'string' }
  { name: 'billable_minutes', type: 'int' }
  { name: 'row_count', type: 'int' }
]

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

resource table 'Microsoft.OperationalInsights/workspaces/tables@2022-10-01' = {
  parent: workspace
  name: tableName
  properties: {
    retentionInDays: retentionDays
    totalRetentionInDays: retentionDays
    schema: {
      name: tableName
      columns: columns
    }
  }
}

// Only when asked for (HARNESS_ACTIVITY_RETENTION_DAYS in setup.env): AzureActivity is a built-in
// table; this changes its retention only, nothing else about it.
resource activityTable 'Microsoft.OperationalInsights/workspaces/tables@2022-10-01' = if (activityRetentionDays > 0) {
  parent: workspace
  name: 'AzureActivity'
  properties: {
    retentionInDays: max(activityRetentionDays, 30)
    totalRetentionInDays: max(activityRetentionDays, 30)
  }
}

resource dcr 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: dcrName
  location: location
  tags: tags
  kind: 'Direct'
  properties: {
    streamDeclarations: {
      '${streamName}': {
        columns: columns
      }
    }
    destinations: {
      logAnalytics: [
        {
          name: 'harnessWorkspace'
          workspaceResourceId: workspace.id
        }
      ]
    }
    dataFlows: [
      {
        streams: [ streamName ]
        destinations: [ 'harnessWorkspace' ]
        transformKql: 'source'
        outputStream: streamName
      }
    ]
  }
  dependsOn: [ table ]
}

resource publisher 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(harnessPrincipalId)) {
  name: guid(dcr.id, harnessPrincipalId, monitoringMetricsPublisher)
  scope: dcr
  properties: {
    principalId: harnessPrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', monitoringMetricsPublisher)
  }
}

// Needs the Microsoft.Dashboard resource provider registered in the subscription (setup.sh does it).
module dashboard '../github/dashboards.bicep' = {
  name: 'harness-dashboard'
  params: {
    workspaceName: workspaceName
    location: location
    dashboardName: dashboardName
    healthDashboardName: healthDashboardName
    activityDashboardName: activityDashboardName
    dailyWatchRepos: dailyWatchRepos
    tags: tags
  }
  dependsOn: [ table ]
}


// ---- alert rules on harness rows -------------------------------------------------------------
//
// Event rules (W-6, verdict failed on main, critical or high finding opened) run every evaluationFrequencyMinutes and keep only rows
// ingested since the last run, over a 2-hour window, so a late row is still caught once. They are
// stateless: every new row alerts.
//
// Missed-run rules run every hour, per repo (3.3.0 final, R3-2): one repo that keeps sending rows
// no longer hides another that stopped. Azure only accepts windows of 5, 10, 15, 30, 45, 60, 120,
// 180, 240, 300, 360, 720, 1440 or 2880 minutes, and a rule's query cannot see rows older than its
// window, so both use the longest, 2 days: the newest check row per repo in that window, against
// the repo's limit (watch 10 hours, or 30 for a repo in dailyWatchRepos; nightly 26 hours). A repo
// with no row at all in the window is reported only when it is in expectedRepos (setup.sh fills
// it); a repo added with --add-repo is in that list from the next full setup run, and until then
// its alert resolves after 2 days of silence. They are stateful (autoMitigate) and split by repo:
// one alert per repo when it goes quiet, resolved by itself when its next row arrives.
// Before a listed repo's first row ever arrives (a new install, or GitHub not connected yet) its
// missed-run rule fires once and stays fired until that first row. Set missedRunRulesEnabled to
// false until part E is done if you do not want that alert.
// Overdue rules run every hour over 2 days and alert once per item (see overdueBase).

@description('false: the three missed-run rules and the collector-missed rule are created disabled (turn them on once GitHub sends rows).')
param missedRunRulesEnabled bool = true

@description('true: the three security rules (open critical or high alert, overdue item, overdue KEV item). Each costs about USD 0.50 a month (the open-alert rule follows evaluationFrequencyMinutes: USD 1.50 at 5 minutes).')
param securityRulesEnabled bool = true

var freq = 'PT${evaluationFrequencyMinutes}M'
// 3.3.0 (M29): each run looks back its period plus 5 minutes. Two runs are never exactly one
// period apart and a row is not always queryable the second it is ingested, so a window of exactly
// one period can miss a row between two runs. The price is a rare second alert for the same row.
var overlapMinutes = 5
var fresh = 'ingestion_time() > ago(${evaluationFrequencyMinutes + overlapMinutes}m)'

// Overdue items (vuln_alert rows from EST-07 each night, advisory_item rows from each advisory
// watch run; finding_issue has a column and no producer yet) carry a due date and a stable
// dedup_key, and are sent again as a fresh snapshot row while the item is open. Rows are append-only, so the rule looks at the latest row per item, keeps it only when
// it is still Open and past due, and alerts when the first row that was already past due when it
// was written arrived in the last hour: one alert per item when it becomes overdue, none on the
// following snapshots. It depends on those re-sent snapshots: a 2-day window is the longest Azure
// allows for an hourly rule.
var overdueBase = '${tableName} | where TimeGenerated > ago(2d) and isnotempty(dedup_key) and isnotnull(due) | extend ingested = ingestion_time(), overdue_when_sent = due < TimeGenerated | summarize arg_max(TimeGenerated, state, due, kev, RecordType, severity, package, ghsa, advisory_id, check_id, issue_number), first_overdue = minif(ingested, overdue_when_sent) by repo, dedup_key | where state == "Open" and due < now() and first_overdue > ago(${60 + overlapMinutes}m)'

// Missed-run rules (3.3.0 final, R3-2): the newest completed check row of a workflow per repo in 2
// days, plus every expected repo with no row (repo names in lower case, as GitHub ignores case);
// kept when that is older than the repo's limit in hours. Each rule ends with a TimeGenerated
// column, which a log alert split by a dimension may bin on.
// 3.3.1 (AZ-8): a run counts only when its overall is PASS, FAIL or BASELINE, as the dashboards'
// "Late workflows" and Heartbeat (dashboards/build_dashboard.py COMPLETED). A nightly or watch that
// ends in ERROR every run is late, not run: an expired reader token alerts once its limit is past,
// instead of one finding-opened alert on the first night and silence after.
var completed = '("PASS", "FAIL", "BASELINE")'
var expectedList = string(expectedRepos)
var dailyList = string(dailyWatchRepos)

var rules = [
  {
    legacy: 'harness-w6-kev-page'
    suffix: 'w6-exploited-vulnerability'
    display: 'Security harness: actively exploited vulnerability in something we run (W-6, page)'
    severity: 0
    actionGroup: pageActionGroupId
    query: '${tableName} | where ${fresh} | where RecordType == "alert" and route == "page" and status == "FAIL" and state == "Open"'
    window: 'PT2H'
    frequency: freq
    stateful: false
    enabled: true
    deploy: true
  }
  {
    legacy: 'harness-watch-missed'
    suffix: 'advisory-watch-missed'
    display: 'Security harness: advisory watch has not completed a run (PASS, FAIL or BASELINE) for 10 hours'
    severity: 2
    actionGroup: notifyActionGroupId
    query: 'union (${tableName} | where TimeGenerated > ago(2d) and RecordType == "check" and workflow == "advisory-watch" and isnotempty(repo) | summarize newest = maxif(TimeGenerated, overall in ${completed}) by repo = tolower(repo)), (print repo = dynamic(${expectedList}) | mv-expand repo to typeof(string) | where isnotempty(repo) | extend repo = tolower(repo), newest = datetime(null)) | summarize newest = max(newest) by repo | extend max_hours = iff(repo in~ (dynamic(${dailyList})), 30, 10) | where isnull(newest) or newest < now() - max_hours * 1h | extend TimeGenerated = now()'
    window: 'P2D'
    frequency: 'PT1H'
    stateful: true
    byRepo: true
    enabled: missedRunRulesEnabled
    deploy: true
  }
  {
    legacy: 'harness-nightly-missed'
    suffix: 'nightly-check-missed'
    display: 'Security harness: nightly check has not completed a run (PASS, FAIL or BASELINE) for 26 hours'
    severity: 2
    actionGroup: notifyActionGroupId
    query: 'union (${tableName} | where TimeGenerated > ago(2d) and RecordType == "check" and workflow == "nightly-estate" and isnotempty(repo) | summarize newest = maxif(TimeGenerated, overall in ${completed}) by repo = tolower(repo)), (print repo = dynamic(${expectedList}) | mv-expand repo to typeof(string) | where isnotempty(repo) | extend repo = tolower(repo), newest = datetime(null)) | summarize newest = max(newest) by repo | extend max_hours = 26 | where isnull(newest) or newest < now() - max_hours * 1h | extend TimeGenerated = now()'
    window: 'P2D'
    frequency: 'PT1H'
    stateful: true
    byRepo: true
    enabled: missedRunRulesEnabled
    deploy: true
  }
  {
    // 3.3.1 (AZ-2): a nightly collector (security_pr: Dependabot pull requests, workflow_run:
    // Actions runs and gate archives) with no PASS or WARN marker for 26 hours, per repo and
    // collector. Every repo that sent nightly check rows in 2 days, plus every expected repo, is
    // expected to send both markers. It catches a collector that could not read GitHub (ERROR
    // marker) and a collect-send that delivered nothing (no marker: federated credential or DCR
    // role removed, schema too old, job skipped). main-verdict-missing reads the runs collector's
    // rows, so without this rule that guard would go quiet together with its feed. WARN is a
    // partial run that sent rows (the runs collector's budget ran out), so it counts as delivered.
    // Stateful, split by repo, notify group (never a page), like the missed-run rules.
    legacy: 'harness-collector-missed'
    suffix: 'collector-missed'
    display: 'Security harness: a nightly collector has sent no PASS or WARN marker for 26 hours (dashboards stale)'
    severity: 2
    actionGroup: notifyActionGroupId
    query: 'union (${tableName} | where TimeGenerated > ago(2d) and RecordType == "check" and workflow == "nightly-estate" and isnotempty(repo) | summarize by repo = tolower(repo)), (print repo = dynamic(${expectedList}) | mv-expand repo to typeof(string) | where isnotempty(repo) | extend repo = tolower(repo)) | summarize by repo | extend source = dynamic(["security_pr", "workflow_run"]) | mv-expand source to typeof(string) | join kind=leftouter (${tableName} | where TimeGenerated > ago(2d) and RecordType == "inbox_snapshot" and outcome in ("PASS", "WARN") and isnotempty(repo) | summarize newest = max(TimeGenerated) by repo = tolower(repo), source) on repo, source | where isnull(newest) or newest < now() - 26h | project repo, source, newest | extend TimeGenerated = now()'
    window: 'P2D'
    frequency: 'PT1H'
    stateful: true
    byRepo: true
    enabled: missedRunRulesEnabled
    deploy: true
  }
  {
    // A push to main whose gate run sent no result (3.3.0 fix M15): the nightly collector's
    // workflow_run row for a completed pr-gate push run, with no check row of that run. notify sends
    // HX-RESULTS ERROR itself when the verdict archive is missing; this catches the run whose notify
    // job did not send at all (cancelled, runner lost, Azure refused). The only rule a collector row
    // can fire: it reads workflow_run rows to fire and check rows to stay quiet, so a collector row
    // can never keep it (or any other rule) quiet, and it goes to the notify group, never a page.
    // Fires once per run: when its workflow_run row first arrives (the window overlaps). Push runs
    // are never cancelled by concurrency (pr-gate.yml), so a missing result is never a superseded
    // run. Seen after the next nightly (collect-runs), so within a day of the push; a run started up
    // to 47 hours ago still counts (3.3.0 final, R3-15), so its row arriving one missed collector
    // night late is caught, and its check rows are still inside the 2-day window.
    legacy: 'harness-gate-result-missing'
    suffix: 'main-verdict-missing'
    display: 'Security harness: a push to main has no gate result (verdict job did not report)'
    severity: 2
    actionGroup: notifyActionGroupId
    query: '${tableName} | where TimeGenerated > ago(2d) | where RecordType == "workflow_run" and workflow == "pr-gate" and event == "push" and started_at > ago(47h) | summarize first_seen = min(ingestion_time()), arg_max(TimeGenerated, started_at, conclusion, run_url) by repo, run_id | join kind=leftanti (${tableName} | where TimeGenerated > ago(2d) | where RecordType == "check" and workflow == "pr-gate" | distinct repo, run_id) on repo, run_id | where first_seen > ago(${60 + overlapMinutes}m)'
    window: 'P2D'
    frequency: 'PT1H'
    stateful: false
    enabled: missedRunRulesEnabled
    deploy: true
  }
  {
    // Check rows from pushes to main only: pull request data uses its own RecordTypes (pr_run,
    // pr_check), and rows from before 3.2.0 have no event.
    legacy: 'harness-verdict-failed-main'
    suffix: 'main-verdict-failed'
    display: 'Security harness: main branch verdict failed (deploys held)'
    severity: 2
    actionGroup: notifyActionGroupId
    query: '${tableName} | where ${fresh} | where RecordType == "check" and workflow == "pr-gate" and (isempty(event) or event == "push") and overall in ("FAIL", "ERROR", "CONFIG_ERROR") | summarize arg_max(TimeGenerated, *) by run_id'
    window: 'PT2H'
    frequency: freq
    stateful: false
    enabled: true
    deploy: true
  }
  {
    // A critical or high finding from the nightly or the advisory watch, the first time it is sent
    // or when it changes: notify() sends an unchanged open finding again with route "summary", and
    // a page-route finding is W-6's. pr-gate is left out: a failing main already fires the verdict
    // rule above for the same run. 3.3.0 final (R3-11): also a scheduled check in ERROR (any
    // severity), the first time it is sent: without it an expired reader token reached no Azure
    // rule, and nobody at all when no Teams webhook is set.
    legacy: 'harness-alert-open'
    suffix: 'finding-opened'
    display: 'Security harness: critical or high finding opened, or a scheduled check in ERROR (notify)'
    severity: 1
    actionGroup: notifyActionGroupId
    query: '${tableName} | where ${fresh} | where RecordType == "alert" and ((severity in ("critical", "high") and status == "FAIL") or status == "ERROR") and state == "Open" and route == "teams" and workflow != "pr-gate" | project TimeGenerated, repo, workflow, check_id, status, severity, advisory_id, component_id, alert_title, run_url'
    window: 'PT2H'
    frequency: freq
    stateful: false
    enabled: true
    deploy: securityRulesEnabled
  }
  {
    legacy: 'harness-overdue'
    suffix: 'item-overdue'
    display: 'Security harness: security item past its due date (notify)'
    severity: 2
    actionGroup: notifyActionGroupId
    query: '${overdueBase} | where isnull(kev) or kev == false'
    window: 'P2D'
    frequency: 'PT1H'
    stateful: false
    enabled: true
    deploy: securityRulesEnabled
  }
  {
    legacy: 'harness-overdue-kev'
    suffix: 'exploited-vulnerability-overdue'
    display: 'Security harness: actively exploited vulnerability past its due date (page)'
    severity: 0
    actionGroup: pageActionGroupId
    query: '${overdueBase} | where kev == true'
    window: 'P2D'
    frequency: 'PT1H'
    stateful: false
    enabled: true
    deploy: securityRulesEnabled
  }
]

resource alertRules 'Microsoft.Insights/scheduledQueryRules@2023-03-15-preview' = [for r in rules: if (r.deploy && !empty(r.actionGroup)) {
  name: ruleNameStyle == 'legacy' ? r.legacy : 'alert-${installStem}-${r.suffix}'
  location: location
  tags: tags
  properties: {
    displayName: r.display
    severity: r.severity
    enabled: r.enabled
    scopes: [ workspace.id ]
    evaluationFrequency: r.frequency
    windowSize: r.window
    criteria: {
      allOf: [
        {
          query: r.query
          timeAggregation: 'Count'
          // Missed-run rules: one alert per repo, each resolved on its own (3.3.0 final, R3-2).
          dimensions: contains(r, 'byRepo') ? [
            {
              name: 'repo'
              operator: 'Include'
              values: [ '*' ]
            }
          ] : []
          operator: 'GreaterThan'
          threshold: 0
          failingPeriods: {
            numberOfEvaluationPeriods: 1
            minFailingPeriodsToAlert: 1
          }
        }
      ]
    }
    autoMitigate: r.stateful
    actions: {
      actionGroups: [ r.actionGroup ]
    }
  }
  dependsOn: [ table ]
}]

@description('Set as repo variable AZURE_MONITOR_DCR_ENDPOINT.')
output dcrEndpoint string = dcr.properties.endpoints.logsIngestion

@description('Set as repo variable AZURE_MONITOR_DCR_ID (the immutable id, dcr-...).')
output dcrImmutableId string = dcr.properties.immutableId

output dcrResourceId string = dcr.id

@description('Schema level of HarnessResults_CL and the DCR stream. setup.sh copies it to the Actions variable HARNESS_AZURE_SCHEMA of each connected repo; rows of a newer schema are sent only when it is high enough.')
output schemaVersion int = 3
output dashboardId string = dashboard.outputs.dashboardId
output healthDashboardId string = dashboard.outputs.healthDashboardId
output activityDashboardId string = dashboard.outputs.activityDashboardId
