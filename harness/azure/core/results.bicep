// Harness results in Azure Monitor (step core, deployment harness-core): the HarnessResults_CL
// table, a Direct-kind data collection rule (no data collection endpoint needed; VERIFY in the target
// region) and, when harnessPrincipalId is set, the Monitoring Metrics Publisher role on that DCR.
// The alert rules on harness rows are in ../github/alerts.bicep, the dashboards in
// ../github/dashboards.bicep, the action groups in ../notify/notify.bicep (3.4.0).
//
// Deploy into the resource group that holds the Log Analytics workspace. harness/azure/setup.sh core
// does it for you; by hand (copy the example parameters first, never edit the committed file):
//   cp harness/azure/core/results.parameters.example.json ~/harness.parameters.json
//   az deployment group create --subscription <sub> -g <rg> -n harness-core -f harness/azure/core/results.bicep -p @$HOME/harness.parameters.json
// Nothing here is deployed by GitHub Actions.

targetScope = 'resourceGroup'

@description('Name of the existing Log Analytics workspace (log-<stem>; created by setup.sh core).')
param workspaceName string

@description('Region for the DCR. Must match the workspace region.')
param location string = resourceGroup().location

@description('Principal (object) id of the user-assigned managed identity that GitHub Actions logs in as. Empty: no role assignment (setup.sh assigns it with az role assignment create).')
param harnessPrincipalId string = ''

@description('Days HarnessResults_CL rows stay queryable (interactive retention, table level; also its total retention). The first 31 days are included in the ingestion price; each GB kept longer costs about USD 0.10 a month (VERIFY for your region). Harness rows are small: well under 1 GB a year per repo.')
@minValue(30)
@maxValue(730)
param retentionDays int = 365

@description('Data collection rule name (dcr-<stem>-results). Changing it on an existing install creates a new DCR with a new immutable id (AZURE_MONITOR_DCR_ID changes in every repo).')
param dcrName string

@description('Tags on the DCR: workload, harness-install, harness-part=core, managed-by, harness-version (setup.sh: lib/names.sh tags_json core).')
param tags object = {}

@description('Revision of step core that this deployment is (setup-questions.json steps[core].revision). Recorded as an output, so upgrade can tell whether the shipped revision is newer.')
param stepRevision int = 0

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
// Schema 4 (4.0.0) adds the self-improvement rows (harnesslib/collect.py SI_COLUMNS):
//   self_improve_event   one row per step of a task (plan 4.7): issue_number, pr_number, dedup_key (the
//                        task's fingerprint), category, stage, actor, provider, model, effort,
//                        effort_honoured, attempt, outcome, reason, check_id, prompt_sha256, prompt_bytes,
//                        spend_usd, spend_estimated, minutes
//   self_improve_status  one row per repo per night, sent when the switch is off too: switch_state,
//                        switch_reason, provider, code_engine, start_policy, open_tasks, waiting, working,
//                        needs_human, snoozed, dismissed, stops_7d, auto_starts_today, open_agent_prs,
//                        spend_day_usd, spend_month_usd, last_run, outcome
//   self_improve_drill   one row per scheduled drill: drill, check_id, outcome (blocked, not_blocked,
//                        error), reason
// None of them carries due, route, page or state, so the overdue and paging rules cannot match them;
// the rules SI-1 to SI-5 in ../github/alerts.bicep read them.
// The rules in ../github/alerts.bicep that read check rows (verdict failed on main, missed runs) filter on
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
  // 4.0.0 (schema 4): the self-improvement rows (harnesslib/collect.py SI_COLUMNS, sent by
  // `python -m harnesslib.collect si-send`). The status row's switch is stored as switch_state.
  { name: 'category', type: 'string' }
  { name: 'stage', type: 'string' }
  { name: 'actor', type: 'string' }
  { name: 'provider', type: 'string' }
  { name: 'model', type: 'string' }
  { name: 'effort', type: 'string' }
  { name: 'effort_honoured', type: 'boolean' }
  { name: 'prompt_sha256', type: 'string' }
  { name: 'prompt_bytes', type: 'int' }
  { name: 'spend_usd', type: 'real' }
  { name: 'spend_estimated', type: 'boolean' }
  { name: 'minutes', type: 'int' }
  { name: 'switch_state', type: 'string' }
  { name: 'switch_reason', type: 'string' }
  { name: 'code_engine', type: 'string' }
  { name: 'start_policy', type: 'string' }
  { name: 'open_tasks', type: 'int' }
  { name: 'waiting', type: 'int' }
  { name: 'working', type: 'int' }
  { name: 'needs_human', type: 'int' }
  { name: 'snoozed', type: 'int' }
  { name: 'dismissed', type: 'int' }
  { name: 'stops_7d', type: 'int' }
  { name: 'auto_starts_today', type: 'int' }
  { name: 'open_agent_prs', type: 'int' }
  { name: 'spend_day_usd', type: 'real' }
  { name: 'spend_month_usd', type: 'real' }
  { name: 'drill', type: 'string' }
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

@description('Set as repo variable AZURE_MONITOR_DCR_ENDPOINT.')
output dcrEndpoint string = dcr.properties.endpoints.logsIngestion

@description('Set as repo variable AZURE_MONITOR_DCR_ID (the immutable id, dcr-...).')
output dcrImmutableId string = dcr.properties.immutableId

output dcrResourceId string = dcr.id

@description('Schema level of HarnessResults_CL and the DCR stream. setup.sh copies it to the Actions variable HARNESS_AZURE_SCHEMA of each connected repo; rows of a newer schema are sent only when it is high enough.')
output schemaVersion int = 4

@description('The revision of step core this deployment is (param stepRevision).')
output stepRevision int = stepRevision
