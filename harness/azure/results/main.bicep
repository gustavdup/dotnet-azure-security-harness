// Harness results in Azure Monitor: the HarnessResults_CL table, a Direct-kind data collection
// rule (no data collection endpoint needed; VERIFY in the target region), the Monitoring Metrics
// Publisher role on that DCR for the harness identity, the harness dashboard (Azure Monitor
// dashboards with Grafana, module ../grafana/dashboard.bicep), and alert rules on the harness rows
// (wake-up item W-6 and the missed-run alerts).
//
// Deploy into the resource group that holds the Log Analytics workspace. harness/azure/setup.sh
// does it for you; by hand (copy the example parameters first, never edit the committed file):
//   cp harness/azure/results/main.parameters.example.json ~/harness.parameters.json
//   az deployment group create --subscription <sub> -g <rg> -f harness/azure/results/main.bicep -p @$HOME/harness.parameters.json
// Nothing here is deployed by GitHub Actions.

targetScope = 'resourceGroup'

@description('Name of the existing Log Analytics workspace (same one harness/azure/alerts/ sends to).')
param workspaceName string

@description('Region for the DCR, dashboard and alert rules. Must match the workspace region.')
param location string = resourceGroup().location

@description('Principal (object) id of the user-assigned managed identity that GitHub Actions logs in as. Empty: no role assignment.')
param harnessPrincipalId string = ''

@description('Resource id of ag-harness-page (from harness/azure/alerts/). Empty: the W-6 page rule is not created.')
param pageActionGroupId string = ''

@description('Resource id of ag-harness-notify (from harness/azure/alerts/). Empty: the notify rules are not created.')
param notifyActionGroupId string = ''

@description('Days to keep HarnessResults_CL rows. 30 days of retention are included in the ingestion price; longer costs extra.')
@minValue(30)
param retentionDays int = 30

@description('How often the event rule (W-6) and the verdict rule run, in minutes. 5: about USD 1.50 per rule per month. 15: about USD 0.50, alerts up to 15 minutes later.')
@allowed([ 5, 10, 15 ])
param evaluationFrequencyMinutes int = 5

var tableName = 'HarnessResults_CL'
var streamName = 'Custom-${tableName}'
var monitoringMetricsPublisher = '3913510d-42f4-4e42-8a64-420c390055eb'

// Columns: the alert payload schema 1.0 (harness/github/advisory-watch/alert-payload.schema.json), the
// envelope (RecordType, state, route, workflow, run_id, repo, commit), delivery records and the
// dashboard rows (check, warn_gate, suppression_expiring, version_component, update_job, token_expiry).
// Reserved names: custom tables refuse 'title' and 'latest' ("invalid or reserved"), and the
// system columns (TenantId, Type, _ResourceId, anything starting with '_'). The harness sends the
// payload's title as alert_title and a component's latest release as latest_version
// (harnesslib/notify.py AZURE_COLUMN_RENAMES), so the DCR needs no rename transform.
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
]

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

resource table 'Microsoft.OperationalInsights/workspaces/tables@2022-10-01' = {
  parent: workspace
  name: tableName
  properties: {
    retentionInDays: retentionDays
    schema: {
      name: tableName
      columns: columns
    }
  }
}

resource dcr 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: 'dcr-harness-results'
  location: location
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
module dashboard '../grafana/dashboard.bicep' = {
  name: 'harness-dashboard'
  params: {
    workspaceName: workspaceName
    location: location
  }
  dependsOn: [ table ]
}


// ---- alert rules on harness rows -------------------------------------------------------------
//
// Event rules (W-6, verdict failed on main) run every evaluationFrequencyMinutes and keep only rows
// ingested since the last run, over a 2-hour window, so a late row is still caught once. They are
// stateless: every new row alerts.
//
// Missed-run rules run every hour. Azure only accepts windows of 5, 10, 15, 30, 45, 60, 120, 180,
// 240, 300, 360, 720, 1440 or 2880 minutes, and a rule's query cannot see rows older than its
// window, so each window is the first allowed value at or above the query's lookback (10 hours:
// 12 hours; 26 hours: 2 days). They are stateful (autoMitigate): one alert when the workflow goes
// quiet, resolved by itself when its next row arrives, no repeat every hour.
// Before a workflow's first row ever arrives (a new install, or GitHub not connected yet) its
// missed-run rule fires once and stays fired until that first row. Set missedRunRulesEnabled to
// false until part E is done if you do not want that alert.

@description('false: the two missed-run rules are created disabled (turn them on once GitHub sends rows).')
param missedRunRulesEnabled bool = true

var freq = 'PT${evaluationFrequencyMinutes}M'
var fresh = 'ingestion_time() > ago(${evaluationFrequencyMinutes}m)'

var rules = [
  {
    name: 'harness-w6-kev-page'
    display: 'W-6 KEV match on a component we run (harness page row)'
    severity: 0
    actionGroup: pageActionGroupId
    query: '${tableName} | where ${fresh} | where RecordType == "alert" and route == "page" and status == "FAIL" and state == "Open"'
    window: 'PT2H'
    frequency: freq
    stateful: false
    enabled: true
  }
  {
    name: 'harness-watch-missed'
    display: 'Advisory watch: no completed run in 10 hours'
    severity: 2
    actionGroup: notifyActionGroupId
    query: '${tableName} | where RecordType == "check" and workflow == "advisory-watch" and TimeGenerated > ago(10h) | summarize n = count() | where n == 0'
    window: 'PT12H'
    frequency: 'PT1H'
    stateful: true
    enabled: missedRunRulesEnabled
  }
  {
    name: 'harness-nightly-missed'
    display: 'Nightly estate check: no completed run in 26 hours'
    severity: 2
    actionGroup: notifyActionGroupId
    query: '${tableName} | where RecordType == "check" and workflow == "nightly-estate" and TimeGenerated > ago(26h) | summarize n = count() | where n == 0'
    window: 'P2D'
    frequency: 'PT1H'
    stateful: true
    enabled: missedRunRulesEnabled
  }
  {
    name: 'harness-verdict-failed-main'
    display: 'pr-gate verdict failed on main (deploys are held)'
    severity: 2
    actionGroup: notifyActionGroupId
    query: '${tableName} | where ${fresh} | where RecordType == "check" and workflow == "pr-gate" and overall in ("FAIL", "INFRA", "CONFIG_ERROR") | summarize arg_max(TimeGenerated, *) by run_id'
    window: 'PT2H'
    frequency: freq
    stateful: false
    enabled: true
  }
]

resource alertRules 'Microsoft.Insights/scheduledQueryRules@2023-03-15-preview' = [for r in rules: if (!empty(r.actionGroup)) {
  name: r.name
  location: location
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
output dashboardId string = dashboard.outputs.dashboardId
