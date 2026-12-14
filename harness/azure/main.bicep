// Harness results in Azure Monitor: the HarnessResults_CL table, a Direct-kind data collection
// rule (no data collection endpoint needed; VERIFY in the target region), the Monitoring Metrics
// Publisher role on that DCR for the harness identity, the one Workbook, and alert rules on the
// harness rows (wake-up item W-6 and the missed-run alerts).
//
// Deploy into the resource group that holds the Log Analytics workspace (see harness/README.md):
//   az deployment group create -g <rg> -f harness/azure/main.bicep -p @harness/azure/main.parameters.json
// Nothing here is deployed by GitHub Actions.

targetScope = 'resourceGroup'

@description('Name of the existing Log Analytics workspace (same one azure-monitoring/ sends to).')
param workspaceName string

@description('Region for the DCR, workbook and alert rules. Must match the workspace region.')
param location string = resourceGroup().location

@description('Principal (object) id of the user-assigned managed identity that GitHub Actions logs in as. Empty: no role assignment.')
param harnessPrincipalId string = ''

@description('Resource id of ag-harness-page (from azure-monitoring/). Empty: the W-6 page rule is not created.')
param pageActionGroupId string = ''

@description('Resource id of ag-harness-notify (from azure-monitoring/). Empty: the notify rules are not created.')
param notifyActionGroupId string = ''

@description('Days to keep HarnessResults_CL rows.')
@minValue(30)
param retentionDays int = 90

var tableName = 'HarnessResults_CL'
var streamName = 'Custom-${tableName}'
var monitoringMetricsPublisher = '3913510d-42f4-4e42-8a64-420c390055eb'

// Columns: the alert payload schema 1.0 (tools/advisory-watch/alert-payload.schema.json), the
// envelope (RecordType, state, route, workflow, run_id, repo, commit), delivery records and the
// dashboard rows (check, warn_gate, suppression_expiring, version_component, update_job, token_expiry).
var columns = [
  { name: 'TimeGenerated', type: 'datetime' }
  { name: 'RecordType', type: 'string' }
  { name: 'schema_version', type: 'string' }
  { name: 'check_id', type: 'string' }
  { name: 'source', type: 'string' }
  { name: 'severity', type: 'string' }
  { name: 'status', type: 'string' }
  { name: 'confidence', type: 'string' }
  { name: 'title', type: 'string' }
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
  { name: 'latest', type: 'string' }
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

resource workbook 'Microsoft.Insights/workbooks@2023-06-01' = {
  name: guid(resourceGroup().id, 'harness-workbook')
  location: location
  kind: 'shared'
  properties: {
    displayName: 'Security harness'
    category: 'workbook'
    sourceId: workspace.id
    serializedData: loadTextContent('workbook/workbook.json')
  }
}

// ---- alert rules on harness rows -------------------------------------------------------------

var rules = [
  {
    name: 'harness-w6-kev-page'
    display: 'W-6 KEV match on a component we run (harness page row)'
    severity: 0
    actionGroup: pageActionGroupId
    query: '${tableName} | where ingestion_time() > ago(5m) | where RecordType == "alert" and route == "page" and status == "FAIL" and state == "Open"'
    window: 'PT2H'
    frequency: 'PT5M'
  }
  {
    name: 'harness-watch-missed'
    display: 'Advisory watch: no completed run in 10 hours'
    severity: 2
    actionGroup: notifyActionGroupId
    query: '${tableName} | where RecordType == "check" and workflow == "advisory-watch" and TimeGenerated > ago(10h) | summarize n = count() | where n == 0'
    window: 'PT10H'
    frequency: 'PT1H'
  }
  {
    name: 'harness-nightly-missed'
    display: 'Nightly estate check: no completed run in 26 hours'
    severity: 2
    actionGroup: notifyActionGroupId
    query: '${tableName} | where RecordType == "check" and workflow == "nightly-estate" and TimeGenerated > ago(26h) | summarize n = count() | where n == 0'
    window: 'P1D'
    frequency: 'PT1H'
  }
  {
    name: 'harness-verdict-failed-main'
    display: 'pr-gate verdict failed on main (deploys are held)'
    severity: 2
    actionGroup: notifyActionGroupId
    query: '${tableName} | where ingestion_time() > ago(15m) | where RecordType == "check" and workflow == "pr-gate" and overall in ("FAIL", "INFRA", "CONFIG_ERROR") | summarize arg_max(TimeGenerated, *) by run_id'
    window: 'PT2H'
    frequency: 'PT15M'
  }
]

resource alertRules 'Microsoft.Insights/scheduledQueryRules@2023-03-15-preview' = [for r in rules: if (!empty(r.actionGroup)) {
  name: r.name
  location: location
  properties: {
    displayName: r.display
    severity: r.severity
    enabled: true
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
    autoMitigate: false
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
output workbookId string = workbook.id
