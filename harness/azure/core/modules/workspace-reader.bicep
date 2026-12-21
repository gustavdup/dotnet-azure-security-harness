// Log Analytics Reader on the harness workspace (3.4.0, step core-reader: EST-08 counts AzureActivity and AuditLogs rows).
// A module so the assignment name carries the principal id: a recreated identity gets a new assignment
// instead of colliding with an orphaned one (RoleAssignmentUpdateNotPermitted).

param workspaceName string
param principalId string

var logAnalyticsReader = '73c42c96-874c-492b-b04d-ab87d138a893'

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

resource ra 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(workspace.id, principalId, logAnalyticsReader)
  scope: workspace
  properties: {
    principalId: principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', logAnalyticsReader)
  }
}
