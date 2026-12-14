// Subscription Activity Log -> Log Analytics (table AzureActivity). One per subscription.
//   az deployment sub create -l <region> -f harness/azure/alerts/activity-log.bicep -p workspaceId=<workspace resource id>
targetScope = 'subscription'

@description('Resource id of the Log Analytics workspace.')
param workspaceId string

resource activity 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'harness-activity-log'
  properties: {
    workspaceId: workspaceId
    logs: [for c in [ 'Administrative', 'Security', 'Policy', 'Alert', 'ServiceHealth', 'Recommendation', 'Autoscale', 'ResourceHealth' ]: {
      category: c
      enabled: true
    }]
  }
}
