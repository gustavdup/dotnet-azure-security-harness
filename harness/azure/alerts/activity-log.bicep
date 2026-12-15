// Subscription Activity Log -> Log Analytics (table AzureActivity). One per harness install and subscription.
//   az deployment sub create -l <region> -f harness/azure/alerts/activity-log.bicep -p workspaceId=<workspace resource id> \
//     settingName=harness-activity-log-<resource group>-<workspace>
// The name is per install: a second install in the same subscription must not reuse (and so
// redirect) the first one's setting. harness/azure/setup.sh refuses to repoint an existing one.
targetScope = 'subscription'

@description('Resource id of the Log Analytics workspace.')
param workspaceId string

@description('Name of the subscription diagnostic setting (one per install; setup.sh: ACTIVITY_LOG_SETTING).')
param settingName string = 'harness-activity-log'

resource activity 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: settingName
  properties: {
    workspaceId: workspaceId
    logs: [for c in [ 'Administrative', 'Security', 'Policy', 'Alert', 'ServiceHealth', 'Recommendation', 'Autoscale', 'ResourceHealth' ]: {
      category: c
      enabled: true
    }]
  }
}
