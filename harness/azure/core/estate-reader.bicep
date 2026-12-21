// The read-only estate identity (3.4.0, plan 8.4, step core-reader, deployment harness-core-reader).
// A second user-assigned identity, separate from the row-writing id-<stem>-github: it has ONE federated
// credential (the harness repo's estate environment, limited to the default branch by setup.sh before
// this deploys) and only read roles. It writes nothing. The Entra diagnostic settings read
// (/providers/Microsoft.aadiam) is not here: only a Global Administrator with elevated access can grant
// it, so setup.sh prints that assignment instead.
// Tags are set here (Group V): never by a separate tags write, which pages W-4.

param location string = resourceGroup().location
param identityName string
param tags object

@description('Federated credential name and subject (repo:OWNER/REPO:environment:ENV, from repo-baseline oidc).')
param credentialName string
param credentialSubject string

@description('Log Analytics workspace in this resource group (EST-08 reads its tables): Log Analytics Reader.')
param workspaceName string

@description('Install stem: keeps the subscription-scope nested deployment name unique per install.')
param stem string

@description('FortiGate configuration backups (EST-04): Storage Blob Data Reader on this one container. Empty: no storage role.')
param backupStorageAccountName string = ''
param backupContainerName string = ''
param backupStorageSubscriptionId string = subscription().subscriptionId
param backupStorageResourceGroup string = resourceGroup().name

var logAnalyticsReader = '73c42c96-874c-492b-b04d-ab87d138a893'
var monitoringReader = '43d0d8ad-25c7-4714-9337-8ba259a9fe05'

resource reader 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: identityName
  location: location
  tags: tags
}

resource credential 'Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials@2023-01-31' = {
  parent: reader
  name: credentialName
  properties: {
    issuer: 'https://token.actions.githubusercontent.com'
    subject: credentialSubject
    audiences: [ 'api://AzureADTokenExchange' ]
  }
}

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

// EST-08: the AzureActivity and AuditLogs row counts.
resource workspaceRead 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(workspace.id, reader.id, logAnalyticsReader)
  scope: workspace
  properties: {
    principalId: reader.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', logAnalyticsReader)
  }
}

// EST-08: the subscription's diagnostic settings (the Activity Log export).
module subscriptionRead '../notify/modules/subscription-role.bicep' = {
  name: 'harness-core-reader-${stem}-sub'
  scope: subscription()
  params: {
    principalId: reader.properties.principalId
    roleDefinitionId: monitoringReader
  }
}

// EST-04: the FortiGate backups, one container only.
module backupRead 'modules/blob-container-reader.bicep' = if (!empty(backupStorageAccountName)) {
  name: 'harness-core-reader-${stem}-backups'
  scope: resourceGroup(backupStorageSubscriptionId, backupStorageResourceGroup)
  params: {
    storageAccountName: backupStorageAccountName
    containerName: backupContainerName
    principalId: reader.properties.principalId
  }
}

output clientId string = reader.properties.clientId
output principalId string = reader.properties.principalId
output identityId string = reader.id
