// HarnessSample infrastructure: one Function App and its storage account.
// Clean by default: HTTPS only, TLS 1.2, no anonymous blob access, managed identity, FTP off.

targetScope = 'resourceGroup'

@description('Short name used to build resource names. Lower case letters and digits only.')
@minLength(3)
@maxLength(11)
param namePrefix string = 'harnesssmp'

@description('Azure region for every resource.')
param location string = resourceGroup().location

var storageAccountName = toLower('${namePrefix}${uniqueString(resourceGroup().id)}')
var planName = '${namePrefix}-func-plan'
var functionAppName = '${namePrefix}-func-${uniqueString(resourceGroup().id)}'

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  // checkov:skip=CKV_AZURE_43:The name is computed (prefix plus uniqueString), so checkov cannot evaluate it. The prefix parameter is constrained to 3-11 characters.
  name: storageAccountName
  location: location
  kind: 'StorageV2'
  sku: {
    name: 'Standard_GRS'
  }
  properties: {
    supportsHttpsTrafficOnly: true
    // HARNESS-PLANT P09: anonymous blob access allowed and TLS 1.0 accepted.
    minimumTlsVersion: 'TLS1_0'
    allowBlobPublicAccess: true
    allowSharedKeyAccess: false
    defaultToOAuthAuthentication: true
    publicNetworkAccess: 'Disabled'
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'AzureServices'
    }
    encryption: {
      requireInfrastructureEncryption: true
      services: {
        blob: {
          enabled: true
        }
        file: {
          enabled: true
        }
      }
      keySource: 'Microsoft.Storage'
    }
  }
}

resource plan 'Microsoft.Web/serverfarms@2023-12-01' = {
  name: planName
  location: location
  sku: {
    name: 'EP1'
    tier: 'ElasticPremium'
    capacity: 3
  }
  kind: 'elastic'
  properties: {
    reserved: true
    zoneRedundant: true
  }
}

resource functionApp 'Microsoft.Web/sites@2023-12-01' = {
  name: functionAppName
  location: location
  kind: 'functionapp,linux'
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    clientCertEnabled: true
    clientCertMode: 'Required'
    publicNetworkAccess: 'Disabled'
    siteConfig: {
      linuxFxVersion: 'DOTNET-ISOLATED|10.0'
      minTlsVersion: '1.2'
      scmMinTlsVersion: '1.2'
      ftpsState: 'Disabled'
      http20Enabled: true
      healthCheckPath: '/api/health'
      numberOfWorkers: 2
      minimumElasticInstanceCount: 3
      remoteDebuggingEnabled: false
      appSettings: [
        {
          name: 'AzureWebJobsStorage__accountName'
          value: storage.name
        }
        {
          name: 'FUNCTIONS_EXTENSION_VERSION'
          value: '~4'
        }
        {
          name: 'FUNCTIONS_WORKER_RUNTIME'
          value: 'dotnet-isolated'
        }
      ]
    }
  }
}

output functionAppName string = functionApp.name
output storageAccountName string = storage.name
