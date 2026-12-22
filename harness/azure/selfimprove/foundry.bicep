// Optional (4.0.0, plan 3.2, decision D2): Claude in Microsoft Foundry for self-improvement provider
// `foundry`. Built and shown with what-if only (harness/azure/setup.sh plan self-improve-foundry);
// 4.0.0 never deploys it: the owner approves the cost first (pay-as-you-go through Azure Marketplace).
//
// What it would create: one AI Services account with local (key) auth off, so no key exists to store;
// one Claude model deployment; and the role Cognitive Services User on that account for the identity
// the self-improvement workflow signs in with through OIDC (variables HARNESS_SI_AZURE_CLIENT_ID,
// HARNESS_SI_FOUNDRY_RESOURCE). Nothing else in the resource group is read or changed.

@description('AI Services account name; also its endpoint subdomain (<name>.services.ai.azure.com).')
@minLength(2)
@maxLength(64)
param accountName string

@description('Region of the account (a region where the Claude model is offered).')
param location string = resourceGroup().location

@description('The Claude model to deploy (a Foundry model name, for example claude-sonnet-5-6).')
param modelName string = 'claude-sonnet-5-6'

@description('Model version; empty: the default version Foundry offers.')
param modelVersion string = ''

@description('Deployment capacity (units of the GlobalStandard SKU).')
@minValue(1)
param capacity int = 1

@description('Object id of the identity the self-improvement workflow signs in with; empty: no role assignment.')
param principalId string = ''

@description('Tags (managed-by, harness-part, harness-version).')
param tags object = {}

// Cognitive Services User: call the models, no management rights, no keys.
var cognitiveServicesUser = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'a97b65f3-24c7-4388-baec-2e87ea6a5ec1')

resource account 'Microsoft.CognitiveServices/accounts@2025-06-01' = {
  name: accountName
  location: location
  tags: tags
  kind: 'AIServices'
  sku: {
    name: 'S0'
  }
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    customSubDomainName: accountName
    disableLocalAuth: true
    publicNetworkAccess: 'Enabled'
  }
}

resource model 'Microsoft.CognitiveServices/accounts/deployments@2025-06-01' = {
  parent: account
  name: modelName
  sku: {
    name: 'GlobalStandard'
    capacity: capacity
  }
  properties: {
    model: union({
      format: 'Anthropic'
      name: modelName
    }, empty(modelVersion) ? {} : {
      version: modelVersion
    })
  }
}

resource userRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(principalId)) {
  name: guid(account.id, principalId, cognitiveServicesUser)
  scope: account
  properties: {
    roleDefinitionId: cognitiveServicesUser
    principalId: principalId
    principalType: 'ServicePrincipal'
  }
}

output endpoint string = 'https://${accountName}.services.ai.azure.com/anthropic'
output resourceName string = account.name
