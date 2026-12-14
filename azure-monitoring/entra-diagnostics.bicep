// Entra ID (Azure AD) audit and sign-in logs -> Log Analytics (tables AuditLogs, SigninLogs).
//
// LICENCE: exporting Entra logs needs Entra ID P1 or P2 on the tenant (VERIFY for your tenant).
// Without it this deployment fails, and rules W-1, W-2, N-4 and N-8 have no data:
// deploy main.bicep with enableEntraRules=false until the licence is in place.
//
// Tenant scope. Needs a Global Administrator or Security Administrator with permission to deploy
// at tenant scope (VERIFY). The portal route is simpler: Entra admin centre > Identity >
// Monitoring and health > Diagnostic settings > Add diagnostic setting.
//   az deployment tenant create -l <region> -f azure-monitoring/entra-diagnostics.bicep -p workspaceId=<id>
targetScope = 'tenant'

@description('Resource id of the Log Analytics workspace.')
param workspaceId string

@description('SignInLogs need P1/P2 and add ingestion cost. Off by default.')
param includeSignInLogs bool = false

resource entra 'microsoft.aadiam/diagnosticSettings@2017-04-01' = {
  name: 'harness-entra'
  properties: {
    workspaceId: workspaceId
    logs: [
      {
        category: 'AuditLogs'
        enabled: true
      }
      {
        category: 'SignInLogs'
        enabled: includeSignInLogs
      }
    ]
  }
}
