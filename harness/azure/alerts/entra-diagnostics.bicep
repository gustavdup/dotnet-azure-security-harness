// Entra ID (Azure AD) audit and sign-in logs -> Log Analytics (tables AuditLogs, SigninLogs).
//
// LICENCE: AuditLogs export works on Entra ID Free (tested). SignInLogs need Entra ID P1 or P2.
// Needs Security Administrator or Global Administrator.
//
// Prefer the direct PUT in harness/docs/SETUP-GUIDE.md 2.5 (harness/azure/setup.sh uses it):
//   az rest --method put --url "https://management.azure.com/providers/microsoft.aadiam/diagnosticSettings/harness-entra-<resource group>-<workspace>?api-version=2017-04-01" --body @body.json
// This tenant-scope template does the same, but a tenant deployment also needs rights at the
// tenant root ("/"), normally an elevated Global Administrator; without them it fails with
// AuthorizationFailed:
//   az deployment tenant create -l <region> -f harness/azure/alerts/entra-diagnostics.bicep -p workspaceId=<id>
targetScope = 'tenant'

@description('Resource id of the Log Analytics workspace.')
param workspaceId string

@description('SignInLogs need P1/P2 and add ingestion cost. Off by default.')
param includeSignInLogs bool = false

@description('Name of the Entra diagnostic setting, one per install (setup.sh: ENTRA_SETTING). Reusing another install\'s name would redirect its export.')
param settingName string = 'harness-entra'

resource entra 'microsoft.aadiam/diagnosticSettings@2017-04-01' = {
  name: settingName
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
