// Example of a team-owned alert rule (part estate). COPY this file into team-azure-alerts/ at the
// repository root and change the copy; the harness never reads, deploys or upgrades either file.
//
// It sends to the same action groups as the harness and the starter rules (decision D8: same
// resource group, same action groups), so there is one paging path and one on-call rotation.
// The action groups are referenced by name; they must exist (step notify).
//
// Deploy (Contributor on the resource group; the action group names are in harness/azure/setup.env,
// AG_PAGE_NAME, AG_PAGE_TEXT_NAME and AG_NOTIFY_NAME):
//   az deployment group create --subscription <sub> -g <resource group> -n team-alerts \
//     -f team-azure-alerts/<your-rule>.bicep \
//     -p workspaceName=<workspace> installStem=<stem> pageActionGroupName=<AG_PAGE_NAME> \
//        pageTextActionGroupName=<AG_PAGE_TEXT_NAME> notifyActionGroupName=<AG_NOTIFY_NAME> level=notify
// Use your own deployment name (team-alerts, not harness-*): setup.sh and its upgrade never touch it.
// Writing an alert rule pages the on-call person once through the harness's monitoring-changed rule:
// tell them before you deploy.
//
// Name: alert-<stem>-team-<what>, so the Azure and Entra dashboard's alert table lists it.
// Tags: keep workload=security-harness and harness-part=estate: the Azure and Entra dashboard lists the
// fired alerts of rules with those tags (Resource Graph); an untagged rule pages but is not shown there.
// With harness-install as well the rule shows in `setup.sh status` and goes with `setup.sh teardown all`;
// drop harness-install (keep your own tag, e.g. owner) to keep it out of every harness command.
//
// Build: az bicep build -f team-azure-alerts/<your-rule>.bicep

targetScope = 'resourceGroup'

@description('Log Analytics workspace that holds the table the rule reads (same resource group).')
param workspaceName string

@description('Region of the rule. Defaults to the resource group region.')
param location string = resourceGroup().location

@description('Install stem (setup.sh prints it; the resource group name without rg-, with harness in it).')
param installStem string

@description('Short name of what the rule watches: the rule is alert-<installStem>-team-<what>.')
param what string = 'example-nsg-rule-changed'

@description('The call action group (setup.env AG_PAGE_NAME): voice, SMS and e-mail. Level call.')
param pageActionGroupName string

@description('The text action group (setup.env AG_PAGE_TEXT_NAME): SMS and e-mail. Level text.')
param pageTextActionGroupName string

@description('The notify action group (setup.env AG_NOTIFY_NAME): e-mail and Teams. Use for "look today".')
param notifyActionGroupName string

@description('The paging level, as in harness/config/alert-routes.yml: call (voice, SMS and e-mail, severity 0), text (SMS and e-mail, severity 1) or notify (e-mail and Teams, severity 2).')
@allowed([ 'call', 'text', 'notify' ])
param level string = 'notify'

@description('How often the rule runs, in minutes (5, 10 or 15; about USD 1.50, 1.00 or 0.50 a month).')
@allowed([ 5, 10, 15 ])
param evaluationFrequencyMinutes int = 15

@description('Tags. Keep workload and harness-part=estate so the Azure and Entra dashboard lists the alerts; drop harness-install to keep the rule out of setup.sh status and teardown.')
param tags object = {
  workload: 'security-harness'
  'harness-install': installStem
  'harness-part': 'estate'
  'managed-by': 'team'
}

resource agPage 'Microsoft.Insights/actionGroups@2023-01-01' existing = {
  name: pageActionGroupName
}

resource agPageText 'Microsoft.Insights/actionGroups@2023-01-01' existing = {
  name: pageTextActionGroupName
}

resource agNotify 'Microsoft.Insights/actionGroups@2023-01-01' existing = {
  name: notifyActionGroupName
}

// As the starter rules do (estate/README.md, "How the rules avoid missing late rows"): read the rows
// ingested in the last 120 minutes, grouped by Slot (the period they were ingested in, counted once it
// ended 5 minutes ago), with Slot as the alert's dimension and the rule stateful: each slot with rows
// alerts once, and a late or skipped run loses nothing while some run happens within about 1.5 hours.
var fresh = 'ingestion_time() > ago(120m) and bin(ingestion_time(), ${evaluationFrequencyMinutes}m) + ${evaluationFrequencyMinutes}m <= ago(5m) | extend Slot = tostring(bin(ingestion_time(), ${evaluationFrequencyMinutes}m))'

// Replace this query with your own. Keep `| where __FRESH__` first and Slot in the output: every
// slot with rows is one alert.
var query = '''
AzureActivity
| where __FRESH__
| where ActivityStatusValue in~ ("Success", "Succeeded")
| where OperationNameValue in~ ("MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/WRITE", "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/DELETE")
| project TimeGenerated, Slot, OperationNameValue, Resource = _ResourceId, Caller, CallerIpAddress, CorrelationId
'''

resource rule 'Microsoft.Insights/scheduledQueryRules@2023-03-15-preview' = {
  name: 'alert-${installStem}-team-${what}'
  location: location
  tags: tags
  properties: {
    displayName: 'Team: ${what}${level == 'notify' ? '' : ' (page, ${level})'}'
    description: 'Team-owned rule (team-azure-alerts/). Owner and response: write them here.'
    severity: level == 'call' ? 0 : (level == 'text' ? 1 : 2)
    enabled: true
    scopes: [ resourceId('Microsoft.OperationalInsights/workspaces', workspaceName) ]
    evaluationFrequency: 'PT${evaluationFrequencyMinutes}M'
    windowSize: 'PT3H'
    criteria: {
      allOf: [
        {
          query: replace(query, '__FRESH__', fresh)
          timeAggregation: 'Count'
          dimensions: [
            {
              name: 'Slot'
              operator: 'Include'
              values: [ '*' ]
            }
          ]
          operator: 'GreaterThan'
          threshold: 0
          failingPeriods: {
            numberOfEvaluationPeriods: 1
            minFailingPeriodsToAlert: 1
          }
        }
      ]
    }
    autoMitigate: true
    actions: {
      actionGroups: [ level == 'call' ? agPage.id : (level == 'text' ? agPageText.id : agNotify.id) ]
    }
  }
}
