// Azure and Entra starter alert rules (harness/azure/estate, part estate): near-real-time alerting on
// identity and control-plane changes. Deployed ONCE by `harness/azure/setup.sh estate-alerts`
// (deployment harness-estate-alerts); after that the rules are the team's. A harness upgrade never
// redeploys this file. GitHub Actions never deploys or runs it, and GitHub holds no identity that
// can read the directory (see harness/docs/BUILD-NOTES.md, "Why identity monitoring left the nightly").
//
// Deploys, into the resource group that holds the Log Analytics workspace:
//   - scheduled query rules (every evaluationFrequencyMinutes) on AuditLogs (W-1, W-2, N-4, N-8) and
//     AzureActivity (W-3, role assignments, N-6), each to the action group of its alert-routes.yml level (call, text or notify);
//   - W-4c, an Activity Log alert (free) on a write or delete of the subscription export to this
//     workspace (activityExportName), at W-4c's level;
//   - on request only (onlyRules): W-4b and W-4c silent, the 48-hour source-silent rules;
//   - optional: App Insights standard tests for production up (W-5) and exposure URLs (N-3).
// It creates no action group: the three groups (part core, harness/azure/notify/notify.bicep, step
// notify) are referenced by name, so the team's rules and the harness's share one paging path.
// Separate files deploy the exports that feed the workspace (step estate-logs):
//   - activity-log.bicep      (subscription scope)
//   - entra-diagnostics.bicep (tenant scope; AuditLogs work on Entra ID Free, SignInLogs need P1)
// The team adds its own rules from team-rule.example.bicep (README.md, "Adding your own rule").
//
// Build only here: az bicep build -f harness/azure/estate/alerts.bicep

targetScope = 'resourceGroup'

@description('Existing Log Analytics workspace that receives AuditLogs and AzureActivity.')
param workspaceName string

@description('Region of the scheduled query rules. Defaults to the resource group region.')
param location string = resourceGroup().location

// ---- rule tuning ------------------------------------------------------------------------------

@description('How often every identity and control-plane rule runs, in minutes. Each rule costs about USD 1.50 a month at 5 and USD 0.50 at 15 (Azure Monitor log alert pricing, VERIFY for your region). 15 means an alert can arrive up to 15 minutes later.')
@allowed([ 5, 10, 15 ])
param evaluationFrequencyMinutes int = 5

@description('Entra roles whose assignment wakes someone up (W-1). Display names as in the audit log.')
param privilegedRoles array = [
  'Global Administrator'
  'Privileged Role Administrator'
  'Privileged Authentication Administrator'
  'User Administrator'
  'Application Administrator'
  'Cloud Application Administrator'
  'Security Administrator'
  'Conditional Access Administrator'
  'Authentication Administrator'
  'Hybrid Identity Administrator'
  'Exchange Administrator'
  'SharePoint Administrator'
  'Intune Administrator'
  // 3.3.0 (M30): roles Microsoft's permissions reference marks PRIVILEGED that lead to control of
  // the tenant (custom domains and federation, external identity providers, password resets).
  'Domain Name Administrator'
  'External Identity Provider Administrator'
  'Partner Tier2 Support'
  'Helpdesk Administrator'
  'Password Administrator'
  'Directory Writers'
]

@description('Groups that can hold Entra roles (role-assignable groups), by display name: adding a member is the same as assigning the role (W-1). Empty: membership of any group with a privileged role name in its name is not inferred; list them here.')
param privilegedGroups array = []

@description('Callers allowed to deploy or configure App Service and Functions (W-3): the pipeline identity as it appears in AzureActivity.Caller (object id or application id; VERIFY which one your tenant logs).')
param pipelineCallerIds array = []

@description('false: Entra rules (W-1, W-2, N-4, N-8, and W-4b when asked for) are not created, e.g. before Entra diagnostic settings exist.')
param enableEntraRules bool = true

@description('false: the AzureActivity rules (W-3, N-5, N-6, and W-4c silent when asked for) are not created, for a workspace that receives no Activity Log (no subscription export to it). They could never fire there. setup.sh: ACTIVITY_LOG_IN_WORKSPACE.')
param enableActivityRules bool = true

@description('W-4b: hours without any AuditLogs row before the Entra export counts as gone, 24 to 48. A small or quiet tenant can go a day without a directory event; Azure limits a log alert window to 2 days, so 48 is the most.')
@minValue(24)
@maxValue(48)
param auditLogsSilentHours int = 48

@description('W-4c: hours without any AzureActivity row before the Activity Log export counts as gone, 24 to 48 (the same 2-day limit).')
@minValue(24)
@maxValue(48)
param activityLogSilentHours int = 48

// ---- W-5 and N-3 (App Insights fallback for UptimeRobot) ---------------------------------------

@description('Existing Application Insights resource id for availability tests. Empty: no tests.')
param appInsightsId string = ''

@description('Production URLs that must answer 200 (W-5): [{ name, url }].')
param productionUrls array = []

@description('URLs that must NOT be served in production (N-3): [{ name, url, expectedStatus, forbiddenText }], e.g. /swagger expecting 404 without "swagger-ui".')
param exposureUrls array = []

// ---- which rules -------------------------------------------------------------------------------

@description('Empty: the starter kit (W-1, W-2, W-3, N-4, N-5, N-6, N-8, W-4c export changed, web tests). Otherwise exactly the rules named by suffix, nothing else (setup.sh estate-alerts --rule NAME[,NAME]); this is also the only way to get W-4b and W-4c silent (w4b-entra-audit-log-silent, w4c-activity-log-silent).')
param onlyRules array = []

@description('Name of the subscription diagnostic setting that sends the Activity Log to this workspace (setup.sh: this install\'s ACTIVITY_LOG_SETTING, or another team\'s setting that already sends here). W-4c (export changed) watches it. Empty: W-4c is not created.')
param activityExportName string = ''

// ---- names and tags ---------------------------------------------------------------------------

@description('Stem of this install (the resource group name without rg-, with harness in it), e.g. harness-app. Used in the rule names: alert-<installStem>-<suffix>.')
param installStem string = 'harness'

@description('The page action group (part core, step notify; setup.sh: AG_PAGE_NAME): call-level items. Must exist.')
param pageActionGroupName string
@description('Paging level of each alert-routes.yml wake_up item, call or text (setup.sh: python3 harness/azure/lib/paging_levels.py --json). A rule whose item is not in it goes to the notify group. harness/config/alert-routes.yml is the one place a level is set.')
param pageLevels object
@description('The page-text action group (step notify: SMS and e-mail, no call) for text-level items. setup.sh passes the page group when the install has no text SMS number (the text group is not created then, text pages as call).')
param pageTextActionGroupName string
@description('The notify action group (part core, step notify; setup.sh: AG_NOTIFY_NAME). Must exist.')
param notifyActionGroupName string

@description('Tags on every resource this template creates. setup.sh passes the estate part: workload, harness-install, harness-part=estate, managed-by=team, harness-starter=<release>.')
param tags object = {
  workload: 'security-harness'
  'harness-install': installStem
  'harness-part': 'estate'
  'managed-by': 'team'
}

var rulePrefix = 'alert-${installStem}'
var starterKit = empty(onlyRules)

var ws = resourceId('Microsoft.OperationalInsights/workspaces', workspaceName)

resource agPage 'Microsoft.Insights/actionGroups@2023-01-01' existing = {
  name: pageActionGroupName
}

resource agNotify 'Microsoft.Insights/actionGroups@2023-01-01' existing = {
  name: notifyActionGroupName
}

resource agPageText 'Microsoft.Insights/actionGroups@2023-01-01' existing = {
  name: pageTextActionGroupName
}

// The action group of each level (3.4.0): a rule names its alert-routes.yml item, pageLevels says call
// or text, and every other item is notify. No rule says on its own whether it pages.
var levelGroup = {
  call: agPage.id
  text: agPageText.id
  notify: agNotify.id
}

// ============================================================================ alert rules
// Each query reads the rows ingested in the last holdMinutes (__FRESH__, below) over a 3-hour window,
// so a late AuditLogs or AzureActivity row (ingestion delay) is still caught, and groups them by
// ingestion slot (Slot). Stateful with Slot as the dimension: each slot with rows alerts once.
//
// Entra export: a change to the Entra diagnostic setting (microsoft.aadiam) is a tenant-level
// operation and is NOT written to the subscription Activity Log, and Microsoft's Entra audit
// activity reference lists no activity for it either. The nightly estate check EST-08 (Part B)
// reads both exports and is the real check; W-4b (on request) only sees the effect, no AuditLogs.

// 4.0.0-beta.5 (review of #328): an alert is never missed for run timing and fires once per slot.
// Every run reads the last holdMinutes of ingestion time (an overlap of many runs), so a run that is
// late, retried, skipped or re-anchored by a redeploy loses nothing while some run happens within
// holdMinutes - evaluationFrequencyMinutes - lagMinutes. Rows are grouped by Slot, the period they were
// ingested in, counted once it ended lagMinutes ago (all its rows queryable); the rules are stateful
// (autoMitigate) with Slot as the dimension, so Azure fires each slot once and resolves it by itself 2
// to 3 periods after it leaves the hold (e-mail and SMS receivers get a Resolved notice). holdMinutes
// 120 is longer than the escalation wait plus a period, so a page never resolves before the backup
// page. A slot key keeps the alerts per run bounded (at most holdMinutes / period, 24) far under the
// 300 Azure evaluates per run of a stateful rule. 3.3.0 (M29) looked back the period plus 5 minutes,
// stateless: at the default 5-minute period every row alerted twice, and a late run lost rows.
var lagMinutes = 5
var holdMinutes = 120
var fresh = 'ingestion_time() > ago(${holdMinutes}m) and bin(ingestion_time(), ${evaluationFrequencyMinutes}m) + ${evaluationFrequencyMinutes}m <= ago(${lagMinutes}m) | extend Slot = tostring(bin(ingestion_time(), ${evaluationFrequencyMinutes}m))'
var frequency = 'PT${evaluationFrequencyMinutes}M'

var roleList = string(privilegedRoles)
var groupList = string(privilegedGroups)
var pipelineList = string(pipelineCallerIds)

var rules = [
  {
    suffix: 'w1-privileged-role-added'
    item: 'W-1'
    entra: true
    display: 'Security harness: privileged directory role added (W-1, page)'
    severity: 0
    query: replace(replace(replace('''
AuditLogs
| where __FRESH__
| where Category == "RoleManagement" and Result == "success"
// "Add member to role completed (PIM activation)" is a PIM service event whose role name is the
// target's displayName, not a Role.DisplayName property, so the filter below never matches it; the
// activation is still caught through the directory's own "Add member to role" event (3.3.0 final
// review). An eligible assignment pages only when it is activated.
| where OperationName in ("Add member to role", "Add eligible member to role", "Add member to role completed (PIM activation)", "Add scoped member to role")
| mv-expand Target = TargetResources
| mv-expand Prop = Target.modifiedProperties
| where tostring(Prop.displayName) == "Role.DisplayName"
| extend Role = trim(@'"', tostring(Prop.newValue))
| where Role in (dynamic(__ROLES__))
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
| project TimeGenerated, Slot, OperationName, Role, Actor, CorrelationId
| union (
    // 3.3.0 (M30): a member added to a role-assignable group gets the group's roles. VERIFY the
    // property name Group.DisplayName in a test tenant: it matches every community example and the
    // event shape (Group.ObjectID, Group.DisplayName on the user target), but no Microsoft page
    // states it (3.3.0 final review). Empty privilegedGroups: this half matches nothing.
    AuditLogs
    | where __FRESH__
    | where Category == "GroupManagement" and Result == "success" and OperationName == "Add member to group"
    | mv-expand Target = TargetResources
    | mv-expand Prop = Target.modifiedProperties
    | where tostring(Prop.displayName) == "Group.DisplayName"
    | extend Role = strcat("group: ", trim(@'"', tostring(Prop.newValue)))
    | where substring(Role, 7) in (dynamic(__GROUPS__))
    | extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
    | project TimeGenerated, Slot, OperationName, Role, Actor, CorrelationId)
''', '__ROLES__', roleList), '__GROUPS__', groupList), '__FRESH__', fresh)
  }
  {
    suffix: 'w2-app-credential-added'
    item: 'W-2'
    entra: true
    display: 'Security harness: credential added to an app or service principal (W-2, page)'
    severity: 0
    query: replace('''
AuditLogs
| where __FRESH__
| where Result == "success"
| where OperationName in ("Add service principal credentials", "Update service principal credentials")
    or (OperationName startswith "Update application" and OperationName has "Certificates and secrets management")
    // 3.3.0 (M30): a federated identity credential (tokens for the app with no secret) is logged as
    // a plain "Update application" whose modified property is FederatedIdentityCredentials. The
    // property name is confirmed (3.3.0 final review) by two vendor detection rules written against
    // real Entra audit events (Elastic "Entra ID Federated Identity Credential Issuer Modified",
    // Datadog's default rule for the same event); Microsoft's audit reference lists activity names
    // only. A credential on a user-assigned managed identity is an ARM write: the harness's
    // monitoring-changed rule (github part, github/alerts.bicep) has it.
    or (OperationName startswith "Update application" and tostring(TargetResources) has "FederatedIdentityCredentials")
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)), Target = tostring(TargetResources[0].displayName)
| project TimeGenerated, Slot, OperationName, Target, Actor, CorrelationId
''', '__FRESH__', fresh)
  }
  {
    suffix: 'w3-app-changed-outside-pipeline'
    item: 'W-3'
    entra: false
    display: 'Security harness: app deployed or changed outside the pipeline (W-3, page)'
    severity: 0
    query: replace(replace('''
AzureActivity
| where __FRESH__
| where ActivityStatusValue in~ ("Success", "Succeeded")
| where OperationNameValue in~ ("MICROSOFT.WEB/SITES/WRITE", "MICROSOFT.WEB/SITES/CONFIG/WRITE", "MICROSOFT.WEB/SITES/SLOTS/WRITE",
    "MICROSOFT.WEB/SITES/SLOTS/CONFIG/WRITE", "MICROSOFT.WEB/SITES/EXTENSIONS/WRITE", "MICROSOFT.WEB/SITES/SLOTS/EXTENSIONS/WRITE",
    "MICROSOFT.WEB/SITES/SOURCECONTROLS/WRITE", "MICROSOFT.WEB/SITES/BASICPUBLISHINGCREDENTIALSPOLICIES/WRITE",
    "MICROSOFT.WEB/SITES/SLOTS/SLOTSSWAP/ACTION", "MICROSOFT.WEB/SITES/SLOTSSWAP/ACTION",
    // 3.3.0 (M30): a deploy through the SCM endpoint with an Entra token, the publishing profile,
    // the function keys and functions (names from the Azure RBAC operations reference).
    "MICROSOFT.WEB/SITES/PUBLISH/ACTION", "MICROSOFT.WEB/SITES/SLOTS/PUBLISH/ACTION",
    "MICROSOFT.WEB/SITES/PUBLISHXML/ACTION", "MICROSOFT.WEB/SITES/SLOTS/PUBLISHXML/ACTION",
    "MICROSOFT.WEB/SITES/CONFIG/LIST/ACTION", "MICROSOFT.WEB/SITES/SLOTS/CONFIG/LIST/ACTION",
    "MICROSOFT.WEB/SITES/HOST/LISTKEYS/ACTION", "MICROSOFT.WEB/SITES/SLOTS/HOST/LISTKEYS/ACTION",
    "MICROSOFT.WEB/SITES/HOST/FUNCTIONKEYS/WRITE", "MICROSOFT.WEB/SITES/SLOTS/HOST/FUNCTIONKEYS/WRITE",
    "MICROSOFT.WEB/SITES/HOST/SYSTEMKEYS/WRITE", "MICROSOFT.WEB/SITES/SLOTS/HOST/SYSTEMKEYS/WRITE",
    "MICROSOFT.WEB/SITES/FUNCTIONS/WRITE", "MICROSOFT.WEB/SITES/FUNCTIONS/KEYS/WRITE", "MICROSOFT.WEB/SITES/SLOTS/FUNCTIONS/KEYS/WRITE")
| where isempty(Caller) or Caller !in~ (dynamic(__PIPELINE__))
| project TimeGenerated, Slot, OperationNameValue, ResourceGroup, Resource = _ResourceId, Caller, CallerIpAddress, CorrelationId
''', '__PIPELINE__', pipelineList), '__FRESH__', fresh)
  }
  {
    suffix: 'n4-user-or-guest-added'
    item: 'N-4'
    entra: true
    display: 'Security harness: new user or guest invited (N-4)'
    severity: 2
    query: replace('''
AuditLogs
| where __FRESH__
| where Result == "success" and OperationName in ("Add user", "Invite external user")
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)), Target = tostring(TargetResources[0].userPrincipalName)
| project TimeGenerated, Slot, OperationName, Target, Actor
''', '__FRESH__', fresh)
  }
  {
    suffix: 'n8-app-or-consent-added'
    item: 'N-8'
    entra: true
    display: 'Security harness: new app registration or consent grant (N-8)'
    severity: 2
    query: replace('''
AuditLogs
| where __FRESH__
| where Result == "success"
| where OperationName in ("Add application", "Consent to application", "Add delegated permission grant", "Add app role assignment to service principal")
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)), Target = tostring(TargetResources[0].displayName)
| project TimeGenerated, Slot, OperationName, Target, Actor
''', '__FRESH__', fresh)
  }
  {
    suffix: 'n5-role-assigned'
    item: 'N-5'
    entra: false
    display: 'Security harness: role assigned at subscription or resource group (N-5)'
    severity: 2
    query: replace('''
AzureActivity
| where __FRESH__
| where ActivityStatusValue in~ ("Success", "Succeeded")
| where OperationNameValue in~ ("MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/DELETE")
| extend Scope = tostring(parse_json(Properties).entity)
| where Scope !contains "/providers/Microsoft.KeyVault/"
| extend Level = iff(Scope matches regex @"(?i)^/subscriptions/[^/]+/providers/Microsoft.Authorization/", "subscription", "resource group or below")
| project TimeGenerated, Slot, OperationNameValue, Level, Scope, Caller, CallerIpAddress
''', '__FRESH__', fresh)
  }
  {
    suffix: 'n6-key-vault-access-changed'
    item: 'N-6'
    entra: false
    display: 'Security harness: Key Vault access changed (N-6)'
    severity: 1
    query: replace('''
AzureActivity
| where __FRESH__
| where ActivityStatusValue in~ ("Success", "Succeeded")
| where OperationNameValue in~ ("MICROSOFT.KEYVAULT/VAULTS/ACCESSPOLICIES/WRITE", "MICROSOFT.KEYVAULT/VAULTS/WRITE")
    or (OperationNameValue in~ ("MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/DELETE")
        and tostring(parse_json(Properties).entity) contains "/providers/Microsoft.KeyVault/")
| project TimeGenerated, Slot, OperationNameValue, Resource = _ResourceId, Caller, CallerIpAddress
''', '__FRESH__', fresh)
  }
]

resource alertRules 'Microsoft.Insights/scheduledQueryRules@2023-03-15-preview' = [for r in rules: if ((starterKit || contains(onlyRules, r.suffix)) && (r.entra ? enableEntraRules : enableActivityRules)) {
  name: '${rulePrefix}-${r.suffix}'
  location: location
  tags: tags
  properties: {
    displayName: r.display
    description: '${r.item}: see harness/azure/estate/README.md for the owner and the response card.'
    severity: r.severity
    enabled: true
    scopes: [ ws ]
    evaluationFrequency: frequency
    windowSize: 'PT3H'
    criteria: {
      allOf: [
        {
          query: r.query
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
      actionGroups: [ levelGroup[pageLevels[?r.item] ?? 'notify'] ]
    }
  }
}]

// ============================================================================ W-4b and W-4c silent: on request only
// 3.3.0 (I14). Hourly and stateful, like the missed-run rules: one alert when the table has had no
// row for the set number of hours, resolved by itself when rows arrive again. 3.3.0 final (R3-20):
// the hours are parameters (auditLogsSilentHours, activityLogSilentHours), 48 by default. 48 hours
// is the most a log alert can see (its window is at most 2 days). Notify, not page.
// 3.3.1 (K3): do not raise the hours past 48 with ago() in the query: Azure clips every log alert
// query to 2 days, so ago(7d) still sees 48 hours and the rule fires just the same. A tenant quiet
// for more than 2 days fires these rules with the export intact (README, the quiet-tenant note).
// 3.4.0 (decision D7): both left the starter kit. The nightly estate check EST-08 reads the export
// settings themselves (no 2-day limit, no false alarm), and W-4c export changed (below) pages within
// minutes when the subscription export is changed or deleted. A team that runs no estate job can
// still deploy them: setup.sh estate-alerts --rule w4b-entra-audit-log-silent,w4c-activity-log-silent
var silentRules = [
  {
    suffix: 'w4b-entra-audit-log-silent'
    item: 'W-4b'
    entra: true
    display: 'Security harness: no Entra AuditLogs for ${auditLogsSilentHours} hours, the Entra export may be gone (W-4b)'
    query: 'union isfuzzy=true (AuditLogs | where TimeGenerated > ago(${auditLogsSilentHours}h) | count) | summarize rows = sum(Count) | where rows == 0'
    window: 'P2D'
  }
  {
    suffix: 'w4c-activity-log-silent'
    item: 'W-4c-silent'
    entra: false
    display: 'Security harness: no Activity Log for ${activityLogSilentHours} hours, the subscription export may be gone (W-4c)'
    query: 'union isfuzzy=true (AzureActivity | where TimeGenerated > ago(${activityLogSilentHours}h) | count) | summarize rows = sum(Count) | where rows == 0'
    window: 'P2D'
  }
]

resource silentAlertRules 'Microsoft.Insights/scheduledQueryRules@2023-03-15-preview' = [for r in silentRules: if (contains(onlyRules, r.suffix) && (r.entra ? enableEntraRules : enableActivityRules)) {
  name: '${rulePrefix}-${r.suffix}'
  location: location
  tags: tags
  properties: {
    displayName: r.display
    description: '${r.item}: see harness/azure/estate/README.md for the owner and the response card.'
    severity: 1
    enabled: true
    scopes: [ ws ]
    evaluationFrequency: 'PT1H'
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
    autoMitigate: true
    actions: {
      actionGroups: [ levelGroup[pageLevels[?r.item] ?? 'notify'] ]
    }
  }
}]

// ============================================================================ W-4c: the subscription export changed
// 3.4.0 (plan 2.9 option A, decision D7; group V verified the event shape). An Activity Log alert
// (free) at subscription scope: Administrative, a write or delete of exactly the diagnostic setting
// that sends the Activity Log here. It does not read the workspace, so it fires within minutes even
// when the export it watches is gone, and never in a quiet subscription. Creating it needs read on
// the subscription (Reader or Monitoring Reader) as well as write on this group. It sees no other
// subscription setting (a second export elsewhere is harmless; a rename is a delete, caught).
// A setup or teardown that rewrites the export fires it once too: the plan says so.
var exportAlert = {
  suffix: 'w4c-activity-export-changed'
  item: 'W-4c'
  display: 'Security harness: the subscription Activity Log export was changed or deleted (W-4c, page)'
}

resource exportChangedAlert 'Microsoft.Insights/activityLogAlerts@2020-10-01' = if (!empty(activityExportName) && (starterKit || contains(onlyRules, exportAlert.suffix))) {
  name: '${rulePrefix}-${exportAlert.suffix}'
  location: 'global'
  tags: tags
  properties: {
    description: '${exportAlert.display}. ${exportAlert.item}: see harness/azure/estate/README.md for the owner and the response card.'
    enabled: true
    scopes: [ subscription().id ]
    condition: {
      allOf: [
        {
          field: 'category'
          equals: 'Administrative'
        }
        {
          anyOf: [
            {
              field: 'operationName'
              equals: 'Microsoft.Insights/diagnosticSettings/write'
            }
            {
              field: 'operationName'
              equals: 'Microsoft.Insights/diagnosticSettings/delete'
            }
          ]
        }
        {
          field: 'resourceId'
          equals: subscriptionResourceId('Microsoft.Insights/diagnosticSettings', activityExportName)
        }
        {
          // round 2 N20: one alert per change (the Started event is left out)
          field: 'status'
          equals: 'Succeeded'
        }
      ]
    }
    actions: {
      actionGroups: [
        {
          actionGroupId: levelGroup[pageLevels[?exportAlert.item] ?? 'notify']
        }
      ]
    }
  }
}

// ============================================================================ W-5 and N-3 web tests (optional)
// From the parameters file only (estate/alerts.parameters.json: appInsightsId, productionUrls,
// exposureUrls); part of the starter kit, and of a run with --rule web-tests (onlyRules ['web-tests']:
// the web tests and their alerts only, for example after a W-5 level change in alert-routes.yml).

var prodTests = [for u in productionUrls: { name: u.name, url: u.url, status: 200, forbiddenText: '', page: true, item: 'W-5' }]
var exposureTests = [for u in exposureUrls: { name: u.name, url: u.url, status: u.expectedStatus, forbiddenText: u.forbiddenText, page: false, item: 'N-3' }]
var tests = concat(prodTests, exposureTests)

resource webTests 'Microsoft.Insights/webtests@2022-06-15' = [for t in tests: if (!empty(appInsightsId) && (starterKit || contains(onlyRules, 'web-tests'))) {
  name: 'webtest-${installStem}-${t.name}'
  location: location
  kind: 'standard'
  tags: union(tags, {
    'hidden-link:${appInsightsId}': 'Resource'
  })
  properties: {
    SyntheticMonitorId: 'webtest-${installStem}-${t.name}'
    Name: 'harness ${t.name}'
    Enabled: true
    Frequency: 300
    Timeout: 30
    Kind: 'standard'
    RetryEnabled: true
    Locations: [
      { Id: 'emea-nl-ams-azr' }
      { Id: 'emea-gb-db3-azr' }
      { Id: 'emea-fr-pra-edge' }
    ]
    Request: {
      RequestUrl: t.url
      HttpVerb: 'GET'
      ParseDependentRequests: false
      FollowRedirects: false
    }
    ValidationRules: {
      ExpectedHttpStatusCode: t.status
      SSLCheck: true
      SSLCertRemainingLifetimeCheck: 7
      ContentValidation: empty(t.forbiddenText) ? null : {
        ContentMatch: t.forbiddenText
        IgnoreCase: true
        PassIfTextFound: false
      }
    }
  }
}]

resource webTestAlerts 'Microsoft.Insights/metricAlerts@2018-03-01' = [for (t, i) in tests: if (!empty(appInsightsId) && (starterKit || contains(onlyRules, 'web-tests'))) {
  name: t.page ? '${rulePrefix}-w5-site-down-${t.name}' : '${rulePrefix}-n3-exposed-${t.name}'
  location: 'global'
  tags: tags
  properties: {
    description: t.page ? 'Security harness: production site down for 5 minutes (W-5, page)' : 'Security harness: developer page served in production (N-3)'
    severity: t.page ? 0 : 2
    enabled: true
    scopes: [ webTests[i].id, appInsightsId ]
    evaluationFrequency: 'PT1M'
    windowSize: 'PT5M'
    criteria: {
      'odata.type': 'Microsoft.Azure.Monitor.WebtestLocationAvailabilityCriteria'
      webTestId: webTests[i].id
      componentId: appInsightsId
      failedLocationCount: 2
    }
    autoMitigate: true
    actions: [
      {
        actionGroupId: levelGroup[pageLevels[?t.item] ?? 'notify']
      }
    ]
  }
}]

// Each rule's suffix when this deployment creates or updates it, else '' (left out below).
var ruleSuffixes = [for r in rules: ((starterKit || contains(onlyRules, r.suffix)) && (r.entra ? enableEntraRules : enableActivityRules)) ? r.suffix : '']
var silentRuleSuffixes = [for r in silentRules: (contains(onlyRules, r.suffix) && (r.entra ? enableEntraRules : enableActivityRules)) ? r.suffix : '']
var exportSuffixes = (!empty(activityExportName) && (starterKit || contains(onlyRules, exportAlert.suffix))) ? [ exportAlert.suffix ] : []

@description('The rules this deployment created or updated (suffixes), for the plan and status.')
output deployedRules array = concat(
  filter(ruleSuffixes, s => !empty(s)),
  filter(silentRuleSuffixes, s => !empty(s)),
  exportSuffixes)
