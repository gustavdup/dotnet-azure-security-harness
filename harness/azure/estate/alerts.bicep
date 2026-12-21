// Azure alert rules (harness/azure/estate): Azure-native, near-real-time alerting on identity and control-plane changes.
// Standalone package. GitHub Actions never deploys or runs it, and GitHub holds no identity
// that can read the directory (see harness/docs/BUILD-NOTES.md, "Why identity monitoring left the nightly").
//
// Deploys, into the resource group that holds the Log Analytics workspace:
//   - action groups for page, page backup and notify (names: parameters below);
//   - scheduled query rules (every evaluationFrequencyMinutes, default 5) on AuditLogs and AzureActivity;
//   - optional: the Teams Logic App (common alert schema -> Adaptive Card);
//   - optional: the escalation Logic App (15 minutes unacknowledged -> backup);
//   - optional: App Insights standard tests for production up (W-5) and exposure URLs (N-3).
// Separate files deploy the diagnostic settings that feed the workspace:
//   - activity-log.bicep   (subscription scope)
//   - entra-diagnostics.bicep (tenant scope; AuditLogs work on Entra ID Free, SignInLogs need P1)
//
// Build only here: az bicep build -f harness/azure/estate/alerts.bicep

targetScope = 'resourceGroup'

@description('Existing Log Analytics workspace that receives AuditLogs and AzureActivity.')
param workspaceName string

param location string = resourceGroup().location

// ---- receivers --------------------------------------------------------------------------------

@description('People paged for the wake-up list: [{ name, countryCode, phoneNumber }]. countryCode without +, e.g. "1" (your country code).')
param pageSmsReceivers array = []

@description('Voice call receivers for the wake-up list: [{ name, countryCode, phoneNumber }].')
param pageVoiceReceivers array = []

@description('Backup on-call SMS receivers, paged only by the escalation Logic App: [{ name, countryCode, phoneNumber }].')
param backupSmsReceivers array = []

@description('Backup on-call voice receivers: [{ name, countryCode, phoneNumber }].')
param backupVoiceReceivers array = []

@description('E-mail receivers on both groups: [{ name, emailAddress }].')
param emailReceivers array = []

@secure()
@description('Teams Workflows webhook URL (created by a person in Teams). Empty: no Teams receiver.')
param teamsWebhookUrl string = ''

@description('true: post to Teams through a Logic App that turns the common alert schema into an Adaptive Card. false: send the raw common schema to the webhook (VERIFY: a Teams Workflows webhook expects an Adaptive Card and may reject or mangle it).')
param useTeamsLogicApp bool = true

// ---- escalation -------------------------------------------------------------------------------

@description('Deploy the escalation Logic App. Needs the harness DCR (harness/azure) to record its steps and to trigger the backup rule.')
param enableEscalation bool = false

@description('Minutes to wait for Acknowledged or Closed before paging the backup.')
@minValue(5)
param escalationWaitMinutes int = 15

@description('harness/azure output dcrEndpoint (Logs Ingestion endpoint of dcr-harness-results).')
param harnessDcrEndpoint string = ''

@description('harness/azure output dcrImmutableId.')
param harnessDcrImmutableId string = ''

@description('harness/azure output dcrResourceId. The escalation Logic App gets Monitoring Metrics Publisher on it.')
param harnessDcrResourceId string = ''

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

@description('false: Entra rules (W-1, W-2, N-4, N-8) are not created, e.g. before Entra diagnostic settings exist.')
param enableEntraRules bool = true

@description('false: the AzureActivity rules (W-3, W-4, N-5, N-6) are not created, for a workspace that receives no Activity Log (no subscription export to it). They could never fire there.')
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

// ---- names and tags ---------------------------------------------------------------------------
// The defaults are the names of installs from before 3.2.0, so a deploy by hand without these
// parameters never recreates an existing install's resources. harness/azure/setup.sh passes the
// names derived from the resource group (<type>-<stem>-<purpose>, harness/docs/SETUP-GUIDE.md 2.1)
// for a new install, and the existing names for an install it adopted.

@description('Stem of this install (the resource group name without rg-, with harness in it), e.g. harness-app. Used in derived rule names and the harness-install tag.')
param installStem string = 'harness'

@description('legacy: rule names as before 3.2.0 (harness-w1-priv-role-added, ...). caf: alert-<installStem>-w1-privileged-role-added, ...')
@allowed([ 'legacy', 'caf' ])
param ruleNameStyle string = 'legacy'

param pageActionGroupName string = 'ag-harness-page'
param backupActionGroupName string = 'ag-harness-page-backup'
param notifyActionGroupName string = 'ag-harness-notify'

@description('Short names shown in SMS and e-mail (at most 12 characters).')
@maxLength(12)
param pageActionGroupShortName string = 'HarnessPage'
@maxLength(12)
param backupActionGroupShortName string = 'HarnessBkup'
@maxLength(12)
param notifyActionGroupShortName string = 'HarnessInfo'

@maxLength(43)
param teamsLogicAppName string = 'la-harness-teams'
@maxLength(43)
param escalationLogicAppName string = 'la-harness-escalation'

@description('Tags on every resource this template creates: workload, harness-install, managed-by.')
param tags object = {
  workload: 'security-harness'
  'harness-install': installStem
  'managed-by': 'harness-setup'
}

var legacyNames = ruleNameStyle == 'legacy'
var rulePrefix = 'alert-${installStem}'

var ws = resourceId('Microsoft.OperationalInsights/workspaces', workspaceName)

// ============================================================================ Teams Logic App

resource teamsLogic 'Microsoft.Logic/workflows@2019-05-01' = if (!empty(teamsWebhookUrl) && useTeamsLogicApp) {
  name: teamsLogicAppName
  location: location
  tags: tags
  properties: {
    state: 'Enabled'
    parameters: {
      teamsWebhookUrl: {
        value: teamsWebhookUrl
      }
    }
    definition: {
      '$schema': 'https://schema.management.azure.com/providers/Microsoft.Logic/schemas/2016-06-01/workflowdefinition.json#'
      contentVersion: '1.0.0.0'
      parameters: {
        teamsWebhookUrl: {
          type: 'securestring'
        }
      }
      triggers: {
        manual: {
          type: 'Request'
          kind: 'Http'
          inputs: {
            schema: {}
          }
        }
      }
      actions: {
        Post_card: {
          type: 'Http'
          runAfter: {}
          runtimeConfiguration: {
            secureData: {
              properties: [ 'inputs' ]
            }
          }
          retryPolicy: {
            type: 'exponential'
            count: 4
            interval: 'PT20S'
          }
          inputs: {
            method: 'POST'
            uri: '@parameters(\'teamsWebhookUrl\')'
            headers: {
              'Content-Type': 'application/json'
            }
            body: {
              type: 'message'
              attachments: [
                {
                  contentType: 'application/vnd.microsoft.card.adaptive'
                  content: {
                    '$schema': 'http://adaptivecards.io/schemas/adaptive-card.json'
                    type: 'AdaptiveCard'
                    version: '1.4'
                    body: [
                      {
                        type: 'TextBlock'
                        size: 'Large'
                        weight: 'Bolder'
                        wrap: true
                        text: '@{if(equals(triggerBody()?[\'data\']?[\'essentials\']?[\'monitorCondition\'], \'Resolved\'), \'[RESOLVED] \', \'\')}@{triggerBody()?[\'data\']?[\'essentials\']?[\'alertRule\']}'
                      }
                      {
                        type: 'FactSet'
                        facts: [
                          {
                            title: 'Severity'
                            value: '@{triggerBody()?[\'data\']?[\'essentials\']?[\'severity\']}'
                          }
                          {
                            title: 'Fired (UTC)'
                            value: '@{triggerBody()?[\'data\']?[\'essentials\']?[\'firedDateTime\']}'
                          }
                          {
                            title: 'Description'
                            value: '@{triggerBody()?[\'data\']?[\'essentials\']?[\'description\']}'
                          }
                        ]
                      }
                    ]
                    actions: [
                      {
                        type: 'Action.OpenUrl'
                        title: 'Open the alert (acknowledge here)'
                        url: '@{concat(\'https://portal.azure.com/#view/Microsoft_Azure_Monitoring_Alerts/AlertDetails.ReactView/alertId/\', encodeUriComponent(triggerBody()?[\'data\']?[\'essentials\']?[\'alertId\']))}'
                      }
                    ]
                  }
                }
              ]
            }
          }
        }
      }
      outputs: {}
    }
  }
}

var teamsLogicReceivers = (!empty(teamsWebhookUrl) && useTeamsLogicApp) ? [
  {
    name: 'teams-logic-app'
    resourceId: teamsLogic.id
    callbackUrl: listCallbackUrl('${teamsLogic.id}/triggers/manual', '2019-05-01').value
    useCommonAlertSchema: true
  }
] : []

var teamsWebhookReceivers = (!empty(teamsWebhookUrl) && !useTeamsLogicApp) ? [
  {
    name: 'teams-webhook'
    serviceUri: teamsWebhookUrl
    useCommonAlertSchema: true
  }
] : []

var emails = [for e in emailReceivers: {
  name: e.name
  emailAddress: e.emailAddress
  useCommonAlertSchema: true
}]

// ============================================================================ escalation Logic App

var ingestUri = '${harnessDcrEndpoint}/dataCollectionRules/${harnessDcrImmutableId}/streams/Custom-HarnessResults_CL?api-version=2023-01-01'
var armEndpoint = replace(environment().resourceManager, '.com/', '.com')
var msiMonitor = {
  type: 'ManagedServiceIdentity'
  audience: 'https://monitor.azure.com'
}

resource escalation 'Microsoft.Logic/workflows@2019-05-01' = if (enableEscalation) {
  name: escalationLogicAppName
  location: location
  tags: tags
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    state: 'Enabled'
    definition: {
      '$schema': 'https://schema.management.azure.com/providers/Microsoft.Logic/schemas/2016-06-01/workflowdefinition.json#'
      contentVersion: '1.0.0.0'
      triggers: {
        manual: {
          type: 'Request'
          kind: 'Http'
          inputs: {
            schema: {}
          }
        }
      }
      actions: {
        Alert_id: {
          type: 'Compose'
          runAfter: {}
          inputs: '@{triggerBody()?[\'data\']?[\'essentials\']?[\'alertId\']}'
        }
        Skip_resolved: {
          type: 'If'
          runAfter: {
            Alert_id: [ 'Succeeded' ]
          }
          expression: {
            and: [
              {
                equals: [ '@triggerBody()?[\'data\']?[\'essentials\']?[\'monitorCondition\']', 'Resolved' ]
              }
            ]
          }
          actions: {
            Stop_resolved: {
              type: 'Terminate'
              inputs: {
                runStatus: 'Succeeded'
              }
            }
          }
          else: {
            actions: {}
          }
        }
        Record_pending: {
          type: 'Http'
          runAfter: {
            Skip_resolved: [ 'Succeeded' ]
          }
          inputs: {
            method: 'POST'
            uri: ingestUri
            authentication: msiMonitor
            headers: {
              'Content-Type': 'application/json'
            }
            body: [
              {
                TimeGenerated: '@{utcNow()}'
                RecordType: 'delivery'
                workflow: 'azure-escalation'
                dedup_key: '@{outputs(\'Alert_id\')}'
                check_id: '@{triggerBody()?[\'data\']?[\'essentials\']?[\'alertRule\']}'
                channel: 'escalation'
                outcome: 'pending'
                retry_count: 0
                state: 'Open'
              }
            ]
          }
        }
        Wait: {
          type: 'Wait'
          // Every outcome of Record_pending (3.3.0 final, R3-16): a timed-out or skipped record must
          // not stop the escalation.
          runAfter: {
            Record_pending: [ 'Succeeded', 'Failed', 'TimedOut', 'Skipped' ]
          }
          inputs: {
            interval: {
              count: escalationWaitMinutes
              unit: 'Minute'
            }
          }
        }
        Get_alert_state: {
          type: 'Http'
          runAfter: {
            Wait: [ 'Succeeded' ]
          }
          inputs: {
            method: 'GET'
            uri: '${armEndpoint}@{outputs(\'Alert_id\')}?api-version=2019-05-05-preview'
            authentication: {
              type: 'ManagedServiceIdentity'
              audience: environment().resourceManager
            }
          }
        }
        Decide: {
          type: 'If'
          runAfter: {
            Get_alert_state: [ 'Succeeded', 'Failed', 'TimedOut' ]
          }
          // Fail safe: if the state cannot be read, escalate.
          // 3.3.1 (AZ-10): an alert nobody acknowledged that has already resolved (W-5: the site
          // came back inside the wait; monitorCondition Resolved, alertState still New) does not
          // wake the backup. Only Resolved cancels: a missing monitorCondition still escalates.
          expression: {
            or: [
              {
                not: {
                  equals: [ '@actions(\'Get_alert_state\')?[\'status\']', 'Succeeded' ]
                }
              }
              {
                and: [
                  {
                    equals: [ '@body(\'Get_alert_state\')?[\'properties\']?[\'essentials\']?[\'alertState\']', 'New' ]
                  }
                  {
                    not: {
                      equals: [ '@body(\'Get_alert_state\')?[\'properties\']?[\'essentials\']?[\'monitorCondition\']', 'Resolved' ]
                    }
                  }
                ]
              }
            ]
          }
          actions: {
            Record_escalated: {
              type: 'Http'
              inputs: {
                method: 'POST'
                uri: ingestUri
                authentication: msiMonitor
                headers: {
                  'Content-Type': 'application/json'
                }
                // This row fires the escalation rule (page not acknowledged) -> the backup action group.
                body: [
                  {
                    TimeGenerated: '@{utcNow()}'
                    RecordType: 'delivery'
                    workflow: 'azure-escalation'
                    dedup_key: '@{outputs(\'Alert_id\')}'
                    check_id: '@{triggerBody()?[\'data\']?[\'essentials\']?[\'alertRule\']}'
                    alert_title: '@{triggerBody()?[\'data\']?[\'essentials\']?[\'alertRule\']}'
                    channel: 'escalation'
                    outcome: 'sent'
                    retry_count: 0
                    state: 'Open'
                  }
                ]
              }
            }
          }
          else: {
            actions: {
              Record_cancelled: {
                type: 'Http'
                inputs: {
                  method: 'POST'
                  uri: ingestUri
                  authentication: msiMonitor
                  headers: {
                    'Content-Type': 'application/json'
                  }
                  body: [
                    {
                      TimeGenerated: '@{utcNow()}'
                      RecordType: 'delivery'
                      workflow: 'azure-escalation'
                      dedup_key: '@{outputs(\'Alert_id\')}'
                      check_id: '@{triggerBody()?[\'data\']?[\'essentials\']?[\'alertRule\']}'
                      channel: 'escalation'
                      outcome: 'cancelled'
                      retry_count: 0
                      // Acknowledged or Closed, or Resolved when the alert resolved by itself unacknowledged.
                      state: '@{if(equals(body(\'Get_alert_state\')?[\'properties\']?[\'essentials\']?[\'monitorCondition\'], \'Resolved\'), \'Resolved\', body(\'Get_alert_state\')?[\'properties\']?[\'essentials\']?[\'alertState\'])}'
                    }
                  ]
                }
              }
            }
          }
        }
      }
      outputs: {}
    }
  }
}

// Read alert state across the subscription (Alerts Management API).
module escalationReader '../notify/modules/subscription-role.bicep' = if (enableEscalation) {
  name: 'harness-escalation-reader'
  scope: subscription()
  params: {
    principalId: enableEscalation ? escalation!.identity.principalId : ''
    roleDefinitionId: '43d0d8ad-25c7-4714-9337-8ba259a9fe05' // Monitoring Reader
  }
}

// Write its delivery rows into HarnessResults_CL.
module escalationPublisher '../notify/modules/dcr-role.bicep' = if (enableEscalation && !empty(harnessDcrResourceId)) {
  name: 'harness-escalation-publisher'
  scope: resourceGroup(split(harnessDcrResourceId, '/')[2], split(harnessDcrResourceId, '/')[4])
  params: {
    dcrName: last(split(harnessDcrResourceId, '/'))
    principalId: enableEscalation ? escalation!.identity.principalId : ''
  }
}

var escalationReceivers = enableEscalation ? [
  {
    name: 'escalation-logic-app'
    resourceId: escalation.id
    callbackUrl: listCallbackUrl('${escalation.id}/triggers/manual', '2019-05-01').value
    useCommonAlertSchema: true
  }
] : []

// ============================================================================ action groups

resource agPage 'Microsoft.Insights/actionGroups@2023-01-01' = {
  name: pageActionGroupName
  location: 'global'
  tags: tags
  properties: {
    groupShortName: pageActionGroupShortName
    enabled: true
    smsReceivers: [for r in pageSmsReceivers: {
      name: r.name
      countryCode: r.countryCode
      phoneNumber: r.phoneNumber
    }]
    voiceReceivers: [for r in pageVoiceReceivers: {
      name: r.name
      countryCode: r.countryCode
      phoneNumber: r.phoneNumber
    }]
    emailReceivers: emails
    webhookReceivers: teamsWebhookReceivers
    logicAppReceivers: concat(teamsLogicReceivers, escalationReceivers)
  }
}

resource agBackup 'Microsoft.Insights/actionGroups@2023-01-01' = {
  name: backupActionGroupName
  location: 'global'
  tags: tags
  properties: {
    groupShortName: backupActionGroupShortName
    enabled: true
    smsReceivers: [for r in backupSmsReceivers: {
      name: r.name
      countryCode: r.countryCode
      phoneNumber: r.phoneNumber
    }]
    voiceReceivers: [for r in backupVoiceReceivers: {
      name: r.name
      countryCode: r.countryCode
      phoneNumber: r.phoneNumber
    }]
    emailReceivers: emails
    webhookReceivers: teamsWebhookReceivers
    logicAppReceivers: teamsLogicReceivers
  }
}

resource agNotify 'Microsoft.Insights/actionGroups@2023-01-01' = {
  name: notifyActionGroupName
  location: 'global'
  tags: tags
  properties: {
    groupShortName: notifyActionGroupShortName
    enabled: true
    emailReceivers: emails
    webhookReceivers: teamsWebhookReceivers
    logicAppReceivers: teamsLogicReceivers
  }
}

// ============================================================================ alert rules
// Each query keeps only rows ingested since the previous run plus 5 minutes (__FRESH__ becomes
// ingestion_time() > ago(<evaluationFrequencyMinutes + 5>m), M29 below), over a 2-hour window, so a
// late AuditLogs or AzureActivity row (ingestion delay) is still caught. Stateless: every new row
// alerts, and a row ingested in the 5-minute overlap of two runs alerts twice, by design.
//
// W-4 and Entra: a change to the Entra diagnostic setting (microsoft.aadiam) is a tenant-level
// operation and is NOT written to the subscription Activity Log, and Microsoft's Entra audit
// activity reference lists no activity for it either. W-4b covers it by its effect: AuditLogs stop
// arriving in this workspace (the export deleted, redirected or narrowed). W-4c does the same for
// AzureActivity (the subscription export).

// 3.3.0 (M29): each run looks back its period plus 5 minutes. Two runs are never exactly one
// period apart and a row is not always queryable the second it is ingested, so a window of exactly
// one period can miss a row between two runs. The price is a rare second alert for the same row.
var overlapMinutes = 5
var fresh = 'ingestion_time() > ago(${evaluationFrequencyMinutes + overlapMinutes}m)'
var frequency = 'PT${evaluationFrequencyMinutes}M'

var roleList = string(privilegedRoles)
var groupList = string(privilegedGroups)
var pipelineList = string(pipelineCallerIds)

var rules = [
  {
    legacy: 'harness-w1-priv-role-added'
    suffix: 'w1-privileged-role-added'
    item: 'W-1'
    entra: true
    display: 'Security harness: privileged directory role added (W-1, page)'
    severity: 0
    page: true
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
| project TimeGenerated, OperationName, Role, Actor, CorrelationId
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
    | project TimeGenerated, OperationName, Role, Actor, CorrelationId)
''', '__ROLES__', roleList), '__GROUPS__', groupList), '__FRESH__', fresh)
  }
  {
    legacy: 'harness-w2-sp-credential-added'
    suffix: 'w2-app-credential-added'
    item: 'W-2'
    entra: true
    display: 'Security harness: credential added to an app or service principal (W-2, page)'
    severity: 0
    page: true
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
    // only. A credential on a user-assigned managed identity is an ARM write: W-4 has it.
    or (OperationName startswith "Update application" and tostring(TargetResources) has "FederatedIdentityCredentials")
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)), Target = tostring(TargetResources[0].displayName)
| project TimeGenerated, OperationName, Target, Actor, CorrelationId
''', '__FRESH__', fresh)
  }
  {
    legacy: 'harness-w3-app-change-outside-pipeline'
    suffix: 'w3-app-changed-outside-pipeline'
    item: 'W-3'
    entra: false
    display: 'Security harness: app deployed or changed outside the pipeline (W-3, page)'
    severity: 0
    page: true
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
| project TimeGenerated, OperationNameValue, ResourceGroup, Resource = _ResourceId, Caller, CallerIpAddress, CorrelationId
''', '__PIPELINE__', pipelineList), '__FRESH__', fresh)
  }
  {
    legacy: 'harness-w4-diagnostic-settings-changed'
    suffix: 'w4-monitoring-changed'
    item: 'W-4'
    entra: false
    display: 'Security harness: monitoring or diagnostic settings changed (W-4, page)'
    severity: 0
    page: true
    query: replace('''
AzureActivity
| where __FRESH__
| where ActivityStatusValue in~ ("Success", "Succeeded")
| where OperationNameValue in~ ("MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/WRITE", "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE",
    "MICROSOFT.AADIAM/DIAGNOSTICSETTINGS/WRITE", "MICROSOFT.AADIAM/DIAGNOSTICSETTINGS/DELETE",
    "MICROSOFT.INSIGHTS/SCHEDULEDQUERYRULES/WRITE", "MICROSOFT.INSIGHTS/SCHEDULEDQUERYRULES/DELETE",
    "MICROSOFT.INSIGHTS/ACTIONGROUPS/WRITE", "MICROSOFT.INSIGHTS/ACTIONGROUPS/DELETE",
    "MICROSOFT.OPERATIONALINSIGHTS/WORKSPACES/DELETE", "MICROSOFT.OPERATIONALINSIGHTS/WORKSPACES/PURGE/ACTION",
    "MICROSOFT.INSIGHTS/DATACOLLECTIONRULES/DELETE",
    // 3.3.0 (I14): other ways to blind the alerts. Alert processing rules (one can strip the action
    // groups from every alert), the harness DCR's stream, workspace tables, the Teams and
    // escalation Logic Apps, metric alerts and web tests (W-5), and a federated credential on the
    // GitHub identity (another repo could then write rows, page rows included).
    "MICROSOFT.ALERTSMANAGEMENT/ACTIONRULES/WRITE", "MICROSOFT.ALERTSMANAGEMENT/ACTIONRULES/DELETE",
    "MICROSOFT.INSIGHTS/DATACOLLECTIONRULES/WRITE",
    "MICROSOFT.OPERATIONALINSIGHTS/WORKSPACES/TABLES/WRITE", "MICROSOFT.OPERATIONALINSIGHTS/WORKSPACES/TABLES/DELETE",
    "MICROSOFT.LOGIC/WORKFLOWS/WRITE", "MICROSOFT.LOGIC/WORKFLOWS/DELETE", "MICROSOFT.LOGIC/WORKFLOWS/DISABLE/ACTION",
    "MICROSOFT.INSIGHTS/METRICALERTS/WRITE", "MICROSOFT.INSIGHTS/METRICALERTS/DELETE",
    "MICROSOFT.INSIGHTS/WEBTESTS/WRITE", "MICROSOFT.INSIGHTS/WEBTESTS/DELETE",
    "MICROSOFT.MANAGEDIDENTITY/USERASSIGNEDIDENTITIES/FEDERATEDIDENTITYCREDENTIALS/WRITE")
| project TimeGenerated, OperationNameValue, Resource = _ResourceId, Caller, CallerIpAddress, CorrelationId
''', '__FRESH__', fresh)
  }
  {
    legacy: 'harness-n4-new-user-or-guest'
    suffix: 'n4-user-or-guest-added'
    item: 'N-4'
    entra: true
    display: 'Security harness: new user or guest invited (N-4)'
    severity: 2
    page: false
    query: replace('''
AuditLogs
| where __FRESH__
| where Result == "success" and OperationName in ("Add user", "Invite external user")
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)), Target = tostring(TargetResources[0].userPrincipalName)
| project TimeGenerated, OperationName, Target, Actor
''', '__FRESH__', fresh)
  }
  {
    legacy: 'harness-n8-app-or-consent'
    suffix: 'n8-app-or-consent-added'
    item: 'N-8'
    entra: true
    display: 'Security harness: new app registration or consent grant (N-8)'
    severity: 2
    page: false
    query: replace('''
AuditLogs
| where __FRESH__
| where Result == "success"
| where OperationName in ("Add application", "Consent to application", "Add delegated permission grant", "Add app role assignment to service principal")
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)), Target = tostring(TargetResources[0].displayName)
| project TimeGenerated, OperationName, Target, Actor
''', '__FRESH__', fresh)
  }
  {
    legacy: 'harness-n5-role-assignment'
    suffix: 'n5-role-assigned'
    item: 'N-5 / N-8'
    entra: false
    display: 'Security harness: role assigned at subscription or resource group (N-5)'
    severity: 2
    page: false
    query: replace('''
AzureActivity
| where __FRESH__
| where ActivityStatusValue in~ ("Success", "Succeeded")
| where OperationNameValue in~ ("MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/DELETE")
| extend Scope = tostring(parse_json(Properties).entity)
| where Scope !contains "/providers/Microsoft.KeyVault/"
| extend Level = iff(Scope matches regex @"(?i)^/subscriptions/[^/]+/providers/Microsoft.Authorization/", "subscription", "resource group or below")
| project TimeGenerated, OperationNameValue, Level, Scope, Caller, CallerIpAddress
''', '__FRESH__', fresh)
  }
  {
    legacy: 'harness-n6-key-vault-access'
    suffix: 'n6-key-vault-access-changed'
    item: 'N-6'
    entra: false
    display: 'Security harness: Key Vault access changed (N-6)'
    severity: 1
    page: false
    query: replace('''
AzureActivity
| where __FRESH__
| where ActivityStatusValue in~ ("Success", "Succeeded")
| where OperationNameValue in~ ("MICROSOFT.KEYVAULT/VAULTS/ACCESSPOLICIES/WRITE", "MICROSOFT.KEYVAULT/VAULTS/WRITE")
    or (OperationNameValue in~ ("MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/DELETE")
        and tostring(parse_json(Properties).entity) contains "/providers/Microsoft.KeyVault/")
| project TimeGenerated, OperationNameValue, Resource = _ResourceId, Caller, CallerIpAddress
''', '__FRESH__', fresh)
  }
]

resource alertRules 'Microsoft.Insights/scheduledQueryRules@2023-03-15-preview' = [for r in rules: if (r.entra ? enableEntraRules : enableActivityRules) {
  name: legacyNames ? r.legacy : '${rulePrefix}-${r.suffix}'
  location: location
  tags: tags
  properties: {
    displayName: r.display
    description: '${r.item}: see harness/azure/estate/README.md for the owner and the response card.'
    severity: r.severity
    enabled: true
    scopes: [ ws ]
    evaluationFrequency: frequency
    windowSize: 'PT2H'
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
    autoMitigate: false
    actions: {
      actionGroups: [ r.page ? agPage.id : agNotify.id ]
    }
  }
}]

// ============================================================================ W-4b and W-4c: a source went quiet
// 3.3.0 (I14). Hourly and stateful, like the missed-run rules: one alert when the table has had no
// row for the set number of hours, resolved by itself when rows arrive again. 3.3.0 final (R3-20):
// the hours are parameters (auditLogsSilentHours, activityLogSilentHours), 48 by default: a small
// tenant can go a day without a directory event and a quiet subscription a day or two without an
// Activity Log entry. 48 hours is the most a log alert can see (its window is at most 2 days).
// Notify, not page: a quiet table is not always an attack.
// 3.3.1 (K3): do not raise the hours past 48 with ago() in the query: Azure clips every log alert
// query to 2 days, so ago(7d) still sees 48 hours and the rule fires just the same. A tenant quiet
// for more than 2 days fires these rules with the export intact (README, the quiet-tenant note);
// only a heartbeat through the same export tells quiet from broken.
var silentRules = [
  {
    legacy: 'harness-w4b-audit-logs-silent'
    suffix: 'w4b-entra-audit-log-silent'
    item: 'W-4b'
    entra: true
    display: 'Security harness: no Entra AuditLogs for ${auditLogsSilentHours} hours, the Entra export may be gone (W-4b)'
    query: 'union isfuzzy=true (AuditLogs | where TimeGenerated > ago(${auditLogsSilentHours}h) | count) | summarize rows = sum(Count) | where rows == 0'
    window: 'P2D'
  }
  {
    legacy: 'harness-w4c-activity-log-silent'
    suffix: 'w4c-activity-log-silent'
    item: 'W-4c'
    entra: false
    display: 'Security harness: no Activity Log for ${activityLogSilentHours} hours, the subscription export may be gone (W-4c)'
    query: 'union isfuzzy=true (AzureActivity | where TimeGenerated > ago(${activityLogSilentHours}h) | count) | summarize rows = sum(Count) | where rows == 0'
    window: 'P2D'
  }
]

resource silentAlertRules 'Microsoft.Insights/scheduledQueryRules@2023-03-15-preview' = [for r in silentRules: if (r.entra ? enableEntraRules : enableActivityRules) {
  name: legacyNames ? r.legacy : '${rulePrefix}-${r.suffix}'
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
      actionGroups: [ agNotify.id ]
    }
  }
}]

// The escalation Logic App writes outcome "sent" after the wait; this rule pages the backup.
// Rows are in HarnessResults_CL, so harness/azure must be deployed first. It runs at the same
// frequency as the other rules, so the backup is paged escalationWaitMinutes plus up to
// evaluationFrequencyMinutes (plus ingestion delay) after the first page.
resource escalateRule 'Microsoft.Insights/scheduledQueryRules@2023-03-15-preview' = if (enableEscalation) {
  name: legacyNames ? 'harness-escalate-to-backup' : '${rulePrefix}-page-not-acknowledged'
  location: location
  tags: tags
  properties: {
    displayName: 'Security harness: page not acknowledged in ${escalationWaitMinutes} minutes, paging the backup'
    severity: 0
    enabled: true
    scopes: [ ws ]
    evaluationFrequency: frequency
    windowSize: 'PT1H'
    criteria: {
      allOf: [
        {
          query: 'HarnessResults_CL | where ${fresh} | where RecordType == "delivery" and channel == "escalation" and outcome == "sent" | project TimeGenerated, check_id, dedup_key'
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
    autoMitigate: false
    actions: {
      actionGroups: [ agBackup.id ]
    }
  }
}

// 3.3.1 (AZ-7): a failed run of the Teams Logic App (the Teams Workflows webhook deleted or turned
// off, its flow owner gone, Teams refusing the card after the retries) means every alert that
// reaches Teams through it is lost, and for the Azure-only alerts (missed-run, collector-missed,
// W-4b and W-4c, N-4 to N-8) Teams may be the only channel. This metric alert goes to the page
// group (SMS and voice, which setup.sh requires): the notify group may have no other receiver.
// Severity 1, not 0: Teams down is not an incident in the estate. Stateful (autoMitigate): one
// page while runs keep failing, resolved by the next good run. The page group also holds the Teams
// Logic App (its post fails too, which keeps the alert fired, not a second page) and, when
// escalation is on, the escalation Logic App: acknowledge the alert to stop the backup page.
resource teamsFailedAlert 'Microsoft.Insights/metricAlerts@2018-03-01' = if (!empty(teamsWebhookUrl) && useTeamsLogicApp) {
  name: legacyNames ? 'harness-teams-run-failed' : '${rulePrefix}-teams-run-failed'
  location: 'global'
  tags: tags
  properties: {
    description: 'Security harness: the Teams Logic App run failed, so alerts are not reaching Teams (paging)'
    severity: 1
    enabled: true
    scopes: [ teamsLogic.id ]
    evaluationFrequency: 'PT5M'
    windowSize: 'PT15M'
    criteria: {
      'odata.type': 'Microsoft.Azure.Monitor.SingleResourceMultipleMetricCriteria'
      allOf: [
        {
          criterionType: 'StaticThresholdCriterion'
          name: 'RunsFailed'
          metricName: 'RunsFailed'
          metricNamespace: 'Microsoft.Logic/workflows'
          operator: 'GreaterThan'
          threshold: 0
          timeAggregation: 'Total'
        }
      ]
    }
    autoMitigate: true
    actions: [
      {
        actionGroupId: agPage.id
      }
    ]
  }
}

// ============================================================================ W-5 and N-3 web tests

// 3.3.0 final (R3-16): a failed run of the escalation Logic App (its "sent" row refused: a role
// assignment not there yet, a recreated DCR, throttling) would page nobody, since the backup is
// paged only through that row. This metric alert pages the backup directly on any failed run.
resource escalationFailedAlert 'Microsoft.Insights/metricAlerts@2018-03-01' = if (enableEscalation) {
  name: legacyNames ? 'harness-escalation-run-failed' : '${rulePrefix}-escalation-run-failed'
  location: 'global'
  tags: tags
  properties: {
    description: 'Security harness: the escalation Logic App run failed, so a page may not reach the backup (paging the backup)'
    severity: 0
    enabled: true
    scopes: [ escalation.id ]
    evaluationFrequency: 'PT5M'
    windowSize: 'PT15M'
    criteria: {
      'odata.type': 'Microsoft.Azure.Monitor.SingleResourceMultipleMetricCriteria'
      allOf: [
        {
          criterionType: 'StaticThresholdCriterion'
          name: 'RunsFailed'
          metricName: 'RunsFailed'
          metricNamespace: 'Microsoft.Logic/workflows'
          operator: 'GreaterThan'
          threshold: 0
          timeAggregation: 'Total'
        }
      ]
    }
    autoMitigate: true
    actions: [
      {
        actionGroupId: agBackup.id
      }
    ]
  }
}

var prodTests = [for u in productionUrls: { name: u.name, url: u.url, status: 200, forbiddenText: '', page: true }]
var exposureTests = [for u in exposureUrls: { name: u.name, url: u.url, status: u.expectedStatus, forbiddenText: u.forbiddenText, page: false }]
var tests = concat(prodTests, exposureTests)

resource webTests 'Microsoft.Insights/webtests@2022-06-15' = [for t in tests: if (!empty(appInsightsId)) {
  name: legacyNames ? 'wt-harness-${t.name}' : 'webtest-${installStem}-${t.name}'
  location: location
  kind: 'standard'
  tags: union(tags, {
    'hidden-link:${appInsightsId}': 'Resource'
  })
  properties: {
    SyntheticMonitorId: legacyNames ? 'wt-harness-${t.name}' : 'webtest-${installStem}-${t.name}'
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

resource webTestAlerts 'Microsoft.Insights/metricAlerts@2018-03-01' = [for (t, i) in tests: if (!empty(appInsightsId)) {
  name: legacyNames ? 'harness-webtest-${t.name}' : (t.page ? '${rulePrefix}-w5-site-down-${t.name}' : '${rulePrefix}-n3-exposed-${t.name}')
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
        actionGroupId: t.page ? agPage.id : agNotify.id
      }
    ]
  }
}]

output pageActionGroupId string = agPage.id
output notifyActionGroupId string = agNotify.id
output backupActionGroupId string = agBackup.id
output escalationPrincipalId string = enableEscalation ? escalation!.identity.principalId : ''
