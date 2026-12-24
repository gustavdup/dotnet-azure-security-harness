// Who gets alerts (step notify, deployment harness-notify, part core): the action groups of the three
// paging levels of harness/config/alert-routes.yml (call: page; text: page-text, only with SMS
// numbers; notify) and the page backup, the optional Teams Logic App (common alert schema -> Adaptive Card),
// the optional escalation Logic App (unacknowledged page -> backup) with its two role assignments,
// and the alerts that watch the paging path itself (decision D3): page-not-acknowledged,
// teams-run-failed, escalation-run-failed. Every other rule file finds the action groups by name
// (Bicep `existing`), so there is one paging path.
//
// harness/azure/setup.sh notify deploys it (after step core: the escalation needs the harness DCR).
// Each NEW e-mail receiver gets a message from Azure with a one-time confirmation code that must be
// entered within 30 minutes, or that address gets no alerts. Writing action groups, Logic Apps and
// rules is an operation rule W-4 watches: a deploy pages the on-call owner (once per resource type it writes).
//
// Build only here: az bicep build -f harness/azure/notify/notify.bicep

targetScope = 'resourceGroup'

@description('Existing Log Analytics workspace that holds HarnessResults_CL (page-not-acknowledged reads it).')
param workspaceName string

param location string = resourceGroup().location

// ---- receivers --------------------------------------------------------------------------------

@description('SMS receivers of the call level (page group): [{ name, countryCode, phoneNumber }]. countryCode without +, e.g. "1" (your country code). setup.sh: CALL_SMS, else PAGE_SMS.')
param pageSmsReceivers array = []

@description('Voice call receivers of the call level (page group): [{ name, countryCode, phoneNumber }]. setup.sh: CALL_VOICE, else PAGE_VOICE.')
param pageVoiceReceivers array = []

@description('SMS receivers of the text level (page-text group, no call): [{ name, countryCode, phoneNumber }]. setup.sh: TEXT_SMS, else PAGE_SMS. Empty: the page-text group is not created and setup routes text-level items to the page group.')
param pageTextSmsReceivers array = []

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

@description('Deploy the escalation Logic App. Needs the harness DCR (step core) to record its steps and to trigger the backup rule.')
param enableEscalation bool = false

@description('Minutes to wait for Acknowledged or Closed before paging the backup.')
@minValue(5)
param escalationWaitMinutes int = 15

@description('Output dcrEndpoint of deployment harness-core (Logs Ingestion endpoint of the harness DCR).')
param harnessDcrEndpoint string = ''

@description('Output dcrImmutableId of deployment harness-core.')
param harnessDcrImmutableId string = ''

@description('Output dcrResourceId of deployment harness-core. The escalation Logic App gets Monitoring Metrics Publisher on it.')
param harnessDcrResourceId string = ''

// ---- names and tags ---------------------------------------------------------------------------
// setup.sh passes the names derived from the resource group (<type>-<stem>-<purpose>,
// harness/docs/SETUP-GUIDE.md 2.1) and recorded in setup.env.

@description('Stem of this install (the resource group name without rg-, with harness in it), e.g. harness-app. Rule names are alert-<installStem>-<suffix>.')
param installStem string

param pageActionGroupName string
param pageTextActionGroupName string
param backupActionGroupName string
param notifyActionGroupName string

@description('Short names shown in SMS and e-mail (at most 12 characters).')
@maxLength(12)
param pageActionGroupShortName string = 'HarnessPage'
@maxLength(12)
param pageTextActionGroupShortName string = 'HarnessText'
@maxLength(12)
param backupActionGroupShortName string = 'HarnessBkup'
@maxLength(12)
param notifyActionGroupShortName string = 'HarnessInfo'

@maxLength(43)
param teamsLogicAppName string
@maxLength(43)
param escalationLogicAppName string

@description('How often page-not-acknowledged runs, in minutes (setup.sh: FREQUENCY_MINUTES, default 15).')
@allowed([ 5, 10, 15 ])
param evaluationFrequencyMinutes int = 15

@description('Tags on every resource: workload, harness-install, harness-part=core, managed-by, harness-version (setup.sh: lib/names.sh tags_json core).')
param tags object = {}

@description('Revision of step notify that this deployment is (setup-questions.json steps[notify].revision). Recorded as an output, so upgrade can tell whether the shipped revision is newer.')
param stepRevision int = 0

var rulePrefix = 'alert-${installStem}'
var ws = resourceId('Microsoft.OperationalInsights/workspaces', workspaceName)

// 4.0.0-beta.5 (review of #328): page-not-acknowledged never misses a backup page for run timing and
// pages it once per alert. Each run reads the escalation rows ingested in the last holdMinutes (a run
// that is late, retried or skipped loses nothing while some run happens within about 1.5 hours), and
// the rule is stateful with the alert id (dedup_key) as its dimension: Azure fires each alert's backup
// page once and resolves it by itself about 2 to 3 periods after it leaves the hold (the backup's e-mail
// and SMS receivers then get a Resolved notice). 3.3.0 (M29) looked back the period plus 5 minutes,
// stateless: a row in that overlap paged the backup twice, and a run more than 5 minutes late lost one.
// At most 300 alerts per run and 5,000 fired are evaluated for a stateful rule (Azure limits); more
// than 250 unacknowledged pages in 2 hours share one overflow key.
var lagMinutes = 5
var holdMinutes = 120
var frequency = 'PT${evaluationFrequencyMinutes}M'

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
module escalationReader 'modules/subscription-role.bicep' = if (enableEscalation) {
  name: 'harness-escalation-reader'
  scope: subscription()
  params: {
    principalId: enableEscalation ? escalation!.identity.principalId : ''
    roleDefinitionId: '43d0d8ad-25c7-4714-9337-8ba259a9fe05' // Monitoring Reader
  }
}

// Write its delivery rows into HarnessResults_CL.
module escalationPublisher 'modules/dcr-role.bicep' = if (enableEscalation && !empty(harnessDcrResourceId)) {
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

// The text level (3.4.0): SMS and e-mail, no voice call. The same e-mail, Teams and escalation receivers
// as the page group, so an unacknowledged text page escalates to the backup like a call page.
resource agPageText 'Microsoft.Insights/actionGroups@2023-01-01' = if (!empty(pageTextSmsReceivers)) {
  name: pageTextActionGroupName
  location: 'global'
  tags: tags
  properties: {
    groupShortName: pageTextActionGroupShortName
    enabled: true
    smsReceivers: [for r in pageTextSmsReceivers: {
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

// ============================================================================ paging-health alerts (D3)

// The escalation Logic App writes outcome "sent" after the wait; this rule pages the backup.
// Rows are in HarnessResults_CL, so step core must be deployed first. It runs at the same
// frequency as the other rules, so the backup is paged escalationWaitMinutes plus up to
// evaluationFrequencyMinutes + lagMinutes after the first page (more when a run is late).
resource escalateRule 'Microsoft.Insights/scheduledQueryRules@2023-03-15-preview' = if (enableEscalation) {
  name: '${rulePrefix}-page-not-acknowledged'
  location: location
  tags: tags
  properties: {
    displayName: 'Security harness: page not acknowledged in ${escalationWaitMinutes} minutes, paging the backup'
    severity: 0
    enabled: true
    scopes: [ ws ]
    evaluationFrequency: frequency
    windowSize: 'PT3H'
    criteria: {
      allOf: [
        {
          query: 'HarnessResults_CL | where RecordType == "delivery" and channel == "escalation" and outcome == "sent" | summarize first_seen = min(ingestion_time()), arg_min(TimeGenerated, check_id) by dedup_key | where first_seen > ago(${holdMinutes}m) and first_seen <= ago(${lagMinutes}m) | order by first_seen asc | extend n = row_number() | extend Key = iff(n <= 250, dedup_key, strcat("more than 250 alerts, first seen from ", tostring(bin(first_seen, ${evaluationFrequencyMinutes}m)), ", see the query results")) | project TimeGenerated, Key, check_id, dedup_key, first_seen'
          timeAggregation: 'Count'
          dimensions: [
            {
              name: 'Key'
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
  name: '${rulePrefix}-teams-run-failed'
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

// 3.3.0 final (R3-16): a failed run of the escalation Logic App (its "sent" row refused: a role
// assignment not there yet, a recreated DCR, throttling) would page nobody, since the backup is
// paged only through that row. This metric alert pages the backup directly on any failed run.
resource escalationFailedAlert 'Microsoft.Insights/metricAlerts@2018-03-01' = if (enableEscalation) {
  name: '${rulePrefix}-escalation-run-failed'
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

output pageActionGroupId string = agPage.id
output notifyActionGroupId string = agNotify.id
@description('Empty when the page-text group is not created (no text SMS number): text-level items then page through the page group.')
output pageTextActionGroupId string = empty(pageTextSmsReceivers) ? '' : agPageText.id
output backupActionGroupId string = agBackup.id
output escalationPrincipalId string = enableEscalation ? escalation!.identity.principalId : ''

@description('The revision of step notify this deployment is (param stepRevision).')
output stepRevision int = stepRevision
