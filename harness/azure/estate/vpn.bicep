// VPN sign-in alerts (estate part, team-owned after install). Deployed by `setup.sh estate-vpn`,
// deployment name harness-estate-vpn. Read harness/azure/estate/VPN.md first.
//
// Deploys, into the harness resource group:
//   - the sign-in function HarnessSignin() for the chosen source (vpn-function.bicep), before the rules;
//   - for VPN_LOG_SOURCE='fortigate-syslog': the forwarder's data collection rule (vpn-forwarder.bicep);
//   - the VPN rules V-0 to V-6b below. Every rule reads only HarnessSignin(), never a source table.
//
// Switching the source (VPN_LOG_SOURCE, then estate-vpn again) is clean because this template always
// deploys the same rule set and only turns rules on or off: nothing is deleted, no rule is left
// reading a source that is gone. A rule that cannot apply to the source (V-5 needs Entra, V-6b needs
// the FortiGate) or has nothing to compare with (V-1 and V-6b need allowed countries, V-6 needs admin
// users) is deployed disabled. A disabled log alert rule costs nothing.
//
// Routing: by the item's level in harness/config/alert-routes.yml (3.4.0): V-3b text and V-6b call by
// default (plan 2.10, decision D10), every other item e-mail (notify group).
//
// Build only here: az bicep build -f harness/azure/estate/vpn.bicep

targetScope = 'resourceGroup'

@description('Existing Log Analytics workspace (the harness workspace).')
param workspaceName string

param location string = resourceGroup().location

// ---- source (decision D10: changeable later) -----------------------------------------------------

@description('Where VPN sign-ins come from: none (rules deployed off, function is the stub), entra-signin (Entra SigninLogs, needs Entra ID P1), fortigate-syslog (FortiGate through a forwarder, vpn-forwarder.bicep).')
@allowed([ 'none', 'entra-signin', 'fortigate-syslog' ])
param source string = 'none'

@description('fortigate-syslog only: the table the forwarder writes. Syslog (default, plain syslog) or CommonSecurityLog (CEF, only when Microsoft Sentinel is on the workspace). VPN.md "Which table".')
@allowed([ 'Syslog', 'CommonSecurityLog' ])
param forwarderTable string = 'Syslog'

@description('entra-signin only: display name of the VPN enterprise app in Entra. Empty: every Entra sign-in.')
param vpnEntraApp string = ''

// ---- what counts as normal ------------------------------------------------------------------------

@description('Country names (as geo_info_from_ip_address writes them, for example "United States") people sign in from. Empty: V-1 and V-6b are off.')
param allowedCountries array = []

@description('User names whose every VPN sign-in sends an e-mail (V-6), as the source writes them (user principal name for Entra, FortiGate user name). Empty: V-6 is off.')
param adminUsers array = []

@description('V-4 working hours, local time: first hour of work (0 to 23).')
@minValue(0)
@maxValue(23)
param workStartHour int = 7

@description('V-4 working hours, local time: the hour work ends (1 to 24).')
@minValue(1)
@maxValue(24)
param workEndHour int = 19

@description('V-4: local time minus UTC in minutes, for example 0 for UTC, 120 for UTC+02:00 or -300 for UTC-05:00.')
@minValue(-720)
@maxValue(840)
param utcOffsetMinutes int = 0

@description('V-4: true counts Saturday and Sunday as outside working hours.')
param weekdaysOnly bool = true

// ---- rules that are off by default --------------------------------------------------------------

@description('V-4 (sign-in outside working hours). Off by default: noisy for a team that works late.')
param enableOutOfHours bool = false

@description('V-5 (sign-in from a device that is not managed or compliant). Off by default; Entra source only.')
param enableUnmanagedDevice bool = false

// ---- thresholds ---------------------------------------------------------------------------------

@description('V-3 and V-3b: failures for one user that count as repeated.')
@minValue(3)
param failureThreshold int = 10

@description('V-3: minutes in which those failures must happen.')
@minValue(5)
@maxValue(60)
param failureWindowMinutes int = 15

@description('V-3 and V-3b: distinct users failing from one address that count as a password spray.')
@minValue(3)
param sprayUserThreshold int = 8

@description('V-3: minutes in which the spray must happen.')
@minValue(5)
@maxValue(60)
param sprayWindowMinutes int = 30

@description('V-2: two successes for one user from two countries within this many hours.')
@minValue(1)
@maxValue(24)
param travelHours int = 4

@description('How often the sign-in rules run, in minutes. About USD 0.50 a rule a month at 15 (VERIFY for your region).')
@allowed([ 5, 10, 15 ])
param evaluationFrequencyMinutes int = 15

// ---- names and tags -----------------------------------------------------------------------------

@description('Stem of this install (the resource group name without its prefix), used in rule names.')
param installStem string = 'harness'

@description('Existing notify (e-mail) action group, deployed by the notify step.')
param notifyActionGroupName string = 'ag-harness-notify'

@description('Existing page action group (call level: voice, SMS and e-mail), deployed by the notify step.')
param pageActionGroupName string = 'ag-harness-page'

@description('Existing page-text action group (text level: SMS and e-mail), deployed by the notify step. setup.sh passes the page group when the install has no text SMS number.')
param pageTextActionGroupName string = 'ag-harness-page-text'

@description('Paging level of each alert-routes.yml wake_up item, call or text (setup.sh: python3 harness/azure/lib/paging_levels.py --json). A rule whose item is not in it goes to the notify group.')
param pageLevels object

@description('Tags on every rule (setup.sh passes the estate part tags).')
param tags object = {
  workload: 'security-harness'
  'harness-install': installStem
  'harness-part': 'estate'
  'managed-by': 'team'
}

var rulePrefix = 'alert-${installStem}'
var ws = resourceId('Microsoft.OperationalInsights/workspaces', workspaceName)
var on = source != 'none'

// 4.0.0-beta.5: each run reads exactly one period of ingestion time, ending lagMinutes ago: rows
// ingested in (now - period - lag, now - lag]. A late row still alerts, and the windows of two runs
// never overlap, so it alerts once (3.3.0 M29 looked back the period plus 5 minutes and alerted twice
// for a row in the overlap). V-2 and V-3 apply the same window to the newest row of a user or address.
var lagMinutes = 5
var freshMinutes = evaluationFrequencyMinutes + lagMinutes
var fresh = 'Ingested > ago(${freshMinutes}m) and Ingested <= ago(${lagMinutes}m)'
var freshLast = 'LastIngested > ago(${freshMinutes}m) and LastIngested <= ago(${lagMinutes}m)'
var frequency = 'PT${evaluationFrequencyMinutes}M'

// V-0: the forwarder sends the FortiGate's 5-minute performance statistics as a heartbeat, so 2 hours
// of nothing means the path is broken. Entra writes only sign-ins: 48 hours, the most a log alert can
// see (a long holiday fires it, the same caveat as W-4b).
var silentHours = source == 'fortigate-syslog' ? 2 : 48

var allowedList = string(allowedCountries)
var adminList = string(map(adminUsers, u => toLower(string(u))))

var people = '("vpn", "entra")'

var rules = [
  {
    suffix: 'v0-vpn-source-silent'
    item: 'V-0'
    display: 'VPN: no sign-in log rows for ${silentHours} hours, the log source may be broken (V-0)'
    severity: 2
    enabled: on
    frequency: source == 'fortigate-syslog' ? 'PT15M' : 'PT1H'
    window: source == 'fortigate-syslog' ? 'PT2H' : 'P2D'
    stateful: true
    query: replace('''
HarnessSignin()
| where TimeGenerated > ago(__SILENTH__h)
| count
| where Count == 0
''', '__SILENTH__', string(silentHours))
  }
  {
    suffix: 'v1-vpn-country-not-allowed'
    item: 'V-1'
    display: 'VPN: successful sign-in from a country outside the allowed list (V-1)'
    severity: 2
    enabled: on && !empty(allowedCountries)
    frequency: frequency
    window: 'PT2H'
    stateful: false
    query: replace(replace(replace('''
HarnessSignin()
| where __FRESH__
| where Service in __PEOPLE__ and Result == "success"
| where isnotempty(Country) and Country !in~ (dynamic(__ALLOWED__))
| project TimeGenerated, User, SrcIp, Country, Service, Source
''', '__FRESH__', fresh), '__PEOPLE__', people), '__ALLOWED__', allowedList)
  }
  {
    suffix: 'v2-vpn-impossible-travel'
    item: 'V-2'
    display: 'VPN: one user signed in from two countries within ${travelHours} hours (V-2)'
    severity: 2
    enabled: on
    frequency: frequency
    window: 'PT${travelHours + 1}H'
    stateful: false
    query: replace(replace(replace('''
HarnessSignin()
| where TimeGenerated > ago(__TRAVELH__h)
| where Service in __PEOPLE__ and Result == "success" and isnotempty(Country)
| summarize Countries = make_set(Country), Addresses = make_set(SrcIp), First = min(TimeGenerated), Last = max(TimeGenerated), LastIngested = max(Ingested) by User
| where array_length(Countries) > 1 and __FRESHLAST__
| project User, Countries, Addresses, First, Last
''', '__TRAVELH__', string(travelHours)), '__PEOPLE__', people), '__FRESHLAST__', freshLast)
  }
  {
    suffix: 'v3-vpn-repeated-failures'
    item: 'V-3'
    display: 'VPN: repeated failed sign-ins for one user, or a password spray from one address (V-3)'
    severity: 2
    enabled: on
    frequency: frequency
    window: 'PT1H'
    stateful: false
    query: replace(replace(replace(replace(replace(replace('''
let fails = HarnessSignin() | where Service in __PEOPLE__ and Result == "failure";
union
    (fails | where TimeGenerated > ago(__FAILMIN__m)
        | summarize Failures = count(), Users = dcount(User), LastIngested = max(Ingested) by Key = User
        | where Failures >= __FAILS__ | extend Pattern = "repeated failures for one user"),
    (fails | where TimeGenerated > ago(__SPRAYMIN__m)
        | summarize Failures = count(), Users = dcount(User), LastIngested = max(Ingested) by Key = SrcIp
        | where Users >= __SPRAY__ | extend Pattern = "password spray from one address")
| where __FRESHLAST__
| project Pattern, Key, Failures, Users
''', '__PEOPLE__', people), '__FAILMIN__', string(failureWindowMinutes)), '__FAILS__', string(failureThreshold)), '__SPRAYMIN__', string(sprayWindowMinutes)), '__SPRAY__', string(sprayUserThreshold)), '__FRESHLAST__', freshLast)
  }
  {
    suffix: 'v3b-vpn-success-after-failures'
    item: 'V-3b'
    display: 'VPN: successful sign-in right after a burst of failures (V-3b, page)'
    severity: 0
    enabled: on
    frequency: frequency
    window: 'PT2H'
    stateful: false
    query: replace(replace(replace(replace('''
let fails = HarnessSignin() | where TimeGenerated > ago(1h) and Service in __PEOPLE__ and Result == "failure";
let byUser = fails | summarize Failures = count(), BurstStart = min(TimeGenerated) by Key = User | where Failures >= __FAILS__;
let byIp = fails | summarize Failures = dcount(User), BurstStart = min(TimeGenerated) by Key = SrcIp | where Failures >= __SPRAY__;
let ok = HarnessSignin() | where __FRESH__ | where Service in __PEOPLE__ and Result == "success";
union
    (ok | join kind=inner (byUser) on $left.User == $right.Key | extend Pattern = "success for a user after repeated failures"),
    (ok | join kind=inner (byIp) on $left.SrcIp == $right.Key | extend Pattern = "success from an address after a password spray")
| where TimeGenerated >= BurstStart
| project TimeGenerated, User, SrcIp, Country, Pattern, Failures
''', '__PEOPLE__', people), '__FAILS__', string(failureThreshold)), '__SPRAY__', string(sprayUserThreshold)), '__FRESH__', fresh)
  }
  {
    suffix: 'v4-vpn-outside-work-hours'
    item: 'V-4'
    display: 'VPN: successful sign-in outside working hours (V-4)'
    severity: 3
    enabled: on && enableOutOfHours
    frequency: frequency
    window: 'PT2H'
    stateful: false
    query: replace(replace(replace(replace(replace(replace('''
HarnessSignin()
| where __FRESH__
| where Service in __PEOPLE__ and Result == "success"
| extend Local = TimeGenerated + __OFFSET__m
| extend Hour = hourofday(Local), Day = toint(dayofweek(Local) / 1d)
| where Hour < __START__ or Hour >= __END__ or (__WEEKDAYS__ and Day in (0, 6))
| project TimeGenerated, Local, User, SrcIp, Country
''', '__FRESH__', fresh), '__PEOPLE__', people), '__OFFSET__', string(utcOffsetMinutes)), '__START__', string(workStartHour)), '__END__', string(workEndHour)), '__WEEKDAYS__', weekdaysOnly ? 'true' : 'false')
  }
  {
    suffix: 'v5-vpn-unmanaged-device'
    item: 'V-5'
    display: 'VPN: sign-in from a device that is not managed or compliant (V-5)'
    severity: 3
    enabled: source == 'entra-signin' && enableUnmanagedDevice
    frequency: frequency
    window: 'PT2H'
    stateful: false
    query: replace(replace('''
HarnessSignin()
| where __FRESH__
| where Service in __PEOPLE__ and Result == "success" and Source == "SigninLogs"
| where DeviceTrust !in ("compliant", "managed")
| project TimeGenerated, User, SrcIp, Country, Device, DeviceTrust
''', '__FRESH__', fresh), '__PEOPLE__', people)
  }
  {
    suffix: 'v6-vpn-admin-user-signin'
    item: 'V-6'
    display: 'VPN: sign-in by an administrator account (V-6)'
    severity: 2
    enabled: on && !empty(adminUsers)
    frequency: frequency
    window: 'PT2H'
    stateful: false
    query: replace(replace(replace('''
HarnessSignin()
| where __FRESH__
| where Service in __PEOPLE__ and Result == "success"
| where User in~ (dynamic(__ADMINS__))
| project TimeGenerated, User, SrcIp, Country, Service
''', '__FRESH__', fresh), '__PEOPLE__', people), '__ADMINS__', adminList)
  }
  {
    suffix: 'v6b-firewall-admin-login-outside-countries'
    item: 'V-6b'
    display: 'VPN: FortiGate administrator login from outside the allowed countries (V-6b, page)'
    severity: 0
    enabled: source == 'fortigate-syslog' && !empty(allowedCountries)
    frequency: frequency
    window: 'PT2H'
    stateful: false
    query: replace(replace('''
HarnessSignin()
| where __FRESH__
| where Service == "firewall-admin" and Result == "success"
| where isnotempty(SrcIp) and not(coalesce(ipv4_is_private(SrcIp), false))
| where not(coalesce(ipv4_is_in_any_range(SrcIp, "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10"), false))
| where not(coalesce(ipv6_is_in_any_range(SrcIp, "::/128", "::1/128", "fe80::/10", "fc00::/7"), false))
| where isempty(Country) or Country !in~ (dynamic(__ALLOWED__))
| extend Country = iff(isempty(Country), "unknown", Country)
| project TimeGenerated, User, SrcIp, Country
''', '__FRESH__', fresh), '__ALLOWED__', allowedList)
  }
]

module signinFunction 'vpn-function.bicep' = {
  name: 'harness-signin-function'
  params: {
    workspaceName: workspaceName
    source: source
    forwarderTable: forwarderTable
    vpnEntraApp: vpnEntraApp
  }
}

// The forwarder's data collection rule, only for the FortiGate source. Switching to another source
// leaves the rule in place (nothing is deleted here); the step removes its machine association, so
// no more rows arrive, and prints the command to delete the rule by hand.
module forwarder 'vpn-forwarder.bicep' = if (source == 'fortigate-syslog') {
  name: 'harness-vpn-forwarder'
  params: {
    workspaceName: workspaceName
    location: location
    installStem: installStem
    forwarderTable: forwarderTable
    tags: tags
  }
}

resource agNotify 'Microsoft.Insights/actionGroups@2023-01-01' existing = {
  name: notifyActionGroupName
}

resource agPage 'Microsoft.Insights/actionGroups@2023-01-01' existing = {
  name: pageActionGroupName
}

resource agPageText 'Microsoft.Insights/actionGroups@2023-01-01' existing = {
  name: pageTextActionGroupName
}

// The action group of each level (3.4.0): pageLevels (alert-routes.yml) says call or text, every other
// item is notify. No rule says on its own whether it pages.
var levelGroup = {
  call: agPage.id
  text: agPageText.id
  notify: agNotify.id
}

resource vpnRules 'Microsoft.Insights/scheduledQueryRules@2023-03-15-preview' = [for r in rules: {
  name: '${rulePrefix}-${r.suffix}'
  location: location
  tags: tags
  dependsOn: [
    signinFunction
  ]
  properties: {
    displayName: r.display
    description: '${r.item}: see harness/azure/estate/VPN.md for what it means and what to do.'
    severity: r.severity
    enabled: r.enabled
    scopes: [ ws ]
    evaluationFrequency: r.frequency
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
    autoMitigate: r.stateful
    actions: {
      actionGroups: [ levelGroup[pageLevels[?r.item] ?? 'notify'] ]
    }
  }
}]

output source string = source
@description('The setup.env value this deployment matches: VPN_LOG_SOURCE fortigate-cef is source fortigate-syslog with the CommonSecurityLog table.')
output logSource string = source == 'fortigate-syslog' && forwarderTable == 'CommonSecurityLog' ? 'fortigate-cef' : source
output ruleNames array = [for r in rules: '${rulePrefix}-${r.suffix}']
output forwarderDcrId string = forwarder.?outputs.dcrId ?? ''
output enabledRules array = [for r in rules: r.enabled ? '${rulePrefix}-${r.suffix}' : '']
