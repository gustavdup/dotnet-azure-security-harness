// FortiGate log forwarder: the data collection rule (estate part, team-owned after install).
// Only for VPN_LOG_SOURCE='fortigate-syslog'. Deployed by `setup.sh estate-vpn` (same deployment
// as vpn.bicep, harness-estate-vpn, as a separate template). Read harness/azure/estate/VPN.md first.
//
// The path: FortiGate --syslog (CEF or plain)--> a small Linux machine the team provides (Azure VM
// or Azure Arc server) running Azure Monitor Agent --this rule--> the harness workspace.
// The step associates this rule with the machine (VPN_FORWARDER_MACHINE) through the CLI, so the
// machine may live in any resource group of the subscription.
//
// Cost guard: a FortiGate that forwards traffic logs sends gigabytes a day. The transform keeps
// VPN, user and system events (sign-ins, admin logins, the 5-minute performance heartbeat) and
// drops everything else before it is stored, so a wrong FortiGate filter costs nothing here.
//
// Build only here: az bicep build -f harness/azure/estate/vpn-forwarder.bicep

targetScope = 'resourceGroup'

@description('Existing Log Analytics workspace (the harness workspace).')
param workspaceName string

param location string = resourceGroup().location

@description('Stem of this install (the resource group name without its prefix).')
param installStem string = 'harness'

@description('Data collection rule name.')
param dcrName string = 'dcr-${installStem}-vpn-forwarder'

@description('The table the agent writes: Syslog (plain syslog, the default) or CommonSecurityLog (the FortiGate sends CEF; only when Microsoft Sentinel is on the workspace, the table does not exist otherwise). Must match vpn.bicep forwarderTable.')
@allowed([ 'Syslog', 'CommonSecurityLog' ])
param forwarderTable string = 'Syslog'

@description('Syslog facilities the FortiGate uses (FortiGate default local7; set under Log & Report > Log Settings, or "config log syslogd setting").')
param facilityNames array = [
  'local7'
]

@description('Tags (setup.sh passes the estate part tags).')
param tags object = {
  workload: 'security-harness'
  'harness-install': installStem
  'harness-part': 'estate'
  'managed-by': 'team'
}

var ws = resourceId('Microsoft.OperationalInsights/workspaces', workspaceName)
var stream = forwarderTable == 'Syslog' ? 'Microsoft-Syslog' : 'Microsoft-CommonSecurityLog'

// Keep FortiGate event logs of subtype vpn, user and system only (sign-ins, authentication, admin
// logins, the performance statistics heartbeat). Traffic, UTM and every other log type is dropped.
var cefTransform = 'source | where DeviceVendor =~ "Fortinet" | where Activity startswith "event:vpn" or Activity startswith "event:user" or Activity startswith "event:system" or AdditionalExtensions contains "FTNTFGTsubtype=vpn" or AdditionalExtensions contains "FTNTFGTsubtype=user" or AdditionalExtensions contains "FTNTFGTsubtype=system"'
var syslogTransform = 'source | where SyslogMessage contains "logid=" | where SyslogMessage contains "subtype=\\"vpn\\"" or SyslogMessage contains "subtype=vpn" or SyslogMessage contains "subtype=\\"user\\"" or SyslogMessage contains "subtype=user" or SyslogMessage contains "subtype=\\"system\\"" or SyslogMessage contains "subtype=system"'

resource dcr 'Microsoft.Insights/dataCollectionRules@2022-06-01' = {
  name: dcrName
  location: location
  tags: tags
  kind: 'Linux'
  properties: {
    description: 'FortiGate VPN, user and system events to the harness workspace (HarnessSignin). harness/azure/estate/VPN.md'
    dataSources: {
      syslog: [
        {
          name: 'fortigate'
          streams: [ stream ]
          facilityNames: facilityNames
          logLevels: [ 'Info', 'Notice', 'Warning', 'Error', 'Critical', 'Alert', 'Emergency' ]
        }
      ]
    }
    destinations: {
      logAnalytics: [
        {
          name: 'harnessWorkspace'
          workspaceResourceId: ws
        }
      ]
    }
    dataFlows: [
      {
        streams: [ stream ]
        destinations: [ 'harnessWorkspace' ]
        transformKql: forwarderTable == 'Syslog' ? syslogTransform : cefTransform
        outputStream: stream
      }
    ]
  }
}

output dcrId string = dcr.id
output dcrName string = dcr.name
output stream string = stream
