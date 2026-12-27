// The sign-in function HarnessSignin() (estate part, team-owned after install): one workspace
// function that every VPN rule (vpn.bicep) and every "VPN sign-ins" panel on the Azure and Entra
// dashboard reads. Rules and panels never name a source table, so the log source can change later
// (VPN_LOG_SOURCE in setup.env, then run `setup.sh estate-vpn` again) without touching a rule or a panel.
//
// Deployed by two steps, always to the same saved search (fixed resource name, one function alias):
//   - estate-dashboard: with the source recorded in setup.env (none on a new install), so the panels
//     always run (the stub returns no rows);
//   - estate-vpn: with the chosen source, before the rules (a rule query is checked when it is created).
//
// Columns (fixed; harness/azure/estate/VPN.md "The function"):
//   TimeGenerated:datetime  when the sign-in happened
//   User:string             lower case, user principal name or FortiGate user name
//   SrcIp:string            the address the person signed in from
//   Country:string          country name from geo_info_from_ip_address(SrcIp), empty for a private address
//   Result:string           success | failure | interrupted (Entra: more sign-in steps needed) | info (heartbeat)
//   Reason:string           failure reason as the source wrote it, empty on success
//   Device:string           device name when the source has one
//   IsAdmin:bool            true for a FortiGate administrator login
//   Service:string          vpn | entra (every Entra sign-in, when no VPN app is named) | firewall-admin | heartbeat
//   Source:string           SigninLogs | CommonSecurityLog | Syslog
//   DeviceTrust:string      compliant | managed | unmanaged (Entra), unknown (FortiGate)
//   Ingested:datetime       ingestion_time() of the source row: rules look back from it, so a late row still alerts
//
// The parsers are a starting point: adjust them to your FortiOS version here, never in a rule.
// Each source leg is a fuzzy union with the empty stub, so a workspace without that table (no
// Entra ID P1, forwarder not set up yet) returns no rows instead of failing every rule and panel.
//
// Build only here: az bicep build -f harness/azure/estate/vpn-function.bicep

targetScope = 'resourceGroup'

@description('Existing Log Analytics workspace (the harness workspace).')
param workspaceName string

@description('Where VPN sign-ins come from. none: the stub, no rows. entra-signin: Entra SigninLogs (needs Entra ID P1 and the VPN signing in through Entra SAML). fortigate-syslog: FortiGate logs through a Linux forwarder with Azure Monitor Agent (vpn-forwarder.bicep).')
@allowed([ 'none', 'entra-signin', 'fortigate-syslog' ])
param source string = 'none'

@description('fortigate-syslog only: the table the forwarder writes. Syslog (plain syslog, the default) or CommonSecurityLog (CEF). CommonSecurityLog exists only in a workspace with Microsoft Sentinel on it (checked in 3.4.0, group V: SolutionNotActive otherwise). Must match vpn-forwarder.bicep.')
@allowed([ 'Syslog', 'CommonSecurityLog' ])
param forwarderTable string = 'Syslog'

@description('entra-signin only: display name of the VPN enterprise app in Entra (gallery name "FortiGate SSL VPN"). Empty: every Entra sign-in, Service entra (TODO row 19).')
param vpnEntraApp string = ''

// The saved search resource name and the alias never change: estate-dashboard and estate-vpn must
// write the same resource, and two saved searches with one alias conflict.
var savedSearchName = 'harness-signin-function'
var functionAlias = 'HarnessSignin'

var stub = 'datatable(TimeGenerated:datetime, User:string, SrcIp:string, Country:string, Result:string, Reason:string, Device:string, IsAdmin:bool, Service:string, Source:string, DeviceTrust:string, Ingested:datetime)[]'

var columns = 'TimeGenerated, User, SrcIp, Country, Result, Reason, Device, IsAdmin, Service, Source, DeviceTrust, Ingested'

// ---- Entra SigninLogs ---------------------------------------------------------------------------
// ResultType "0" is a success. The interrupted codes are sign-ins waiting for a second step (MFA
// required, MFA prompt, password expired prompt, keep me signed in): not a wrong password, so the
// failure rules do not count them.
var entraLeg = replace(replace(replace('''
SigninLogs
| where __APPFILTER__
| extend Ingested = ingestion_time()
| extend SrcIp = tostring(IPAddress)
| extend Dev = todynamic(DeviceDetail)
| project TimeGenerated, User = tolower(tostring(UserPrincipalName)), SrcIp,
    Country = tostring(geo_info_from_ip_address(SrcIp).country),
    Result = case(tostring(ResultType) == "0", "success",
        tostring(ResultType) in ("50074", "50076", "50079", "50125", "50140", "50158", "50055", "50072", "16000", "16001"), "interrupted",
        "failure"),
    Reason = iff(tostring(ResultType) == "0", "", strcat(tostring(ResultType), ": ", tostring(ResultDescription))),
    Device = tostring(Dev.displayName),
    IsAdmin = false,
    Service = "__SERVICE__",
    Source = "SigninLogs",
    DeviceTrust = case(tostring(Dev.isCompliant) =~ "true", "compliant", tostring(Dev.isManaged) =~ "true", "managed", "unmanaged"),
    Ingested
''', '__APPFILTER__', empty(vpnEntraApp) ? 'true' : 'AppDisplayName =~ "${replace(replace(vpnEntraApp, '"', ''), '\u{5C}', '')}"'), '__SERVICE__', empty(vpnEntraApp) ? 'entra' : 'vpn'), '\r', '')

// ---- FortiGate: two front ends (CEF or plain syslog), one shared tail ------------------------------
// Each front end produces: TimeGenerated, Ingested, LogId, Sub, Action, UserRaw, Ip, Status, ReasonRaw.
// FortiGate log ids (FortiOS log reference; VERIFY for your FortiOS version, VPN.md checklist):
//   39424 SSL VPN tunnel up, 39426 SSL VPN login failed, 39947/39948 SSL VPN web login pass/fail,
//   37138 IPsec tunnel up, 43008/43009 user authentication success/failure,
//   32001/32002 administrator login success/failure, 40704 system performance statistics (heartbeat).
// The address: VPN events carry remip= (the client); administrator logins (32001/32002) and user
// authentication (43008/43009) carry srcip= and no remip, and an administrator login also names it in
// ui="https(<address>)" (or ssh(...)). So: remip, then srcip, then the address inside ui. Without it
// Country is empty and V-6b shows the login with country "unknown" (round 2 S4: a public address
// with no country is kept; a private one is not paged).
var cefFront = '''
CommonSecurityLog
| where DeviceVendor =~ "Fortinet"
| extend Ingested = ingestion_time()
| extend X = strcat(AdditionalExtensions, ";")
| project TimeGenerated, Ingested,
    LogId = coalesce(extract(@"FTNTFGTlogid=([^;]+);", 1, X), tostring(DeviceEventClassID)),
    Sub = coalesce(extract(@"FTNTFGTsubtype=([^;]+);", 1, X), extract(@"^\w+:(\S+)", 1, tostring(Activity))),
    Action = coalesce(tostring(DeviceAction), extract(@"FTNTFGTaction=([^;]+);", 1, X), extract(@"^\w+:\S+\s+(\S+)", 1, tostring(Activity))),
    UserRaw = coalesce(tostring(DestinationUserName), tostring(SourceUserName), extract(@"FTNTFGTuser=([^;]+);", 1, X)),
    Ip = coalesce(extract(@"FTNTFGTremip=([^;]+);", 1, X), tostring(SourceIP), extract(@"FTNTFGTui=\w+\(([0-9a-fA-F:.]+)\);", 1, X)),
    Status = coalesce(extract(@"FTNTFGTstatus=([^;]+);", 1, X), tostring(EventOutcome)),
    ReasonRaw = coalesce(tostring(Reason), extract(@"FTNTFGTreason=([^;]+);", 1, X), tostring(Message))
'''

var syslogFront = '''
Syslog
| where SyslogMessage contains "logid=" and SyslogMessage contains "subtype="
| extend Ingested = ingestion_time()
| extend M = SyslogMessage
| project TimeGenerated, Ingested,
    LogId = extract(@'\blogid="?([0-9]+)', 1, M),
    Sub = extract(@'\bsubtype="?([^" ]+)', 1, M),
    Action = extract(@'\baction="?([^" ]+)', 1, M),
    UserRaw = coalesce(extract(@'\buser="([^"]*)"', 1, M), extract(@'\buser=([^" ]+)', 1, M)),
    Ip = coalesce(extract(@'\bremip="?([0-9a-fA-F:.]+)', 1, M), extract(@'\bsrcip="?([0-9a-fA-F:.]+)', 1, M),
        extract(@'\bui="?\w+\(([0-9a-fA-F:.]+)\)', 1, M)),
    Status = extract(@'\bstatus="?([^" ]+)', 1, M),
    ReasonRaw = extract(@'\breason="([^"]*)"', 1, M)
'''

var fortiTail = '''
| extend Id5 = substring(LogId, max_of(strlen(LogId) - 5, 0))
| extend Service = case(
    Id5 == "40704" or Action =~ "perf-stats", "heartbeat",
    Id5 in ("32001", "32002") or (Sub =~ "system" and Action =~ "login"), "firewall-admin",
    Sub in~ ("vpn", "user"), "vpn",
    "")
| extend Result = case(
    Service == "heartbeat", "info",
    Service == "firewall-admin", iff(Id5 == "32001" or Status =~ "success", "success", "failure"),
    Id5 in ("39424", "39947", "37138", "43008") or Action in~ ("tunnel-up", "ssl-web-pass", "ssl-login-pass", "auth-logon"), "success",
    Id5 in ("39426", "39948", "43009") or Action in~ ("ssl-login-fail", "ssl-web-fail", "auth-fail"), "failure",
    "")
| where isnotempty(Service) and isnotempty(Result)
| project TimeGenerated, User = tolower(trim(@"\s", UserRaw)), SrcIp = Ip,
    Country = tostring(geo_info_from_ip_address(Ip).country),
    Result, Reason = iff(Result == "failure", ReasonRaw, ""), Device = "",
    IsAdmin = Service == "firewall-admin", Service, Source = "__TABLE__",
    DeviceTrust = "unknown", Ingested
'''

var fortiLeg = replace('${forwarderTable == 'Syslog' ? syslogFront : cefFront}${fortiTail}', '__TABLE__', forwarderTable)

var bodies = {
  none: stub
  'entra-signin': 'union isfuzzy=true (${entraLeg}), (${stub})\n| project ${columns}'
  'fortigate-syslog': 'union isfuzzy=true (${fortiLeg}), (${stub})\n| project ${columns}'
}

resource workspace 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing = {
  name: workspaceName
}

resource signinFunction 'Microsoft.OperationalInsights/workspaces/savedSearches@2020-08-01' = {
  parent: workspace
  name: savedSearchName
  properties: {
    category: 'Security harness'
    displayName: 'HarnessSignin: VPN and Entra sign-ins, one shape for every source (${source})'
    functionAlias: functionAlias
    query: bodies[source]
    version: 2
    tags: [
      {
        name: 'harness-part'
        value: 'estate'
      }
      {
        name: 'harness-vpn-source'
        value: source
      }
    ]
  }
}

output functionAlias string = functionAlias
output savedSearchName string = savedSearchName
output source string = source
output columns string = columns
