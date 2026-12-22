# VPN sign-in alerts (estate-vpn)

Optional step of the Azure and Entra part. It alerts on suspicious VPN sign-ins: a country you do
not work from, one person in two countries at once, password guessing, a success right after
guessing, administrator sign-ins. After install the rules are the team's: edit them in the portal or
here, the harness never overwrites them on upgrade.

Run it with `harness/azure/setup.sh plan estate-vpn`, read the plan, then `harness/azure/setup.sh estate-vpn`.
It needs the `notify` step first (the action groups). Deployment name: `harness-estate-vpn`.

## How it works

Every rule and every "VPN sign-ins" panel on the Azure and Entra dashboard reads one workspace
function, `HarnessSignin()`, never a log table. The function turns whatever source you have into
one shape (see "The function" below). So the source can change later without touching a rule or a
panel: you change one setting and run the step again.

| `VPN_LOG_SOURCE` | Where sign-ins come from | Needs |
|---|---|---|
| `none` (default) | nowhere yet. The function returns no rows; the rules are deployed but off | nothing |
| `entra-signin` | Entra `SigninLogs`, filtered to the VPN's enterprise app | VPN users sign in through Entra (SAML) and the tenant has Entra ID P1 or P2 |
| `fortigate-syslog` | the FortiGate's own logs (plain syslog, table `Syslog`), through a small Linux forwarder with Azure Monitor Agent | a Linux machine (Azure VM or Azure Arc server) the FortiGate can reach |
| `fortigate-cef` | the same in CEF format, table `CommonSecurityLog` | as above, and Microsoft Sentinel already on the workspace (see "Which table") |

Recommended: `entra-signin` when both of its needs are true (nothing to run), otherwise
`fortigate-syslog`. The next two sections tell you how to find out.

## How do VPN users sign in?

Check on the FortiGate (GUI) and in Entra:

1. FortiGate GUI, VPN > SSL-VPN Settings, "Authentication/Portal Mapping": note the user group.
   Then User & Authentication > User Groups, open that group: its members or remote servers say how
   people sign in.
   - A SAML server (User & Authentication > Single Sign-On, or `show user saml` in the CLI) that
     points at `login.microsoftonline.com`: the VPN signs in through Entra SAML.
   - An LDAP or RADIUS server, or local users: the VPN does not sign in through Entra.
2. Entra admin center, Enterprise applications, search for "FortiGate" (the gallery app is called
   "FortiGate SSL VPN"; yours may have another name). If an app exists with "Single sign-on" set to
   SAML and its "Sign-in logs" show your VPN users, the VPN signs in through Entra. Its display name
   is the value for `VPN_ENTRA_APP`.

If people use IPsec with a FortiClient profile instead of SSL VPN, look at the IPsec tunnel's
"XAUTH" user group the same way.

## Do we have Entra ID P1?

Entra sends `SigninLogs` to a workspace only with Entra ID P1 or P2. Any of these tells you:

- Entra admin center, Overview (home page): the "License" line says Microsoft Entra ID Free, P1 or P2.
- Entra admin center, Billing > Licenses > All products: a product that includes Entra ID P1, for
  example "Microsoft Entra ID P1", "Microsoft 365 Business Premium", "Microsoft 365 E3 or E5",
  "Enterprise Mobility + Security E3 or E5".
- From a shell signed in to the tenant:
  `az rest --method get --url https://graph.microsoft.com/v1.0/subscribedSkus --query "value[].skuPartNumber" -o tsv`.
  `AAD_PREMIUM` is P1, `AAD_PREMIUM_P2` is P2; bundles such as `SPB`, `SPE_E3`, `SPE_E5`, `EMS`
  and `EMSPREMIUM` include P1.
- The `estate-logs` step itself: with `ENTRA_SIGNIN_LOGS='yes'` on a Free tenant, Azure refuses the export.

Both yes: set `VPN_LOG_SOURCE='entra-signin'`, `ENTRA_SIGNIN_LOGS='yes'`, run `setup.sh estate-logs`, then
`setup.sh estate-vpn`. Either no: use the forwarder.

Also note the FortiOS version (the advisory watch uses it, decision D11): FortiGate GUI,
Dashboard > Status, "System Information", Firmware; or `get system status` in the CLI.

## Settings (setup.env)

| Key | Default | What it does |
|---|---|---|
| `VPN_LOG_SOURCE` | `none` | `none`, `entra-signin`, `fortigate-syslog` or `fortigate-cef` |
| `VPN_ENTRA_APP` | empty | entra-signin: the VPN enterprise app's display name. Empty: every Entra sign-in is watched (Service `entra`) |
| `VPN_FORWARDER_MACHINE` | empty | fortigate-syslog or fortigate-cef: resource id of the forwarder, `/subscriptions/.../providers/Microsoft.Compute/virtualMachines/NAME` or `.../Microsoft.HybridCompute/machines/NAME` |
| `VPN_ALLOWED_COUNTRIES` | empty | country names people work from, comma separated, as the function writes them (for example `United States,Canada`). Empty: V-1 and V-6b are off |
| `VPN_ADMIN_USERS` | empty | user names whose every VPN sign-in sends an e-mail (V-6). Empty: V-6 is off |
| `VPN_WORK_HOURS` | `07-19` | V-4 working hours, local time |
| `VPN_UTC_OFFSET` | empty (UTC) | V-4: local time minus UTC, for example `+02:00` or `-05:00` |
| `VPN_OPTIONAL_RULES` | empty | rules that are off by default: `out-of-hours` (V-4), `unmanaged-device` (V-5) |

To see the country names in your own data once rows arrive:
`HarnessSignin() | where Result == "success" | summarize count() by Country`.

Thresholds (10 failures in 15 minutes, 8 users from one address in 30 minutes, 4 hours for travel)
are parameters of `vpn.bicep`; change them there or on the rule in the portal.

## The rules

E-mail goes to the notify group. V-3b and V-6b page at their level in
`harness/config/alert-routes.yml` (3.4.0: V-3b text, SMS and e-mail; V-6b call, voice too), with
escalation if it is on.

| Id | Rule (`alert-<stem>-...`) | Default | When it fires | What to do |
|---|---|---|---|---|
| V-0 | `v0-vpn-source-silent` | on, e-mail | forwarder: no FortiGate row (the 5-minute heartbeat included) for 2 hours. Entra: no VPN sign-in for 48 hours | check the forwarder and the FortiGate's syslog setting. On Entra a long holiday fires it too (the most a log alert can look back is 2 days) |
| V-1 | `v1-vpn-country-not-allowed` | on when `VPN_ALLOWED_COUNTRIES` is set, e-mail | a successful sign-in from another country | ask the person. A travel day is fine; otherwise reset the password, revoke sessions |
| V-2 | `v2-vpn-impossible-travel` | on, e-mail | one user signed in successfully from two countries within 4 hours | one of the two is probably not the person: treat as V-1 |
| V-3 | `v3-vpn-repeated-failures` | on, e-mail | 10 failures for one user in 15 minutes, or 8 users failing from one address in 30 minutes (password spray) | block the address on the FortiGate if it is not yours; check the user's account is locked or protected |
| V-3b | `v3b-vpn-success-after-failures` | on, page (text) | a success for a user, or from an address, within the hour after such a burst | likely compromise: disable the account or end its VPN session, reset the password, look at what it did |
| V-4 | `v4-vpn-outside-work-hours` | off | a success outside `VPN_WORK_HOURS` (and at weekends) | noisy for a team that works late: turn on only if out-of-hours access is rare |
| V-5 | `v5-vpn-unmanaged-device` | off, Entra only | a success from a device Entra does not see as managed or compliant | with Entra ID P2, a Conditional Access sign-in risk policy does this better |
| V-6 | `v6-vpn-admin-user-signin` | on when `VPN_ADMIN_USERS` is set, e-mail | any VPN sign-in by a listed user | confirm it was them |
| V-6b | `v6b-firewall-admin-login-outside-countries` | on for the forwarder with allowed countries, page (call) | a FortiGate administrator login from outside the allowed countries, or from a public address with no known country (shown as `unknown`) | treat as an attack on the firewall: check the admin account, restrict admin access to trusted hosts |

"New country for this user" and "new device for this user" need weeks of history, which a log
alert cannot read (2 days at most): that is why V-1 uses an allowed list.

All rules are always deployed; the source and the settings only turn them on or off. A disabled
rule costs nothing.

## The function

`HarnessSignin()` is a saved search named `harness-signin-function` in the workspace (category
"Security harness"), deployed by `vpn-function.bicep`. Columns, in order:

| Column | Type | Meaning |
|---|---|---|
| TimeGenerated | datetime | when the sign-in happened |
| User | string | lower case: user principal name (Entra) or FortiGate user name |
| SrcIp | string | the address the person came from |
| Country | string | country name from the address, empty for a private address |
| Result | string | `success`, `failure`, `interrupted` (Entra wanted another step, such as MFA), `info` (heartbeat) |
| Reason | string | the failure reason as the source wrote it |
| Device | string | device name (Entra) |
| IsAdmin | bool | true for a FortiGate administrator login |
| Service | string | `vpn`, `entra` (every Entra sign-in, no app named), `firewall-admin`, `heartbeat` |
| Source | string | `SigninLogs`, `CommonSecurityLog` or `Syslog` |
| DeviceTrust | string | `compliant`, `managed`, `unmanaged` (Entra), `unknown` (FortiGate) |
| Ingested | datetime | when the row reached the workspace; rules look back from it, so a late row still alerts |

The parsers are a starting point. If your FortiOS version writes a field differently, change the
parser in `vpn-function.bicep` (or the saved search in the portal), never a rule. A source table
that does not exist yet gives no rows rather than an error.

## The forwarder (fortigate-syslog, fortigate-cef)

1. A Linux machine the FortiGate can reach on UDP or TCP 514: a new Azure VM (size B1s is enough) or
   an existing server connected with Azure Arc. Its resource id goes in `VPN_FORWARDER_MACHINE`.
2. Azure Monitor Agent on it, and rsyslog listening on 514. Microsoft's page "Ingest syslog and CEF
   messages with Azure Monitor Agent" has the setup script and the commands (VM:
   `az vm extension set --name AzureMonitorLinuxAgent --publisher Microsoft.Azure.Monitor --enable-auto-upgrade true -g RG --vm-name NAME`).
3. `setup.sh estate-vpn` deploys the data collection rule `dcr-<stem>-vpn-forwarder` and associates
   it with the machine. The rule keeps only FortiGate event logs of subtype vpn, user and system,
   and drops everything else before it is stored.
4. On the FortiGate (CLI; the GUI is Log & Report > Log Settings, "Send logs to syslog"):

   ```
   config log syslogd setting
       set status enable
       set server "<forwarder address>"
       set facility local7
       set format default
   end
   config log syslogd filter
       set forward-traffic disable
       set local-traffic disable
       set multicast-traffic disable
       set sniffer-traffic disable
       set anomaly disable
   end
   ```

   Use `set format cef` only with `VPN_LOG_SOURCE='fortigate-cef'`. Turning traffic logs off on the
   FortiGate keeps the forwarder's own disk and network quiet; the data collection rule drops them
   anyway, so a mistake here costs nothing in Azure. Event logging must be on for VPN, user and
   system events (Log & Report > Log Settings, "Event Logging").
5. Within 10 minutes: `HarnessSignin() | where Service == "heartbeat" | take 1` returns a row.

## Switch the source later

1. Change `VPN_LOG_SOURCE` (and the keys its source needs) in `setup.env`. Applying pages once (see "This step pages the on-call person").
2. `setup.sh plan estate-vpn`: the plan shows `SWITCH old -> new`, which rules turn on or off, and
   for the forwarder what is removed.
3. `setup.sh estate-vpn`. The function body is replaced, the rules are turned on or off, the panels
   follow. Nothing is deleted, except that switching away from the forwarder removes this step's
   association on the machine, so no more FortiGate rows arrive and nothing more is billed. The
   forwarder's data collection rule stays; the plan prints the command to delete it by hand.

`setup.sh estate-dashboard` deploys the function too, always with the source recorded in
`setup.env`, so redeploying the dashboard never switches the VPN source off.

## Cost

Prices are Azure list prices (VERIFY for your region and currency).

| Item | About |
|---|---|
| Rules: 6 on at 15 minutes | USD 3.00 a month (USD 0.50 each); V-0 USD 0.50; rules that are off cost nothing |
| `entra-signin` ingestion | 50 users, 30 sign-ins a day: about 75 MB a month, under USD 0.25. The export sends every Entra sign-in of the tenant, not only VPN ones: a larger tenant costs more |
| forwarder machine | about USD 8 to 10 a month for a new B1s VM; nothing extra for a server you already run |
| forwarder ingestion | about 1 MB a day, cents a month. Traffic logs would be gigabytes a day: the data collection rule drops them |

## This step pages the on-call person

W-4 (monitoring changed, page) watches writes to scheduled query rules and data collection rules.
Every `estate-vpn` apply writes the 9 VPN rules (and, for the forwarder, its data collection rule),
so W-4 pages the on-call person once, by SMS and voice, each time the step is applied, a source
switch included. The plan says so before you apply. Tell the on-call person first.

## Which table (forwarder)

`CommonSecurityLog` (the CEF table) exists only in a workspace with Microsoft Sentinel on it;
without Sentinel Azure refuses it (checked in 3.4.0 on a throwaway workspace). So the forwarder
writes the `Syslog` table (`fortigate-syslog`), and the FortiGate sends plain syslog (`set format default`).
If Sentinel is already on the harness workspace and you prefer CEF, set
`VPN_LOG_SOURCE='fortigate-cef'`, `set format cef` on the FortiGate, and run `estate-vpn`
again: the parser and the data collection rule both follow that one value, and `HarnessSignin()`
hides which table is used, so no rule or panel changes. The plan refuses `fortigate-cef` when
the workspace does not have it.

## Acceptance checklist (the team, once a source is on)

The harness's own tests prove the rules with planted rows (`harness/validate/live/vpn_kql.py`) and
the parsers with made-up FortiGate and Entra rows. Real data can only be checked on your tenant:

- [ ] `HarnessSignin() | take 20` returns your real sign-ins with User, SrcIp, Country and Result filled in.
- [ ] A wrong password on the VPN shows as one `failure` row within 15 minutes.
- [ ] A successful VPN sign-in shows as one `success` row (Entra: Service `vpn` when `VPN_ENTRA_APP` is set).
- [ ] Forwarder: a FortiGate administrator login shows as Service `firewall-admin`; heartbeat rows arrive every 5 minutes.
- [ ] Forwarder: no traffic log rows reach the workspace (`Syslog | where SyslogMessage contains "type=\"traffic\"" | take 1` is empty).
- [ ] The country names in `VPN_ALLOWED_COUNTRIES` match what `HarnessSignin()` writes.
- [ ] `setup.sh status` lists the VPN rules as the team's; `harness/validate/live/vpn_kql.py` passes against the workspace.
- [ ] If a parser needed a change for your FortiOS version, it is committed in `vpn-function.bicep`.
