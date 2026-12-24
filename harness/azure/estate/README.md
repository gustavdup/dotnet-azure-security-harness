# Azure and Entra starter kit (harness/azure/estate): identity and control-plane alerting

This folder is the **Azure and Entra** part of the harness (part `estate`). `harness/azure/setup.sh`
installs it once, in three steps, and from then on it is **the team's**:

| Step | Deploys | Deployment | Runs again |
| --- | --- | --- | --- |
| `estate-logs` | `activity-log.bicep` (the subscription Activity Log to the workspace), the Entra audit export (`az rest` PUT, tenant level), AzureActivity retention | subscription deployment named after `ACTIVITY_LOG_SETTING` | once; again only to change an export |
| `estate-alerts` | `alerts.bicep`: the starter rules below | `harness-estate-alerts` | never by itself: refused, use `--rule NAME[,NAME]` to add or reset single rules |
| `estate-dashboard` | `dashboard.bicep`: the "Azure and Entra" dashboard and the workspace function `HarnessSignin()` | `harness-estate-dashboard` | never by itself: refused, use `--replace` to overwrite it with the shipped one |
| `estate-vpn` (optional) | `vpn.bicep`: VPN sign-in alerts (`VPN.md`) | `harness-estate-vpn` | to change `VPN_LOG_SOURCE` |

**Harness upgrades never touch this part.** `setup.sh upgrade` redeploys the harness's own rules and
dashboards (part `github`) and nothing here. Edit a starter rule in the portal as you like: nothing
overwrites it. New starter rules in a later release are listed by `setup.sh plan upgrade` as
"available"; add one with `setup.sh estate-alerts --rule NAME`. Inside a full run (`setup.sh` or
`setup.sh all`) an installed starter kit and dashboard are kept and skipped.

It is **not** run by GitHub Actions. Azure Monitor runs the rules every `evaluationFrequencyMinutes`
(`FREQUENCY_MINUTES`: 5, 10 or 15; 15 is the cheaper choice). Why in Azure and not in GitHub:

1. **No directory-read identity in GitHub.** Reading Entra and RBAC from a workflow needs an
   identity that can list your users, apps and role assignments. If GitHub or the repo were
   compromised, that identity would map your tenant for the attacker. Azure Monitor reads the
   logs where they already are.
2. **Real time.** A nightly diff finds a new Global Administrator up to 24 hours later. These
   rules alert within about 5 to 30 minutes (log ingestion delay plus the schedule).

## Licence and rights: read this first

> **Exporting Entra ID AuditLogs to Log Analytics works on Entra ID Free** (tested on a Free
> tenant). **SignInLogs need Entra ID P1 or P2** (a Free tenant is refused as "non-premium"); no
> starter rule uses them. The export needs Security Administrator or Global Administrator.
> `estate-logs` writes it with an `az rest` PUT; `entra-diagnostics.bicep` deploys at tenant scope,
> which also needs rights at the tenant root ("/") and otherwise fails with `AuthorizationFailed`.
> Without AuditLogs in the workspace (`ENTRA_EXPORT=no` and no other setting sends them),
> `estate-alerts` does not create the Entra rules (W-1, W-2, N-4, N-8). Without the Activity Log
> (`ACTIVITY_LOG_IN_WORKSPACE=no`, recorded by `estate-logs`) it does not create W-3, N-5 and N-6.
> They could never fire there.
>
> **Rights per step.** `estate-logs`: Monitoring Contributor or Owner on the subscription, Entra
> Security Administrator. `estate-alerts`: Contributor on the resource group, and Reader on the
> subscription for W-4c (an Activity Log alert at subscription scope). `estate-dashboard`:
> Contributor on the group. Every write of an alert rule or a diagnostic setting pages the on-call
> person once through the harness's monitoring-changed rule: the plan says so before the "yes".

## Watching the exports (W-4b, W-4c; decision D7)

A change to the Entra diagnostic setting is a tenant-level operation, not written to any
subscription's Activity Log, and Microsoft's Entra audit activity reference lists no activity for
it. Two things watch the exports in 3.4.0:

- **W-4c, export changed** (`w4c-activity-export-changed`, starter kit, free): an Activity Log alert
  at subscription scope on a write or delete of exactly the subscription diagnostic setting that
  sends the Activity Log to the workspace (category Administrative, operation
  `Microsoft.Insights/diagnosticSettings/write` or `/delete`). It pages within minutes, does not
  depend on the export reaching the workspace, and never fires in a quiet subscription. It fires
  once on every setup or teardown run that rewrites that export.
- **The nightly estate check EST-08** reads both diagnostic settings (subscription and Entra) and
  the tables' last rows, with no 2-day limit. It is the real check for the Entra export. It needs a
  reader on the Entra diagnostic settings, granted once by a Global Administrator; without it the
  check says NOT_CONFIGURED with the fix, never FAIL.

The 48-hour rules **W-4b** (`w4b-entra-audit-log-silent`, no AuditLogs) and **W-4c silent**
(`w4c-activity-log-silent`, no Activity Log) left the starter kit. A team that runs no estate job
can still deploy them: `setup.sh estate-alerts --rule w4b-entra-audit-log-silent,w4c-activity-log-silent`.

> **W-4b and W-4c in a quiet tenant (known false alarm).** Both silent rules see only that no row
> arrived, not why. A small tenant can go days without a directory event, and a subscription where
> nothing is deployed writes no Activity Log entry at all (Azure writes nothing on a schedule there),
> so both rules can fire with the export intact. A longer window would make that rarer, but
> 48 hours is the most a log search alert can see: Azure clips the query to 2 days even when it
> says `ago(7d)`, which is why the parameters stop at 48. When one fires, check the diagnostic setting
> (`az monitor diagnostic-settings subscription list` for the Activity Log; the Entra portal,
> Diagnostic settings, for AuditLogs). If it exists, sends to this workspace and has the category on,
> the tenant was quiet: close the alert.

## Files

| File | Scope | What it deploys |
| --- | --- | --- |
| `activity-log.bicep` | Subscription | The subscription Activity Log to the workspace (table `AzureActivity`). One per install. |
| `entra-diagnostics.bicep` | Tenant | Entra AuditLogs (and optionally SignInLogs) to the workspace (by hand; `estate-logs` uses `az rest`) |
| `alerts.bicep` | Resource group of the workspace | The starter rules, W-4c export changed, optional App Insights web tests. No action group: it uses the harness's by name |
| `dashboard.bicep` | Resource group | The "Azure and Entra" dashboard (content `harness/azure/dashboards/azure-entra.json`) and `HarnessSignin()` |
| `team-rule.example.bicep` | Resource group | One rule wired to the same action groups by name, for the team to copy into `team-azure-alerts/` |
| `alerts.parameters.example.json` | | The team's own tuning for `alerts.bicep` (role-assignable groups, web tests). Copy to `alerts.parameters.json` (gitignored); `estate-alerts` passes it before its own values |
| `vpn*.bicep`, `VPN.md` | Resource group | VPN sign-in alerts (step `estate-vpn`) |

## Rules, routes, owners and response cards

Source of truth for owners and first steps: `harness/config/alert-routes.yml`. Rule names are
`alert-<stem>-<rule>` (for example `alert-harness-app-w1-privileged-role-added`); the action groups
are the harness's (part core, step `notify`). Each rule sends to the group of its item's paging
level in `alert-routes.yml` (3.4.0, harness/README.md "Paging levels"): call `ag-<stem>-page` (voice,
SMS, e-mail), text `ag-<stem>-page-text` (SMS, e-mail), notify `ag-<stem>-notify`. The column below
gives the default level; setup passes the levels at deploy, so change the file, not the template.
Every rule's display name reads "Security harness: <what happened> (<code>)", with ", page" for the
wake-up items.

| Rule (`alert-<stem>-...`) | Item | Table | Severity | Level (default) | Owner | Response card |
| --- | --- | --- | --- | --- | --- | --- |
| `w1-privileged-role-added` | W-1 | AuditLogs | 0 | call | [Entra admin] | Ask the actor to confirm now. Unconfirmed: remove the role, revoke sessions, incident. |
| `w2-app-credential-added` | W-2 | AuditLogs | 0 | call | [Entra admin] | Confirm with the app owner. Unconfirmed: delete the credential, review that principal's sign-ins. |
| `w3-app-changed-outside-pipeline` | W-3 | AzureActivity | 0 | text | [Dev lead] | Record the deployment details first, redeploy the approved package, rotate the app's credentials. |
| `w4c-activity-export-changed` (Activity Log alert) | W-4c | Activity Log (subscription) | 0 | call | [Security owner] | The subscription export was changed or deleted: check it still sends to the workspace with every category on, restore it (`setup.sh estate-logs`), find who changed it. Expected once during a setup or teardown run. |
| `w4b-entra-audit-log-silent` (on request, hourly, stateful) | W-4b | AuditLogs | 1 | notify | [Security owner] | No AuditLogs for 48 hours: check the Entra diagnostic setting (deleted, redirected, AuditLogs off), restore it, find who changed it. Setting intact: a quiet tenant, close the alert (see above). |
| `w4c-activity-log-silent` (on request, hourly, stateful) | W-4c-silent | AzureActivity | 1 | notify | [Security owner] | No Activity Log for 48 hours: check the subscription diagnostic setting, restore it, find who changed it. Setting intact: a quiet subscription, close the alert. |
| `n4-user-or-guest-added` | N-4 | AuditLogs | 2 | notify | [Entra admin] | Confirm with the inviter the same working day. |
| `n5-role-assigned` | N-5, N-8 | AzureActivity | 2 | notify | [Entra admin] | Confirm with the actor; remove if not approved. |
| `n6-key-vault-access-changed` | N-6 | AzureActivity | 1 | notify | [Security owner] | Confirm with the actor the same day; revert if not approved. |
| `n8-app-or-consent-added` | N-8 | AuditLogs | 2 | notify | [Entra admin] | Confirm with the actor the same working day. |
| `w5-site-down-<name>` (optional web test) | W-5 | App Insights | 0 | text | [On call] | Check the last deployment; roll back if recent. |
| `n3-exposed-<name>` (optional web test) | N-3 | App Insights | 2 | notify | [Dev lead] | Turn the feature off in app settings, find the change that enabled it. |

The harness's own rules (missed runs, failed verdicts, findings, overdue items, W-6, and the
monitoring-changed rule that pages on any change to diagnostic settings, alert rules, action groups,
the DCR, workspace tables or Logic Apps) are part `github`: `harness/azure/github/alerts.bicep`,
redeployed by every upgrade. The action groups, the Teams and escalation Logic Apps and their
paging-health alerts are part core: `harness/azure/notify/notify.bicep`.

Every wake-up response card starts with: **acknowledge within 15 minutes or it escalates to the
backup** (when escalation is on). Acknowledge in the Azure portal (Monitor > Alerts > select the
alert > Change state > Acknowledged) or in the Azure mobile app (Alerts).

Where to see them: the "Azure and Entra" dashboard (`<DASHBOARD_NAME>-azure-entra`, portal > Monitor >
Dashboards with Grafana): every fired alert of a rule tagged `harness-part=estate` (every starter rule
carries it), with its state, the Entra
and control-plane changes, and the VPN sign-ins.

<a id="adding-your-own-rule"></a>
## Adding your own rule

Your own rules live in `team-azure-alerts/` at the repository root (decision D8). The harness never
reads, deploys or upgrades that folder.

1. Copy `harness/azure/estate/team-rule.example.bicep` to `team-azure-alerts/<what>.bicep` and change
   the query, `what`, `level` (`call`, `text` or `notify`, as in `alert-routes.yml`) and the description
   (owner and response card).
2. Deploy it into the same resource group, with your own deployment name (not `harness-*`):
   `az deployment group create --subscription <sub> -g <rg> -n team-alerts -f team-azure-alerts/<what>.bicep -p workspaceName=<workspace> installStem=<stem> pageActionGroupName=<AG_PAGE_NAME> pageTextActionGroupName=<AG_PAGE_TEXT_NAME> notifyActionGroupName=<AG_NOTIFY_NAME> level=notify`
   (the names are in `harness/azure/setup.env`). It uses the harness's action groups by name, so
   there is one paging path. Writing an alert rule pages the on-call person once: tell them first.
3. Name it `alert-<stem>-team-<what>` and keep the tags `workload=security-harness` and
   `harness-part=estate`: the Azure and Entra dashboard lists the fired alerts of rules with those
   tags. With `harness-install` too it shows in `setup.sh status` (and goes with `setup.sh teardown all`);
   drop `harness-install` to keep it out of every harness command.

To reset a starter rule you edited, or to add one a later release ships:
`harness/azure/setup.sh estate-alerts --rule NAME[,NAME]` deploys exactly those rules and nothing else.

## How the rules avoid missing late rows

Entra and Activity Log rows can arrive minutes after the event, and Azure does not start every run
of a rule on time. Each rule looks back 3 hours by `TimeGenerated` and keeps the rows **ingested** in
the last 120 minutes, grouped by `Slot`, the period (`evaluationFrequencyMinutes`) a row was ingested
in, counted once that period ended 5 minutes ago. The rules are stateful with `Slot` as the
dimension: Azure fires each slot with rows once, however many runs read it, and resolves it by itself
2 to 3 periods after it leaves the 120 minutes (e-mail and SMS receivers then get a Resolved notice).
So a run that is late, retried or skipped, or a schedule that a redeploy moves, loses nothing as long
as some run happens within about 120 minutes minus a period minus 5 minutes; a longer outage of the
rule evaluation loses the rows of that gap. An alert arrives up to a period plus 5 minutes after its
row. (Before 4.0.0-beta.5 the rules looked back the period plus 5 minutes and were stateless: a row in
that overlap alerted twice, and a run more than 5 minutes late lost rows.)

## Basic-auth publishing (W-3 prerequisite)

A deploy with a publish profile (SCM or FTP basic auth) may not record a caller identity in the
Activity Log (VERIFY), so rule W-3 cannot tell it from a pipeline deploy. Before relying on W-3:

1. Set `basicPublishingCredentialsPolicies` `scm` and `ftp` to `allow: false` on every App
   Service and Function App, including slots. Copy the two child resources from
   `harness/github/pr-gate/PR-07-BASICAUTH-basic-auth-publishing/disable-basic-auth.bicep` into `infra/`.
2. The PR gate check `PR-07-BASICAUTH` fails when a `Microsoft.Web/sites` resource in `infra/`
   lacks either policy. It warns until 28 Dec 2026, then blocks.
3. Rule W-3 also alerts when anyone turns basic auth back on
   (`MICROSOFT.WEB/SITES/BASICPUBLISHINGCREDENTIALSPOLICIES/WRITE`).

## Pipeline identities for W-3

`pipelineCallerIds` lists the identities allowed to deploy. Set it in `alerts.parameters.json`, or as
`PIPELINE_CALLER_IDS` in `setup.env` (comma-separated; when set it wins over the parameters file; when
empty setup leaves the file's value alone). In `AzureActivity.Caller` a service
principal may appear as its object id or its application (client) id (VERIFY in your tenant:
run the KQL below after one pipeline deploy and copy the value you see).

```kusto
AzureActivity
| where OperationNameValue has "MICROSOFT.WEB/SITES"
| summarize count() by Caller, OperationNameValue
```

## Build

```sh
for f in harness/azure/estate/*.bicep; do az bicep build -f "$f" --stdout >/dev/null; done
```
