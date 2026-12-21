# Azure alert rules (harness/azure/estate): Azure-native identity and control-plane alerting

This package is **not** run by GitHub Actions. You deploy it once into Azure, and Azure Monitor
runs the rules every `evaluationFrequencyMinutes` (5, 10 or 15; 15 is the cheaper choice). It replaces the identity and control-plane parts of the old
nightly (Entra diff, Azure RBAC diff, Key Vault and identity inventory, deploys outside the
pipeline).

Why it is in Azure and not in GitHub:

1. **No directory-read identity in GitHub.** Reading Entra and RBAC from a workflow needs an
   identity that can list your users, apps and role assignments. If GitHub or the repo were
   compromised, that identity would map your tenant for the attacker. Azure Monitor reads the
   logs where they already are.
2. **Real time.** A nightly diff finds a new Global Administrator up to 24 hours later. These
   rules alert within about 5 to 30 minutes (log ingestion delay plus the schedule).

## Licence: read this first

> **Exporting Entra ID AuditLogs to Log Analytics works on Entra ID Free** (tested on a Free
> tenant). **SignInLogs need Entra ID P1 or P2** (a Free tenant is refused as "non-premium"); no
> rule here uses them. The export needs Security Administrator or Global Administrator.
> Create it with the `az rest` PUT in `harness/docs/SETUP-GUIDE.md` 2.5 or in the Entra portal:
> `entra-diagnostics.bicep` deploys at tenant scope, which also needs rights at the tenant root
> ("/") and otherwise fails with `AuthorizationFailed`. Without the export, deploy `main.bicep`
> with `enableEntraRules=false`; the Activity Log rules (W-3, W-4, N-5, N-6) work without it.
> Without the Activity Log export (no `AzureActivity` in the workspace), deploy with
> `enableActivityRules=false`: W-3, W-4, N-5 and N-6 could never fire there.
>
> **W-4 and the Entra export:** a change to the Entra diagnostic setting itself is a tenant-level
> operation, not written to any subscription's Activity Log, and Microsoft's Entra audit activity
> reference lists no activity for it. W-4b catches it by its effect: no AuditLogs in the workspace
> for 48 hours (the export deleted, redirected or narrowed). W-4c does the same for the Activity Log.
> Keep the Security Administrator role to few people and check the setting in the monthly review.
>
> **W-4b and W-4c in a quiet tenant (known false alarm).** Both rules see only that no row arrived,
> not why. A small tenant can go days without a directory event, and a subscription where nothing
> is deployed writes no Activity Log entry at all (Azure writes nothing on a schedule there), so
> both rules can fire with the export intact. A longer window would make that rarer at the price of
> later detection of a broken export, but 48 hours is the most a log search alert can see: Azure
> clips the query to 2 days even when it says `ago(7d)`, which is why the parameters stop at 48.
> When one fires, check the diagnostic setting (`az monitor diagnostic-settings subscription list`
> for the Activity Log; the Entra portal, Diagnostic settings, for AuditLogs). If it exists, sends
> to this workspace and has the category on, the tenant was quiet: close the alert. Telling the two
> apart without a person needs a heartbeat that travels the same export (planned, not in this
> release).

## Files

| File | Scope | What it deploys |
| --- | --- | --- |
| `entra-diagnostics.bicep` | Tenant | Entra AuditLogs (and optionally SignInLogs) to the workspace |
| `activity-log.bicep` | Subscription | The subscription Activity Log to the workspace (table `AzureActivity`). One per subscription. |
| `main.bicep` | Resource group of the workspace | Action groups, alert rules, optional Teams Logic App, optional escalation Logic App, optional App Insights tests |
| `modules/` | | Role assignments used by `main.bicep` |
| `harness/github/pr-gate/PR-07-BASICAUTH-basic-auth-publishing/disable-basic-auth.bicep` | | Guidance for `infra/`: basic-auth publishing off |
| `alerts.parameters.example.json` | | Example parameters. Copy, fill in, keep out of git if it holds phone numbers. |

Deployment steps, roles and checks are in `harness/docs/SETUP-GUIDE.md` section 2.

## Rules, routes, owners and response cards

Source of truth for owners and first steps: `harness/config/alert-routes.yml`.

Names: the table uses the names of installs from before 3.2.0, which are also the Bicep defaults
(`ruleNameStyle` `legacy`). `setup.sh` 3.2.0 names a new install's rules `alert-<stem>-<code>-<purpose>`
(for example `alert-harness-app-w1-privileged-role-added`) and its action groups `ag-<stem>-page`,
`ag-<stem>-page-backup` and `ag-<stem>-notify`; an existing install keeps its names (SETUP-GUIDE
2.2). Every rule's display name, which the portal lists, reads "Security harness: <what happened>
(<code>)", with ", page" for the wake-up items.

| Rule | Item | Table | Severity | Action group | Owner | Response card |
| --- | --- | --- | --- | --- | --- | --- |
| `harness-w1-priv-role-added` | W-1 | AuditLogs | 0 | ag-harness-page | [Entra admin] | Ask the actor to confirm now. Unconfirmed: remove the role, revoke sessions, incident. |
| `harness-w2-sp-credential-added` | W-2 | AuditLogs | 0 | ag-harness-page | [Entra admin] | Confirm with the app owner. Unconfirmed: delete the credential, review that principal's sign-ins. |
| `harness-w3-app-change-outside-pipeline` | W-3 | AzureActivity | 0 | ag-harness-page | [Dev lead] | Record the deployment details first, redeploy the approved package, rotate the app's credentials. |
| `harness-w4-diagnostic-settings-changed` | W-4 | AzureActivity | 0 | ag-harness-page | [Security owner] | Restore from Bicep, find who changed it, incident until explained. Covers diagnostic settings, alert rules, action groups, alert processing rules, the DCR, workspace tables, Logic Apps, metric alerts, web tests and federated credentials. |
| `harness-w4b-audit-logs-silent` (3.3.0, hourly, stateful) | W-4b | AuditLogs | 1 | ag-harness-notify | [Security owner] | No AuditLogs for 48 hours (`auditLogsSilentHours`, 24 to 48; Azure limits a log alert to 2 days): check the Entra diagnostic setting (deleted, redirected, AuditLogs off), restore it, find who changed it. Setting intact: a quiet tenant, close the alert (see the licence note above). |
| `harness-w4c-activity-log-silent` (3.3.0, hourly, stateful) | W-4c | AzureActivity | 1 | ag-harness-notify | [Security owner] | No Activity Log for 48 hours (`activityLogSilentHours`, 24 to 48; Azure limits a log alert to 2 days): check the subscription diagnostic setting, restore it, find who changed it. Setting intact: a quiet subscription, close the alert. |
| `harness-webtest-<prod name>` (optional) | W-5 | App Insights | 0 | ag-harness-page | [On call] | Check the last deployment; roll back if recent. |
| `harness-w6-kev-page` (in `harness/azure`) | W-6 | HarnessResults_CL | 0 | ag-harness-page | [Network owner] / [Security owner] | Read the KEV entry, record affected or not, mitigate by the due date. |
| `harness-n4-new-user-or-guest` | N-4 | AuditLogs | 2 | ag-harness-notify | [Entra admin] | Confirm with the inviter the same working day. |
| `harness-n5-role-assignment` | N-5, N-8 | AzureActivity | 2 | ag-harness-notify | [Entra admin] | Confirm with the actor; remove if not approved. |
| `harness-n6-key-vault-access` | N-6 | AzureActivity | 1 | ag-harness-notify | [Security owner] | Confirm with the actor the same day; revert if not approved. |
| `harness-n8-app-or-consent` | N-8 | AuditLogs | 2 | ag-harness-notify | [Entra admin] | Confirm with the actor the same working day. |
| `harness-webtest-<exposure name>` (optional) | N-3 | App Insights | 2 | ag-harness-notify | [Dev lead] | Turn the feature off in app settings, find the change that enabled it. |
| `harness-alert-open` (in `harness/azure`, 3.2.0) | N-2 | HarnessResults_CL | 1 | ag-harness-notify | Check owner | A critical or high finding from the nightly or the watch: open the run, follow the check's card. |
| `harness-overdue` (in `harness/azure`, 3.2.0) | deadlines | HarnessResults_CL | 2 | ag-harness-notify | Item owner | A security item passed its due date (critical 7, high 30, medium 90 days): fix it or record a time-limited suppression. |
| `harness-overdue-kev` (in `harness/azure`, 3.2.0) | W-6 | HarnessResults_CL | 0 | ag-harness-page | [Security owner] | An actively exploited vulnerability passed its due date (2 days or the KEV due date): mitigate now. |
| `harness-teams-run-failed` (3.3.1, metric alert, only with the Teams Logic App) | Teams | Logic App `la-harness-teams` metric `RunsFailed` | 1 | ag-harness-page | [On call] | The Teams flow failed (turned off, webhook revoked): alerts are not reaching Teams. Fix the webhook (SETUP-GUIDE 1.10, 2.12). Stateful: one page while runs keep failing; acknowledge it to stop the backup page. |
| `harness-escalate-to-backup` (optional) | W-* | HarnessResults_CL | 0 | ag-harness-page-backup | Backup on call | You are the backup: the primary did not acknowledge in 15 minutes. Take the W-item card. |

Every wake-up response card starts with: **acknowledge within 15 minutes or it escalates to the
backup.** Acknowledge in the Azure portal (Monitor > Alerts > select the alert > Change state >
Acknowledged) or in the Azure mobile app (Alerts).

Where to see them: the Grafana dashboard `security-harness-action` (named `security-harness` before
3.3.1; delete the old resource by hand; portal > Monitor > Dashboards with Grafana; deployed from `harness/azure/`), row "Identity (Azure alerts)": every `harness-*` alert of
the last 30 days, with its state, next to the GitHub results. `harness/docs/SETUP-GUIDE.md` 3.1.

## How the rules avoid missing late rows

Entra and Activity Log rows can arrive minutes after the event. Each rule looks back 2 hours by
`TimeGenerated` but keeps only rows **ingested** since the previous run plus 5 minutes
(`ingestion_time() > ago(<evaluationFrequencyMinutes + 5>m)`, built from the one parameter). The
5-minute overlap means a late row or a run that starts a little late is never missed. The rules
are stateless, so a row ingested in the overlap of two runs alerts twice, by design: a second
alert for the same event is cheaper than a missed one.

**Missed-run rules** (in `harness/azure/core/results.bicep`, hourly, stateful) are per repo (3.3.0): one
alert per repo whose advisory watch has not completed a run for 10 hours (30 for a repo in
`DAILY_WATCH_REPOS`, the harness repo itself) or whose nightly has not completed one for 26 hours,
resolved by itself when the next run completes. Since 3.3.1 a run counts only when it completed
(PASS, FAIL or BASELINE), as on the dashboards: a nightly or watch that ends in ERROR every run is
late and alerts. A fourth hourly rule, **collector-missed** (3.3.1, notify group, severity 2, per
repo), fires when a nightly collector (Dependabot pull requests, Actions runs) has no PASS or WARN
marker for 26 hours, or its newest marker is ERROR, for every repo that sent nightly rows in the
last 2 days and every expected repo; it reads the marker rows only, so no collector row can keep
another rule quiet. When the whole nightly stops, both rules fire for that repo. A repo that never sent a row is reported only when
setup listed it (`GITHUB_REPO` and every repo with a credential on the identity, at the last full
setup run). SETUP-GUIDE 2.2.

## Action groups

| Group | Receivers | Used by |
| --- | --- | --- |
| `ag-harness-page` | SMS and voice (`pageSmsReceivers`, `pageVoiceReceivers`), e-mail, Teams, escalation Logic App | W-1 to W-6 |
| `ag-harness-page-backup` | Backup SMS and voice, e-mail, Teams | Escalation only |
| `ag-harness-notify` | E-mail, Teams | N-items |

Receivers are parameter arrays of `{ name, countryCode, phoneNumber }` (country code without
`+`, for example `1`) and `{ name, emailAddress }`.

**Teams.** Azure Monitor sends the common alert schema, which is not an Adaptive Card. A Teams
Workflows webhook expects an Adaptive Card. With `useTeamsLogicApp=true` (default) the Logic App
`la-harness-teams` converts the alert into a card with a "[RESOLVED]" prefix when it resolves and
an "Open the alert" button. With `false`, the raw schema is posted to the webhook (VERIFY: the
Workflows template may reject it, or a custom "raw JSON" workflow template may accept it). The
webhook URL is a secret: never put it on the command line (process lists and shell traces show
it) or in a file in git. Write it to a parameters file outside git that only you can read (mode
600), pass that file with `-p @file`, and delete it after the deploy (SETUP-GUIDE 2.6 shows the
commands; `setup.sh` does the same).

**SMS and voice limits.** Azure limits SMS to about one per 5 minutes per number and voice to
one per 5 minutes per number (VERIFY current limits), and SMS and voice are not available in
every country (VERIFY for your country code).

**What Azure can and cannot prove.** Monitor > Alerts > Alert history shows that the action group
fired and which receivers it tried. It does not confirm that an SMS reached the handset (VERIFY).
Test each number with the action group's **Test** button and ask the person to confirm.

## Escalation Logic App (optional)

Set `enableEscalation=true` and pass the three `harnessDcr*` outputs from `harness/azure`.

1. `ag-harness-page` fires and calls `la-harness-escalation`.
2. The Logic App records a `pending` delivery row (channel `escalation`) in `HarnessResults_CL`.
3. It waits `escalationWaitMinutes` (default 15).
4. It reads the alert state with the Alerts Management API (managed identity, Monitoring Reader on
   the subscription).
5. If the state is still **New** (or cannot be read: fail safe), it records a `sent` row. The rule
   `harness-escalate-to-backup` sees that row at its next run (every `evaluationFrequencyMinutes`) and pages
   `ag-harness-page-backup`.
6. If the state is **Acknowledged** or **Closed**, it records a `cancelled` row. Since 3.3.1 an
   alert that **resolved by itself** (monitorCondition Resolved, state still New: the site came
   back inside the wait) is cancelled too, and its cancelled row says Resolved, so the backup is not
   woken for it. A missing monitorCondition still escalates (fail safe).

Total time to the backup: the wait plus up to `evaluationFrequencyMinutes`, plus ingestion delay.

Why a log row and not a direct call: an action group cannot be triggered directly by API except
through its test-notification call, which labels messages as tests. A row plus a rule keeps every
step on record in the same table as the other delivery records.

**Without Azure there is no escalation.** GitHub-side pages are Teams posts only.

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

`pipelineCallerIds` lists the identities allowed to deploy. In `AzureActivity.Caller` a service
principal may appear as its object id or its application (client) id (VERIFY in your tenant:
run the KQL below after one pipeline deploy and copy the value you see).

```kusto
AzureActivity
| where OperationNameValue has "MICROSOFT.WEB/SITES"
| summarize count() by Caller, OperationNameValue
```

## Build

The Azure CLI image is pinned by digest in `harness/images/azure-cli/Dockerfile` (Dependabot
updates it); build from that file rather than pulling an untagged image:

```sh
docker build -t harness-azure-cli harness/images/azure-cli
docker run --rm -v "$PWD":/w -w /w harness-azure-cli sh -c \
  'az bicep install && for f in harness/azure/estate/*.bicep harness/azure/notify/modules/*.bicep harness/azure/core/results.bicep harness/azure/github/dashboards.bicep harness/github/pr-gate/PR-07-BASICAUTH-basic-auth-publishing/disable-basic-auth.bicep; do az bicep build -f "$f" --stdout >/dev/null && az bicep lint -f "$f"; done'
```
