# Security harness: setup guide

For a .NET developer who is not a security specialist. Follow the parts in order. Each step says
**where** you do it, **who** can do it, **what** to type or set, and **how to check** it worked.

Anything marked **VERIFY** has not been proven end to end. It was built and checked locally
(lint, unit tests, scanners on copies of the sample app), but not run against a real GitHub
repository, Azure tenant, Teams channel or phone. Run the fire drill in part 5 to prove it.

Examples use the sample repository `gustavdup/harness-sample`. Replace it with yours.

---

## 0. Before you start

### 0.1 What you get

- **Part 1 (GitHub only)** gives you the full PR gate, the advisory watch every 4 hours, the
  nightly estate check, Teams posts, job summaries, run archives and an offline HTML dashboard.
  This works with no Azure at all.
- **Part 2 (Azure)** adds near-real-time alerts on Entra and Azure changes, SMS and voice paging,
  and escalation to a backup person.
- **Part 3 (Log Analytics)** adds the Azure Workbook dashboard.
- **Part 4** connects GitHub results to the Workbook and lets KEV pages from GitHub reach SMS.

Without Azure: no SMS, no voice, no escalation, no Entra or RBAC alerts. A GitHub page is a Teams
post marked `[PAGE]`, and someone has to be watching Teams.

### 0.2 People and roles

| Role | Needed for | Typical person |
| --- | --- | --- |
| GitHub repo **admin** | Part 1 (variables, secrets, environment, rulesets) | Dev lead |
| GitHub **organisation owner** | Buying Code Security or Secret Protection; org-level tokens policy | Owner |
| Teams channel **owner** | Creating the Workflows webhook | Whoever owns the alert channel |
| Azure **Owner** (or Contributor plus User Access Administrator) on the resource group | Parts 2 to 4 | Azure admin |
| Azure **Owner** on the subscription | Activity Log diagnostic setting; escalation reader role | Azure admin |
| Entra **Global Administrator** or **Security Administrator** | Entra diagnostic settings | Entra admin |

### 0.3 Licences and plans

| Item | Needed for | Notes |
| --- | --- | --- |
| GitHub **Team** plan (or higher) | Rulesets and environments on a private repo | Public repos get them on Free |
| GitHub **Code Security** (optional) | CodeQL and dependency review (`HARNESS_CODE_SECURITY`) | Per active committer |
| GitHub **Secret Protection** (optional) | Push protection, secret scanning alerts (`HARNESS_SECRET_PROTECTION`) | Per active committer. Gitleaks runs either way. |
| **Entra ID P1 or P2** | Exporting Entra audit logs (W-1, W-2, N-4, N-8) | **VERIFY** for your tenant. Without it, deploy with `enableEntraRules=false`. |
| Azure subscription | Parts 2 to 4 | Pay as you go is fine. Cost is mostly Log Analytics ingestion. |
| UptimeRobot (optional) | Heartbeats, production-down SMS, exposure keyword monitors | Heartbeat monitors need a paid plan (VERIFY) |

### 0.4 Tools on your machine

- `git`, `gh` (GitHub CLI, signed in as a repo admin)
- Python 3.12
- Docker (for the local run and for Bicep builds)
- Azure CLI 2.60 or later, with the Bicep CLI at the version in `harness/versions.yml`:
  `az bicep install --version v0.49.2` (Parts 2 to 4). The nightly check HX-VERSIONS tells you
  when a newer Bicep CLI is out; raise the value in `versions.yml` when you move to it.

### 0.5 Time

| Part | Time |
| --- | --- |
| 1. GitHub | 2 to 3 hours |
| 2. Azure alerting | 2 hours, plus Entra licence checks |
| 3. Log Analytics and dashboard | 1 hour |
| 4. Connect | 45 minutes |
| 5. Fire drill | Half a day |

---

## 1. GitHub

### 1.1 Copy the folders in

**Where:** your machine. **Who:** any developer, reviewed by the dev lead.

1. Clone the app repo and create a branch:
   ```sh
   git clone https://github.com/gustavdup/harness-sample.git && cd harness-sample
   git switch -c harness/setup
   ```
2. Copy from `harness-staging/` into the repo root:
   ```sh
   STAGING="/path/to/harness-staging"
   rsync -a --exclude __pycache__ --exclude .pytest_cache "$STAGING/.github/" .github/
   rsync -a --exclude __pycache__ --exclude .pytest_cache --exclude report/dashboard-mockup.html "$STAGING/harness/" harness/
   ```
   `azure-monitoring/` is deployed from your machine (part 2). You can keep it in the repo too,
   for review; Actions never runs it.
3. Replace `@CHANGE-ME-org/...` in `.github/CODEOWNERS` with your real teams. Each team needs at
   least two people.
4. Run the unit tests:
   ```sh
   python3.12 -m venv .venv && . .venv/bin/activate
   pip install --require-hashes -r harness/requirements.txt -r harness/requirements-dev.txt
   (cd harness && python -m pytest -q)
   ```
5. Optional: run the PR gate locally with Docker (about 10 minutes):
   ```sh
   git add -A && git commit -m "Add security harness"
   EVENT=push harness/validate/run-local.sh . /tmp/harness-out
   ```

**Check:** pytest reports no failures. The local run ends with `verdict exit code 0` on a clean
`main` (PR-07-BASICAUTH and PR-01-CA show WARN on the sample app; that is expected).

Security tests (T01 to T04) run in their own job, "Security tests (T01-T04 and yours)", as
check PR-06-SEC. The four tests were written for the sample app. Port them or write your own
before you rely on that job: see `harness/SECURITY-TESTS.md`. To add a security test, put it in
any test project whose name ends in `.SecurityTests`, or add your own name pattern to
`security_test_projects` in `harness/config/guard.yml`.

Do not merge yet. Finish 1.2 to 1.6 first, then open the pull request (1.9).

### 1.2 Variables and secrets

**Where:** GitHub > repo > Settings. **Who:** repo admin.

First create the environment the scheduled and main-only jobs use. repo-baseline (1.3) creates
it for you; to do it by hand first:

1. Settings > Environments > **New environment** > name `harness-main` > Configure.
2. **Deployment branches and tags** > Selected branches and tags > Add rule > `main`.
3. Leave "Required reviewers" off (scheduled runs would wait for a person).

Secrets go on the `harness-main` environment, so a pull request job can never read them.

| Name | Kind | Where | Value | Needed for |
| --- | --- | --- | --- | --- |
| `HARNESS_CODE_SECURITY` | Variable | Set by repo-baseline (1.3, 1.5) | `true` or `false` | Tier 1 (1.5) |
| `HARNESS_SECRET_PROTECTION` | Variable | same | `true` or `false` | Tier 1 (1.5) |
| `TEAMS_WEBHOOK_URL` | Secret | Environments > harness-main > Environment secrets | Teams Workflows URL (1.10) | Teams posts |
| `HEARTBEAT_URL` | Secret | same | UptimeRobot heartbeat URL for the nightly | Nightly heartbeat (1.11) |
| `ADVISORY_WATCH_HEARTBEAT_URL` | Secret | same | UptimeRobot heartbeat URL for the watch | Watch heartbeat (1.11) |
| `BASELINE_TOKEN` | Secret | same | Fine-grained token, read-only (below) | GH-BASELINE reads every setting |
| `ESTATE_READER_TOKEN` | Secret | same | Fine-grained token, read-only (below) | EST-07 reads Dependabot alerts |
| `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID` | Variables | Variables | From part 4 | Azure Monitor sink |
| `AZURE_MONITOR_DCR_ENDPOINT`, `AZURE_MONITOR_DCR_ID` | Variables | Variables | From part 3 | Azure Monitor sink |

The two tokens (optional but recommended): GitHub > your avatar > Settings > Developer settings >
Fine-grained tokens > Generate. Resource owner: the org. Repository access: only this repo.
Expiry: 90 days.

- `BASELINE_TOKEN`: Repository permissions > Administration: **Read**, Metadata: Read.
- `ESTATE_READER_TOKEN`: Dependabot alerts: **Read**, Code scanning alerts: Read, Secret
  scanning alerts: Read, Metadata: Read.

Without them those checks report INFRA ("could not read"), never PASS. The nightly job asks for
`vulnerability-alerts: read` on the job token (`GITHUB_TOKEN`), so EST-07 may read Dependabot
alerts without `ESTATE_READER_TOKEN`. This worked on the public sample repo; check it on yours: if
EST-07 says HTTP 403, add the token. Dependabot alerts must be switched on for the repo either way (1.4).

**Token expiry.** HX-VERSIONS reads the expiry date GitHub sends back for each token and warns
14 days before it. A rejected token (expired or revoked) fails HX-VERSIONS. Rotate it before the
date: generate a new token with the same permissions and replace the secret.

**For a team, prefer a GitHub App to a personal token.** A personal token belongs to one person:
it stops working when that person leaves or loses access, and it acts as them. A GitHub App owned
by the org, installed on this repo only, with the same read permissions, has no personal owner.
Its installation tokens last one hour and are created per run (for example with
`actions/create-github-app-token`, which you would add to `harness/versions.yml`). The harness
ships with the token secrets because they are quicker to set up; moving to an App is a change to
the nightly workflow, not to the checks.

**Check:** Settings > Environments > harness-main shows the secrets you set and the `main` rule.

### 1.3 Repo settings with repo-baseline

**Where:** your machine. **Who:** repo admin (the tool uses your `gh` sign-in).

1. Dry run, changes nothing:
   ```sh
   python3.12 harness/tools/repo-baseline/repo-baseline --config harness/tools/repo-baseline/baseline.toml \
     plan --repo gustavdup/harness-sample --resolve
   ```
2. Read the plan. It lists every API call: the `main` ruleset with `verdict` as the required check
   and code-owner review, Dependabot alerts and security updates, Actions permissions (read-only
   token, SHA pinning, allowed actions), environments `dev`, `prod` and `harness-main`, the tier
   variables `HARNESS_SECRET_PROTECTION` and `HARNESS_CODE_SECURITY` (1.5), and Tier 1 settings
   when `tier = "ghas"` (or `--tier ghas`). Before `--apply`, replace the `CHANGE-ME` values in
   `harness/tools/repo-baseline/baseline.toml` (prod reviewers, code owners).
3. Apply:
   ```sh
   python3.12 harness/tools/repo-baseline/repo-baseline --config harness/tools/repo-baseline/baseline.toml \
     plan --repo gustavdup/harness-sample --apply
   ```
   Type the repo name when asked.

**Check:**
```sh
python3.12 harness/tools/repo-baseline/repo-baseline --config harness/tools/repo-baseline/baseline.toml \
  verify --repo gustavdup/harness-sample
```
Every row should say `ok`. Rows that say "could not read" need an admin token (that is what
`BASELINE_TOKEN` gives the nightly).

The ruleset requires `verdict` from the moment it is applied. Until the harness workflows are on
`main`, no pull request can merge. Either apply after 1.9 is merged, or merge 1.9 first with an
admin bypass.

### 1.4 Dependabot

**Where:** the repo. **Who:** repo admin.

1. `.github/dependabot.yml` is already copied in. Six update jobs: NuGet at the solution root,
   npm for the MVC app's JavaScript packages (`src/HarnessSample.Web.Mvc`; set your app's folder),
   GitHub Actions (workflows and the two local actions), pip for `harness/`, pip for the advisory
   watch, and docker for the scanner images in `harness/images/*/Dockerfile`. Each runs weekly on
   Monday at 06:00 SAST, with a 7-day cooldown (a release must be a week old). Each has a matching
   entry in `harness/config/updates.yml`.
2. repo-baseline (1.3) switched on Dependabot alerts and security updates. **Dependabot alerts
   must be on**: EST-07 reads them. Check Settings > Code security > Dependabot alerts.
3. Auto-merge is **off** for every update job. Leave it off unless the team decides otherwise.
   To switch it on for an update job:
   1. Set `auto_merge: patch` or `patch-and-minor` for that job in `harness/config/updates.yml`.
      Majors and the docker job (scanner images) are never auto-merged, whatever you set.
   2. Settings > General > Pull Requests > tick **Allow auto-merge**, and set
      `allow_auto_merge = true` under `[repo]` in `harness/tools/repo-baseline/baseline.toml`, so
      GH-BASELINE does not report drift.
   3. Make sure `verdict` is a required check on `main` (1.8). The workflow refuses to turn on
      auto-merge without it.
   Leave "Allow auto-merge" off while every job is off.

**Check:** after merge, Insights > Dependency graph > Dependabot shows six update jobs with
"Last checked" times. Security tab > Dependabot shows any open alerts. The next nightly's
HX-VERSIONS row lists each update job with its last successful run.

Scanner images: Dependabot opens a pull request when a new image tag is out. To bump one by hand,
change the one line in `harness/images/<tool>/Dockerfile` (`FROM image:tag@sha256:digest`), and
run the fire drill (5.1) on the pull request.

### 1.5 Tier switches

**Where:** `harness/tools/repo-baseline/baseline.toml`, then repo-baseline (1.3). **Who:** repo
admin, after the org owner has bought the add-on.

repo-baseline sets the two variables `HARNESS_CODE_SECURITY` and `HARNESS_SECRET_PROTECTION`
from `tier`; do not set them by hand (GH-BASELINE fails when they drift).

| Bought | Set in baseline.toml, then re-run 1.3 with `--apply` |
| --- | --- |
| Neither (private repo) | `tier = "free"`: both variables `false` |
| Code Security and Secret Protection | `tier = "ghas"`: both `true` |
| Only one of them | `tier = "ghas"`, and under `[harness_variables]` set the other to `false` |
| Nothing, but the repo is public | `tier = "free"` is enough: with "auto", both are `true`, because these features are free on public repos |

**Check:** on the next pull request, the `CodeQL (C#, build-mode none)` and
`Dependency review (Code Security)` jobs run instead of showing as skipped.

### 1.6 Rollout dates

**Where:** `harness/config/rollout.yml`. **Who:** dev lead and security owner agree.

1. Run the local gate (1.1 step 5) on your real `main` and count the findings per gate.
2. Set each gate's date: 2 to 4 weeks from switch-on for gates with a backlog.
3. Gates with no backlog: `block`.

**Check:** the verdict summary shows "Gates in warn mode" with the dates and days left.

### 1.7 Seed the advisory watch

**Where:** GitHub > Actions. **Who:** repo admin. **When:** right after the harness is on `main`.

Without seeding, the first run sees every existing advisory as new. `--baseline-if-missing`
protects you (it seeds and raises one INFRA alert instead of flooding), but a clean seed is
quieter.

1. Actions > advisory-watch > **Run workflow** > branch `main` > tick "Seed the state" > Run.
2. Wait for it to finish (about 2 minutes).

**Check:** the run summary says the state was seeded with no alerts sent. The next scheduled run
(within 4 hours) shows "0 new" unless something new was published.

### 1.8 Make `verdict` the required check

repo-baseline (1.3) does this. To check or do it by hand:

**Where:** Settings > Rules > Rulesets > the `main` ruleset > "Require status checks to pass".
**Who:** repo admin.

1. Add `verdict` (from GitHub Actions). Only `verdict`. The individual jobs are its inputs.
2. Tick "Require branches to be up to date before merging".

Each scan job also shows its own result in the pull request's checks list. A job is red when one
of its checks would block the verdict, or could not finish. It stays green, with a warning, when
the check's gate is still in warn mode. Findings show as annotations on the files. These job
results help the author see what failed. Do not make them required: `verdict` applies the same
rules and also fails on missing results, skipped tests and INFRA.

**Check:** open any pull request. The merge box lists `verdict` as required.

### 1.9 Open the pull request

1. Push the branch and open a pull request to `main`.
2. Wait for `pr-gate`. A red job in the checks list tells you which check failed. Read the
   **verdict** summary for the full list.
3. Fix or suppress anything that blocks. Merge.

**Check:** the push to `main` runs `pr-gate` again, and the `notify` job runs (on `main` only).

### 1.10 Teams Workflows webhook

**Where:** Microsoft Teams. **Who:** the channel owner, a person. Never automated.

1. In the alert channel: **...** > **Workflows** > search "webhook" > **Post to a channel when a
   webhook request is received**.
2. Name it `Security harness`, pick the team and channel, **Add workflow**.
3. Copy the URL it shows. It ends in a long signature: treat it as a password.
4. Put it in the `harness-main` environment secret `TEAMS_WEBHOOK_URL`.

The harness only posts to Microsoft hosts (`*.logic.azure.com`, `*.webhook.office.com`,
`*.powerplatform.com`, and similar). Any other URL is refused.

**Check:** see the fire drill, 5.5.

### 1.11 UptimeRobot (optional)

**Where:** uptimerobot.com. **Who:** the on-call owner.

Heartbeats (a missed run alerts you):

1. **+ New monitor** > type **Heartbeat** > name `harness advisory-watch` > interval **10 hours**
   (or the nearest above). Copy the URL into `ADVISORY_WATCH_HEARTBEAT_URL`.
2. Same again: `harness nightly-estate`, interval **26 hours**, into `HEARTBEAT_URL`.
3. Alert contacts: Teams or e-mail. Not SMS: a missed run is not a wake-up item.

The harness pings only `https://heartbeat.uptimerobot.com/...`, and only when the run completed.

Production down (W-5, wake-up):

4. **+ New monitor** > **HTTP(s)** > your production URL > interval 1 minute > alert after
   **5 minutes** down > alert contact **SMS** to the on-call phone.

Exposure monitors (N-3, Teams only):

5. **+ New monitor** > **Keyword** > URL `https://<prod>/swagger/index.html` > keyword
   `swagger-ui` > alert when keyword **exists**.
6. Same for `https://<prod>/hangfire`, keyword `Hangfire Dashboard`.
7. Alert contact: Teams (or e-mail). Never SMS.

**Check:** UptimeRobot shows the heartbeats as "Up" after the next run of each workflow. The
keyword monitors are "Up" while the keyword is absent.

---

## 2. Azure

Everything in this part is deployed from your machine with the Azure CLI. Actions never deploys
it. Decide one resource group and one region for all of parts 2 and 3, for example
`rg-harness-monitoring` in `southafricanorth`.

```sh
az login
az account set --subscription "<subscription name or id>"
RG=rg-harness-monitoring; LOC=southafricanorth
```

### 2.1 Resource group and workspace

You need the workspace first, so this step is shared with part 3.1. Do 3.1 now, then come back.

### 2.2 Activity Log to the workspace

**Who:** Owner on the subscription. **Where:** CLI (or portal: Monitor > Activity log > Export
Activity Logs > Add diagnostic setting).

```sh
WS_ID=$(az monitor log-analytics workspace show -g $RG -n law-harness --query id -o tsv)
az deployment sub create -l $LOC -f azure-monitoring/activity-log.bicep -p workspaceId=$WS_ID
```

Repeat for every subscription that hosts your apps.

**Check:** after 15 minutes, in the workspace > Logs:
```kusto
AzureActivity | where TimeGenerated > ago(1h) | take 10
```

### 2.3 Entra audit logs to the workspace

**Licence: Entra ID P1 or P2 (VERIFY).** **Who:** Global Administrator or Security
Administrator.

Portal (simplest): Entra admin centre > Identity > Monitoring and health > **Diagnostic settings**
> **Add diagnostic setting** > name `harness-entra` > tick **AuditLogs** (and SignInLogs only if
you want them; they cost more) > **Send to Log Analytics workspace** > `law-harness` > Save.

CLI alternative (needs rights to deploy at tenant scope, VERIFY):
```sh
az deployment tenant create -l $LOC -f azure-monitoring/entra-diagnostics.bicep -p workspaceId=$WS_ID
```

**Check:** after 15 minutes:
```kusto
AuditLogs | where TimeGenerated > ago(1h) | take 10
```
No rows and no licence: skip it and use `enableEntraRules=false` in 2.4.

### 2.4 Alert rules and action groups

**Who:** Owner on the resource group (Owner on the subscription if escalation is on).

1. Copy the parameters example and fill it in. Keep the copy out of git: it has phone numbers.
   ```sh
   cp azure-monitoring/main.parameters.example.json ~/harness-monitoring.parameters.json
   ```
   - `pageSmsReceivers`, `pageVoiceReceivers`: the primary on-call person. `countryCode` without
     `+` (South Africa is `27`); `phoneNumber` without the leading 0.
   - `backupSmsReceivers`, `backupVoiceReceivers`: the backup person.
   - `emailReceivers`: the alert mailbox.
   - `pipelineCallerIds`: the deploy pipeline's identity as it appears in the Activity Log
     (see `azure-monitoring/README.md`, "Pipeline identities", VERIFY).
   - `enableEntraRules`: `false` if 2.3 is not done.
   - `enableEscalation`: `false` for now (2.6).
2. Deploy. The Teams URL is passed on the command line so it never lands in a file:
   ```sh
   read -rs TEAMS_URL   # paste the Teams Workflows URL, then Enter
   az deployment group create -g $RG -f azure-monitoring/main.bicep \
     -p @$HOME/harness-monitoring.parameters.json -p teamsWebhookUrl="$TEAMS_URL"
   ```
3. Note the outputs `pageActionGroupId` and `notifyActionGroupId`. You need them in 3.2.

**Check:** portal > Monitor > Alerts > **Alert rules**: the `harness-*` rules are Enabled.
Monitor > Alerts > **Action groups**: `ag-harness-page`, `ag-harness-page-backup`,
`ag-harness-notify`.

### 2.5 Teams Logic App

Deployed by 2.4 when `useTeamsLogicApp` is `true` (default). It turns Azure's alert format into a
Teams card with an "Open the alert" button.

**Check:** portal > Logic apps > `la-harness-teams` > Overview shows Enabled. Run the action group
test in 5.6 and look at "Runs history": the run should be green and the card in Teams.

If you set `useTeamsLogicApp=false`, Azure posts its raw alert JSON to the webhook. The Teams
Workflows template expects a card and may reject it (VERIFY).

### 2.6 Escalation and the 15-minute rule

**Needs part 3 first** (the escalation writes its steps to `HarnessResults_CL`).

1. After 3.2, add to your parameters file:
   - `enableEscalation`: `true`
   - `escalationWaitMinutes`: `15`
   - `harnessDcrEndpoint`, `harnessDcrImmutableId`, `harnessDcrResourceId`: outputs of 3.2.
2. Re-run the 2.4 deploy command.

What happens when a wake-up alert fires:
- The primary gets SMS and a voice call.
- **Acknowledge within 15 minutes or it escalates to the backup.** Acknowledge in the Azure portal
  (Monitor > Alerts > the alert > **Change state** > Acknowledged) or the Azure mobile app.
- Not acknowledged: the backup gets SMS and a voice call 1 to 5 minutes after the 15 minutes
  (VERIFY in 5.7).

**Check:** Logic apps > `la-harness-escalation` > Identity shows a system-assigned identity.
Subscription > Access control (IAM) > Role assignments shows it with **Monitoring Reader**.

### 2.7 Turn off basic-auth publishing

**Where:** `infra/*.bicep` in the app repo. **Who:** the infra owner (whoever owns `infra/`).

1. For every App Service and Function App, and every slot, add the two child resources from
   `azure-monitoring/snippets/disable-basic-auth.bicep` (`scm` and `ftp`, `allow: false`).
2. Open a pull request. `PR-07-BASICAUTH` turns green.
3. Deploy through the pipeline.

Why: a deploy with a publish profile may not show who did it in the Activity Log (VERIFY), so
rule W-3 could not tell it from a pipeline deploy. PR-07-BASICAUTH warns until 28 Dec 2026, then
blocks.

**Check:** portal > the app > Configuration > General settings: "SCM Basic Auth Publishing
Credentials" and "FTP Basic Auth Publishing Credentials" are **Off**.

---

## 3. Log Analytics and the dashboard

### 3.1 Workspace

**Who:** Contributor on the resource group.

```sh
az group create -n $RG -l $LOC
az monitor log-analytics workspace create -g $RG -n law-harness -l $LOC --retention-time 90
```

**Check:** `az monitor log-analytics workspace show -g $RG -n law-harness --query provisioningState` prints `"Succeeded"`.

### 3.2 Table, data collection rule and Workbook

**Who:** Owner on the resource group (it creates a role assignment).

1. Fill in `harness/azure/main.parameters.json`: `workspaceName`, and the two action group ids
   from 2.4. Leave `harnessPrincipalId` empty for now (part 4 sets it).
2. Deploy:
   ```sh
   az deployment group create -g $RG -f harness/azure/main.bicep -p @harness/azure/main.parameters.json
   ```
3. Note the outputs `dcrEndpoint`, `dcrImmutableId` and `dcrResourceId`.

This creates the custom table `HarnessResults_CL`, the data collection rule
`dcr-harness-results` (kind Direct, so no data collection endpoint; VERIFY in your region), the
Workbook "Security harness", and four alert rules on the harness rows (W-6 KEV page, watch
missed, nightly missed, verdict failed on main).

**Check:** portal > Monitor > **Workbooks** > "Security harness" opens. Tiles are empty until
part 4.

### 3.3 Team read access

**Who:** Owner on the resource group.

Give the team **Log Analytics Reader** and **Workbook Reader** on the resource group:

```sh
az role assignment create --assignee <group object id> --role "Log Analytics Reader" --scope $(az group show -n $RG --query id -o tsv)
az role assignment create --assignee <group object id> --role "Workbook Reader" --scope $(az group show -n $RG --query id -o tsv)
```

The on-call people also need **Monitoring Contributor** to acknowledge alerts (VERIFY the
narrowest role that allows "Change state").

**Check:** a team member opens the Workbook and sees the tiles without an access error.

### 3.4 The offline dashboard (no Azure needed)

Every nightly and watch run uploads `dashboard/dashboard.html` inside the run archive.

1. Actions > nightly-estate (or advisory-watch) > the latest run.
2. The summary has a line "Dashboard and run archive". Click it, download the zip.
3. Open `dashboard/dashboard.html` in a browser.

It is one file with no external requests. It shows 30 days of history, kept in the Actions cache.
Never publish it with GitHub Pages: on the Team plan, Pages from a private repo is public.

**Check:** the "Latest status per check" tile lists the nightly checks with today's date.

---

## 4. Connect GitHub to Log Analytics

### 4.1 Managed identity

**Who:** Contributor on the resource group.

```sh
az identity create -g $RG -n id-harness-github -l $LOC
CLIENT_ID=$(az identity show -g $RG -n id-harness-github --query clientId -o tsv)
PRINCIPAL_ID=$(az identity show -g $RG -n id-harness-github --query principalId -o tsv)
```

### 4.2 Federated credential (main only, never pull requests)

```sh
az identity federated-credential create -g $RG --identity-name id-harness-github \
  --name github-harness-main \
  --issuer https://token.actions.githubusercontent.com \
  --subject repo:gustavdup/harness-sample:environment:harness-main \
  --audiences api://AzureADTokenExchange
```

The subject names the `harness-main` environment, and that environment only allows `main`
(1.2). A pull request job has a different subject (`...:pull_request`), so Azure refuses its
token. The PR jobs in `pr-gate.yml` also never request a token.

**Check:** `az identity federated-credential list -g $RG --identity-name id-harness-github -o table`
shows exactly one credential with that subject.

### 4.3 Monitoring Metrics Publisher on the DCR only

Set `harnessPrincipalId` in `harness/azure/main.parameters.json` to `$PRINCIPAL_ID`, then re-run
the 3.2 deploy. The template assigns the role on the data collection rule, not on the workspace
or the group.

**Check:**
```sh
az role assignment list --assignee $PRINCIPAL_ID --all -o table
```
shows one row: Monitoring Metrics Publisher, scope ending in `dataCollectionRules/dcr-harness-results`.

### 4.4 Repo variables

Settings > Secrets and variables > Actions > Variables:

| Variable | Value |
| --- | --- |
| `AZURE_CLIENT_ID` | `$CLIENT_ID` |
| `AZURE_TENANT_ID` | `az account show --query tenantId -o tsv` |
| `AZURE_SUBSCRIPTION_ID` | `az account show --query id -o tsv` |
| `AZURE_MONITOR_DCR_ENDPOINT` | output `dcrEndpoint` from 3.2 |
| `AZURE_MONITOR_DCR_ID` | output `dcrImmutableId` from 3.2 (starts with `dcr-`) |

These are identifiers, not secrets.

### 4.5 Confirm rows arrive

1. Actions > nightly-estate > Run workflow.
2. Wait 5 to 10 minutes after it finishes (first ingestion into a new table can take longer).
3. Workspace > Logs:
   ```kusto
   HarnessResults_CL
   | where TimeGenerated > ago(1h)
   | summarize count() by RecordType, workflow
   ```

**Check:** rows with `RecordType` `check`, `alert` and `delivery` for `nightly-estate`. The
run's delivery records include one `azure_monitor` row with outcome `sent`.

If nothing arrives, see 7.1 and 7.2.

### 4.6 Azure alerts are already in the same workspace

The azure-monitoring rules read `AuditLogs` and `AzureActivity` in the same workspace, and the
escalation writes its rows into `HarnessResults_CL`. The Workbook shows both. There is nothing
more to connect.

---

## 5. How to test (fire drill)

Do this on a test repo first (the sample repo is ideal), then once on the real repo.

### 5.1 Pull request from `planted`

**Where:** GitHub. **Who:** any developer.

1. Open a pull request from `planted` to `main` (do not merge it).
2. Or, to see one plant at a time: `git switch -c drill/p06 main && git cherry-pick <P06 commit>`
   (commit ids are in the sample app's `PLANTS.md`), push, open a pull request.

Expected result per plant (each one alone on top of `main`):

| Plant | What | Gate that must block | Result |
| --- | --- | --- | --- |
| P01 | JWT security key in appsettings | PR-04 (Gitleaks `abp-jwt-security-key`), PR-06-SEC (T03a) | BLOCK |
| P02 | Template pass phrase | PR-04 (`abp-default-pass-phrase`), PR-06-SEC (T03b; also T04, the host refuses to start) | BLOCK |
| P03 | Committed `.pfx` and its password | PR-04-KEYS (the `.pfx`), PR-04 (the password) | BLOCK |
| P04 | SQL connection string with a password | PR-04 (`abp-connection-string-password`) | BLOCK |
| P05 | `System.Data.SqlClient` 4.8.5 | PR-01 (NU1903, GHSA-98g6-xh36-x2p7) | BLOCK |
| P06 | App service without `[AbpAuthorize]` | PR-05 (Semgrep ABP rule), PR-06-SEC (T01) | BLOCK |
| P07 | Tenant filter disabled | PR-06-SEC (T02) | BLOCK |
| P08 | SQL by string concatenation | PR-02 (Semgrep `csharp-sqli`); PR-01-CA shows CA2100 as WARN | BLOCK |
| P09 | Storage TLS 1.0 and public blob access | PR-07 (CKV_AZURE_44, HX_AZURE_1) | BLOCK |
| P10 | Admin seeded with `123qwe` | PR-04 (`abp-template-admin-password`), PR-06-SEC (T03c) | BLOCK |
| P11 | `global.json` pins SDK 8.0.100 | PR-09 (blocks because the PR changes `global.json`) | BLOCK |
| P12 | Swagger on in Production | PR-06-SEC (T04) | BLOCK |

Proven locally on 14 Dec 2026 with `harness/validate/run-local.sh` against copies of `main` and
the full `planted` branch: every gate above reported its plant.

In the pull request's checks list, these jobs turn red on the full set of plants: "Secrets
(Gitleaks, key files)", "Semgrep CE and ABP guard", "Build, NuGet Audit, analysers and tests",
"Security tests (T01-T04 and yours)", "Checkov and Bicep guard (infra/)" and "SDK currency and
workflow hardening". `verdict` fails. Each failed security test is listed by name under
PR-06-SEC in the verdict summary, and as an annotation on the security tests job. See
`harness/SECURITY-TESTS.md` for what each test checks.

What a pass on `main` looks like: `verdict` green; PASS for PR-01, PR-01-MED, PR-02, PR-04,
PR-04-KEYS, PR-05, PR-06 (5 of 5 unit tests), PR-06-SEC (13 of 13 security tests), PR-07, PR-09,
WF-01 and HX-POLICY; WARN for PR-01-CA (21 analyser warnings in the template) and PR-07-BASICAUTH
(until 28 Dec 2026, or until 2.7 is done). Every job is green; the build job and the Checkov job
carry warning annotations for the two WARN checks.

**If it differs:** a gate shows PASS on a plant: the gate is broken, stop and investigate before
relying on it. A gate shows INFRA: re-run once; if it repeats, see part 7.

### 5.2 Run the nightly and the watch by hand

Actions > nightly-estate > **Run workflow** (branch `main`). Then the same for advisory-watch.

**Expected:** both finish in under 15 minutes. The nightly summary lists EST-04 and EST-05 under
"Not configured". Without the optional tokens, EST-07 and parts of GH-BASELINE show INFRA. The
watch shows PASS (or matches, sent to Teams).

### 5.3 Feed outage, expect INFRA

**Where:** your machine (the `harness-main` environment only allows `main`, so a drill branch
cannot run the scheduled jobs). **Who:** any developer.

1. Make a copy of the watch config with a broken KEV URL:
   ```sh
   AW=harness/tools/advisory-watch; mkdir -p /tmp/drill
   python3.12 -c "import yaml,sys; c=yaml.safe_load(open('$AW/config.yml')); c['feeds']['cisa_kev']['options']['url']='https://kev.example.invalid/feed.json'; yaml.safe_dump(c,open('/tmp/drill/config.yml','w'))"
   ```
2. Run only that feed:
   ```sh
   (cd $AW && python3.12 -m advisory_watch --config /tmp/drill/config.yml --manifest "$PWD/stack-manifest.yml" \
     --rules "$PWD/paging-rules.yml" --state-dir /tmp/drill/state --feed cisa_kev --sink stdout \
     --result-file /tmp/drill/aw.result)
   cat /tmp/drill/aw.result
   ```

**Expected:** `[STATUS] INFRA ... cisa_kev feed could not be read`, and the result file says
`STATUS=INFRA REASON=feed_infra`. It is never PASS. (Proven locally on 14 Dec 2026.) In Actions
the same result goes through the aggregator, so the run turns red and Teams gets an INFRA post.

To see it end to end in Actions (VERIFY): on a test repo, merge the broken URL to `main`, run
the watch by hand, then revert.

### 5.4 Expired suppression

1. On a branch, set `expires: 2026-12-01` on EX-2026-001 in `harness/config/suppressions.yml`.
2. Open a pull request.

**Expected:** `verdict` fails with HX-POLICY BLOCK "expired", and PR-01 fails because the
AutoMapper advisory is no longer suppressed. Close the pull request.

### 5.5 Test Teams card

**Where:** your machine. **Who:** whoever holds the webhook URL, with the channel owner's
agreement. This sends a real post.

```sh
read -rs TEAMS_WEBHOOK_URL; export TEAMS_WEBHOOK_URL   # paste, Enter; keeps it out of shell history
PYTHONPATH=harness python3.12 -m harnesslib notify --workflow drill --event workflow_dispatch \
  --payloads harness/tests/fixtures/drill-alert.jsonl --archive /tmp/drill-teams --state /tmp/drill-teams/state.json
unset TEAMS_WEBHOOK_URL
```

**Expected:** one card titled "Fire drill: test card from the security harness" in the channel.
`/tmp/drill-teams/deliveries.jsonl` has a `teams` row with outcome `sent` and HTTP status 200 or
202. Run it a second time: nothing is posted, because the alert is still open (no repeats).

Without the URL set, the same command posts nothing and records `skipped` (proven locally).
With the URL: VERIFY.

### 5.6 SMS and voice: the action group Test button

Portal > Monitor > Alerts > Action groups > `ag-harness-page` > **Test** > sample type
"Log search alert" > tick every receiver > Test.

**Expected:** the primary phone gets an SMS and a call within 5 minutes; the Teams card arrives;
the e-mail arrives. Ask the person to confirm: Azure does not confirm handset delivery (VERIFY).
Repeat for `ag-harness-page-backup`.

### 5.7 Escalation by not acknowledging

1. Trigger a real wake-up alert in a test subscription. Simplest: change a diagnostic setting
   (W-4) on a test resource.
2. The primary receives the page. **Do not acknowledge.**
3. Wait 15 minutes plus up to 5.

**Expected:** the backup receives SMS and a call. `HarnessResults_CL` shows, for that alert id,
an escalation `pending` row and then a `sent` row. Repeat, acknowledging within 15 minutes:
expect a `cancelled` row and no backup page.

### 5.8 Heartbeat by disabling the watch

1. Actions > advisory-watch > **...** > Disable workflow.
2. Wait 10 hours (or set the UptimeRobot heartbeat to a shorter interval for the drill).

**Expected:** UptimeRobot alerts that the watch heartbeat is down. The next nightly shows
AW-HEARTBEAT FAIL. With Azure, the rule "Advisory watch: no completed run in 10 hours" fires.
Enable the workflow again.

---

## 6. Day-2 operations

### 6.1 Add a suppression

Follow `harness/README.md` section 3. Pull request, security owner approves, at most 30 days for
High and 7 days for Critical. Secrets are never suppressed.

### 6.2 Change rollout dates

Edit `harness/config/rollout.yml`, pull request, dev lead and security owner approve. One
extension per gate.

### 6.3 Add a component to the watch

1. Edit `harness/tools/advisory-watch/stack-manifest.yml`: add the component, its version, and
   whether it is internet facing (internet-facing KEV matches page).
2. Pull request and merge.
3. Run advisory-watch by hand with "Seed the state" ticked, so existing advisories for the new
   component do not all arrive at once.

### 6.4 Rotate the on-call person

1. Edit your parameters file from 2.4: swap `pageSmsReceivers` / `pageVoiceReceivers` with the
   new person, and the backup arrays.
2. Re-run the 2.4 deploy command.
3. Test with the action group **Test** button (5.6).
4. Update the owner names in `harness/config/alert-routes.yml` if the role holder changed.

Without Azure: change the UptimeRobot SMS contact.

### 6.5 Where results live

| What | Where | Kept |
| --- | --- | --- |
| PR verdict | The pull request's checks and the run summary | GitHub default (90 days) |
| Run archive (results, verdict, report, payloads, deliveries, dashboard) | Run artefact `harness-run-<workflow>-<run id>-<attempt>` | 90 days (nightly, PR gate), 30 days (watch) |
| History for the dashboard | Actions cache `harness-history-<workflow>-*` (one entry per workflow; each dashboard reads all three) | 30 days of records; the cache itself is evicted after 7 days unused |
| Alert state and pending retries | Actions cache `harness-notify-<workflow>-*` | Same |
| Watch state | Actions cache `advisory-watch-state-*` | Same |
| Everything, long term | `HarnessResults_CL` in Log Analytics | 90 days (the `retentionDays` parameter) |
| Azure alert history | Monitor > Alerts | 30 days (Azure default, VERIFY) |

---

## 7. Troubleshooting

### 7.1 `AADSTS700213` or "No matching federated identity record found"

The OIDC subject does not match. The job must run in the `harness-main` environment on `main`.
Check the subject in 4.2 is exactly `repo:<owner>/<repo>:environment:harness-main` (case matters).
Pull request jobs are refused on purpose.

### 7.2 Rows do not arrive in `HarnessResults_CL`

- The notify delivery record for `azure_monitor` says `403`: the role from 4.3 is missing or not
  yet active (role assignments can take up to 10 minutes).
- It says `404`: `AZURE_MONITOR_DCR_ID` must be the immutable id (`dcr-...`), not the resource id.
- It says `not_configured`: one of the five variables in 4.4 is empty.
- The first rows into a new table can take 15 minutes or more.

### 7.3 INFRA from missing token permissions

EST-07 says `HTTP 403` or `404` for Dependabot alerts: check that Dependabot alerts are on (1.4),
then add `ESTATE_READER_TOKEN` (1.2).
GH-BASELINE rows say "could not read": add `BASELINE_TOKEN`. AW-HEARTBEAT says `403`: the
nightly job needs `actions: read` (it has it; check nobody removed it).

### 7.4 The Actions cache state was lost

Caches unused for 7 days are deleted, and the repo cache limit is 10 GB. The watch re-seeds
itself (`--baseline-if-missing`) and sends one INFRA alert saying so. Open alerts are forgotten,
so a still-failing check is announced again as new. The dashboard history restarts. Nothing is
lost from Log Analytics.

### 7.5 Teams returns 429 (too many requests)

The notify step records the failed post and retries it on the next run. After 3 failed attempts
the run reports INFRA. If it repeats, the channel is overloaded: check that pull request
failures are not being sent (they go to `summary` only) and that the watch was seeded (7.6).

### 7.6 First-run flood

You skipped 1.7. The first watch run saw every existing advisory as new. Run the watch once
with "Seed the state" ticked; future runs only send new advisories.

### 7.7 `verdict` fails with "missing result"

A job did not upload its result files, often because it was cancelled or timed out. Re-run the
failed jobs. If the same check is always missing, the job's `harness-results-*` artefact upload
failed: check the job log.

### 7.8 PR-06 or PR-06-SEC INFRA "no_trx_files", or PR-06-SEC FAIL "no_security_tests_found"

INFRA "no_trx_files": the build failed, so no tests ran. Fix the build first (PR-01 tells you
why). Note: a vulnerable package (PR-01) does not stop the build or the security tests; only a
compile error or a failed locked restore does. The security tests job builds on its own, with
NuGet Audit off, so a red build job never hides the security tests.

FAIL "no_security_tests_found": no test project in the solution has a name that matches
`security_test_projects` in `harness/config/guard.yml` (default `*.SecurityTests` and
`*.ProductionExposureTests`). Rename your security test project or add its pattern there. This
is never a pass. See `harness/SECURITY-TESTS.md`.

### 7.9 PR-01 fails with NU1004 or "lock file out of date"

`CI=true` turns on locked restore. Run `dotnet restore --force-evaluate` locally, commit the
updated `packages.lock.json` files.

### 7.10 Scheduled workflows stopped running

In a public repo GitHub disables scheduled workflows after 60 days without activity. Actions >
the workflow > Enable. AW-HEARTBEAT and the UptimeRobot heartbeat tell you when this happens.

### 7.11 Entra rules never fire

No Entra P1/P2, or 2.3 was not done. Check `AuditLogs | take 1` returns a row.

### 7.12 Rule W-3 fires for every pipeline deploy

`pipelineCallerIds` does not match what the Activity Log records. Run the KQL in
`azure-monitoring/README.md` ("Pipeline identities") after one pipeline deploy and use that value.

---

## Appendix A. Checklist

Part 1, GitHub
- [ ] Folders copied, CODEOWNERS teams filled in, pytest passes
- [ ] Environment `harness-main` created, deployment branch `main` only
- [ ] Secrets set on `harness-main` (Teams, heartbeats, optional tokens)
- [ ] repo-baseline `plan` reviewed, `--apply` run, `verify` all ok
- [ ] Dependabot alerts and updates on; `dependabot.yml` merged; six update jobs ran
- [ ] Auto-merge left off in `updates.yml` (or, if chosen: "Allow auto-merge" on and in baseline.toml)
- [ ] Reader token expiry dates noted; GitHub App considered for the team
- [ ] Tier variables set to match what was bought
- [ ] Rollout dates set from the real backlog counts
- [ ] Harness pull request merged, `verdict` green on `main`
- [ ] `verdict` is the only required check
- [ ] advisory-watch seeded by hand
- [ ] Teams Workflows webhook created by the channel owner
- [ ] UptimeRobot heartbeats, production SMS monitor, exposure keyword monitors (optional)

Part 2, Azure
- [ ] Activity Log diagnostic setting on every app subscription
- [ ] Entra diagnostic setting (licence checked)
- [ ] `azure-monitoring/main.bicep` deployed; rules enabled; three action groups
- [ ] Teams Logic App green on a test
- [ ] Escalation enabled after part 3; 15-minute rule tested
- [ ] Basic-auth publishing off on every app and slot; PR-07-BASICAUTH green

Part 3, Log Analytics
- [ ] Workspace created
- [ ] `harness/azure/main.bicep` deployed; Workbook opens
- [ ] Team has read access
- [ ] Offline dashboard downloaded and opened once

Part 4, Connect
- [ ] Managed identity and one federated credential (environment `harness-main`)
- [ ] Monitoring Metrics Publisher on the DCR only
- [ ] Five Azure variables set
- [ ] `HarnessResults_CL` rows seen with the KQL in 4.5

Part 5, Fire drill
- [ ] Every plant blocked by its gate; `main` passes
- [ ] Nightly and watch run by hand
- [ ] Feed outage gives INFRA
- [ ] Expired suppression fails the verdict
- [ ] Teams card received
- [ ] SMS and voice confirmed by the people
- [ ] Escalation reached the backup; acknowledgement cancelled it
- [ ] Missed heartbeat alerted

## Appendix B. Every variable and secret

| Name | Kind | Scope | Required? | Used by | Value |
| --- | --- | --- | --- | --- | --- |
| `HARNESS_CODE_SECURITY` | Variable | Repo | Optional | pr-gate, codeql, nightly | `true` when Code Security is bought |
| `HARNESS_SECRET_PROTECTION` | Variable | Repo | Optional | pr-gate, nightly | `true` when Secret Protection is bought |
| `AZURE_CLIENT_ID` | Variable | Repo | For Azure | pr-gate notify, watch, nightly | Client id of `id-harness-github` |
| `AZURE_TENANT_ID` | Variable | Repo | For Azure | same | Tenant id |
| `AZURE_SUBSCRIPTION_ID` | Variable | Repo | For Azure | same | Subscription id |
| `AZURE_MONITOR_DCR_ENDPOINT` | Variable | Repo | For Azure | same | `dcrEndpoint` output |
| `AZURE_MONITOR_DCR_ID` | Variable | Repo | For Azure | same | `dcrImmutableId` output |
| `TEAMS_WEBHOOK_URL` | Secret | Environment `harness-main` | Recommended | pr-gate notify, watch, nightly | Teams Workflows URL |
| `HEARTBEAT_URL` | Secret | Environment `harness-main` | Optional | nightly | `https://heartbeat.uptimerobot.com/...` |
| `ADVISORY_WATCH_HEARTBEAT_URL` | Secret | Environment `harness-main` | Optional | watch | `https://heartbeat.uptimerobot.com/...` |
| `BASELINE_TOKEN` | Secret | Environment `harness-main` | Recommended | nightly GH-BASELINE; HX-VERSIONS reads its expiry | Fine-grained token, Administration: Read |
| `ESTATE_READER_TOKEN` | Secret | Environment `harness-main` | Recommended | nightly EST-07; HX-VERSIONS reads its expiry | Fine-grained token, Dependabot, code and secret scanning alerts: Read |
| `GITHUB_TOKEN` | Automatic | Job | Always | all | Set by GitHub; read-only per job |

Azure deployment parameters (not GitHub settings): see `azure-monitoring/main.parameters.example.json`
and `harness/azure/main.parameters.json`. The Teams webhook URL for Azure is passed on the command
line (2.4), never stored in a file.
