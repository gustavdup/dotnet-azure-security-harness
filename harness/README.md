# Security harness: operator guide

This folder and `.github/` hold the GitHub side of the security harness. `azure-monitoring/`
(at the repo root of the staging folder, not copied into the app repo) holds the Azure side.
Setting it all up step by step is in `SETUP-GUIDE.md`. This page is for running it day to day.

## 1. What runs when

| Workflow | When | What it checks | Blocks merges? |
| --- | --- | --- | --- |
| `pr-gate` | Every pull request to `main`, every push to `main` | Secrets (Gitleaks, key files), Semgrep CE and the ABP guard, build with NuGet Audit and the security analysers, xUnit unit tests (PR-06), security tests T01 to T04 and yours in their own job (PR-06-SEC), Checkov and the basic-auth guard on `infra/`, SDK currency, workflow hardening. Dependency review in Tier 1. | Yes, through the single required check `verdict` |
| `codeql` | Pull requests, pushes to `main`, Mondays 03:41 SAST | CodeQL for C#, `build-mode: none`. Only when `HARNESS_CODE_SECURITY` is `true`. | Through the code scanning rule in the ruleset (Tier 1) |
| `advisory-watch` | **Every 4 hours: cron `17 */4 * * *`** (00:17, 04:17, 08:17, 12:17, 16:17 and 20:17 UTC; add 2 hours for SAST), and by hand | New advisories in CISA KEV, Fortinet PSIRT, MSRC, .NET, ASP.NET Boilerplate and the GitHub Advisory Database that match `harness/tools/advisory-watch/stack-manifest.yml` | No |
| `nightly-estate` | 00:00 UTC (02:00 SAST), and by hand | KEV full sweep (EST-01), .NET currency (EST-02), dependency rescan of `main` (EST-06), Dependabot and GHAS alerts (EST-07), repo settings drift (GH-BASELINE), the watch heartbeat (AW-HEARTBEAT). Optional: FortiGate diff (EST-04), deployed runtime and hash (EST-05). | No |
| `azure-monitoring/` alert rules | Every 5 minutes, in Azure | Privileged roles, credentials on apps, app changes outside the pipeline, diagnostic settings, users and guests, role assignments, Key Vault access | No; they page or post to Teams |

The watch cadence is one value: the cron line in `.github/workflows/advisory-watch.yml`. If you
change it, change `max_hours_since_success` in `harness/config/estate.yml` and the UptimeRobot
heartbeat interval to match. Today the heartbeat limit is 10 hours: two missed runs plus slack.

The watch covers the outside world (new advisories). The nightly covers your own estate (what you
run, how it is configured). They stay separate so that a slow or broken feed never delays the
estate checks, and the other way round.

NVD asks clients not to poll more often than every 2 hours. At every 4 hours the watch respects
that without any extra throttling.

Identity and Azure control-plane changes are not checked by GitHub. They are alerted in Azure,
within minutes, by `azure-monitoring/`. GitHub holds no identity that can read the directory.

## 2. Reading the verdict

Start with the pull request's checks list. Each scan job applies the verdict's rules to its own
checks (`harnesslib job-status`), so the job that found the problem is red:

| Job | Checks |
| --- | --- |
| Secrets (Gitleaks, key files) | PR-04, PR-04-KEYS |
| Semgrep CE and ABP guard | PR-02, PR-05 |
| Build, NuGet Audit, analysers and tests | PR-01, PR-01-CA, PR-01-MED, PR-06 (unit tests) |
| Security tests (T01-T04 and yours) | PR-06-SEC |
| Checkov and Bicep guard (infra/) | PR-07, PR-07-BASICAUTH |
| SDK currency and workflow hardening | PR-09, WF-01 |
| Dependency review (Code Security) | PR-03 (Tier 1 only) |

A job is red when one of its checks would block, or could not finish (INFRA). It stays green
with a warning when the check's gate is still in warn mode. Findings show as annotations with the
file and line where the tool gives them. Findings at the same file and line share one annotation.
GitHub shows at most 10 errors and 10 warnings per step (the harness caps a job at 50), so the job
summary and the verdict summary hold the full list. Annotations name the rule, the file
and the test. They never quote the matched code or a test's assertion message.

Only `verdict` is required. It reads the result files, not the job colours, so it also fails on a
missing result, a skipped test or a crashed job.

Then open the run's **Summary** tab. The `verdict` job writes one table, followed by the findings
of every check that did not pass (for example each failed security test under PR-06-SEC):

| Result | Meaning | What to do |
| --- | --- | --- |
| **PASS** | The check ran and found nothing it blocks on. | Nothing. |
| **BLOCK** (bold FAIL) | The check found something, and its gate is in blocking mode. | Fix it, or add a suppression (section 3). The response card for the check is in section 7. |
| WARN | The check found something, but its gate is still in warn mode. The table shows the date it starts blocking. | Fix it before that date. |
| **INFRA** | The check could not finish: a tool crashed, a feed was down, a token lacked permission. It is never treated as a pass. | Re-run the job. If it repeats, see `SETUP-GUIDE.md` section 7. |
| NOT_CONFIGURED | An optional estate module is switched off. It is left out of the overall status and listed by name. | Nothing, unless you meant to switch it on. |

The pull request's own copy of `harness/config/` and `.github/` decides how it is checked. So a
pull request could, in principle, loosen a gate (for example push a rollout date into the
future) and pass its own verdict. The backstop is the ruleset's **required code-owner review**
(applied by repo-baseline): any change to those paths needs the owners' approval. Reviewers:
read harness changes as carefully as code changes.

Rules the verdict always applies:

- A check that did not report at all fails the verdict.
- A check that reports PASS with no tests run, or with skipped tests, fails the verdict.
- PR-06-SEC fails when no test project matches the security test patterns (`no_security_tests_found`).
- An expired suppression or baseline fails the verdict (row `HX-POLICY`).
- The PR gate exit codes: 0 pass, 1 blocking failure, 2 INFRA, 3 configuration error.

Every run also uploads a **run archive** artefact named
`harness-run-<workflow>-<run id>-<attempt>`. It holds the raw result files, the findings files
(file, line and rule per finding; display only, they never decide), the verdict as JSON, the
report, and, for the nightly and the watch, the alert payloads, the delivery records and
`dashboard/dashboard.html`.

## 3. Adding a suppression

Use this when a finding cannot be fixed yet. Secrets (PR-04) can never be suppressed: rotate them.

1. Open `harness/config/suppressions.yml`.
2. Add an entry:

   ```yaml
   - id: EX-2026-005              # next free number
     check: PR-01                 # the check id from the verdict table
     finding: GHSA-xxxx-xxxx-xxxx # the advisory, rule id or fingerprint
     nuget_advisory_url: https://github.com/advisories/GHSA-xxxx-xxxx-xxxx   # PR-01 only
     severity: high
     reason: Why it cannot be fixed now.
     compensating_control: What reduces the risk meanwhile.
     owner: "[Dev lead]"
     approved_by: "[Security owner]"   # must not be the owner
     created: 2026-12-14
     expires: 2027-01-13               # at most 7 days for critical, 30 days for high
   ```

3. Open a pull request. CODEOWNERS asks the security owner to review it.
4. The gate reads the file on every run. For NuGet advisories it also writes the
   `NuGetAuditSuppress` items, so the suppression ends by itself on the expiry date.
5. Fourteen days before expiry the entry appears under "Suppressions expiring soon" in the
   summary, the dashboard and the Workbook. On the expiry date the verdict fails.

## 4. Tier switches

Two repository variables (Settings > Secrets and variables > Actions > Variables):

| Variable | `true` means | What changes |
| --- | --- | --- |
| `HARNESS_CODE_SECURITY` | GitHub Code Security is bought for this repo | `codeql.yml` runs; the `dependency-review` job runs on pull requests (PR-03); the nightly reads code scanning alerts; repo-baseline verifies the Tier 1 settings |
| `HARNESS_SECRET_PROTECTION` | GitHub Secret Protection is bought | The nightly reads secret scanning alerts; repo-baseline verifies push protection |

Unset or anything other than `true` means off. Gitleaks and Semgrep CE run in both tiers.

## 5. Rollout dates

`harness/config/rollout.yml` sets each gate's mode:

- `block`: a finding blocks.
- `block-new`: a new finding blocks; findings in the dated baseline warn until
  `backlog_blocks_from`, then block too.
- `warn-until:YYYY-MM-DD`: warns before the date, blocks from 00:00 SAST on the date.

The flip is automatic: nobody needs to change anything on the day. The summary, the dashboard and
the Workbook show every gate still in warn mode with the days left.

To move a date, open a pull request that changes `rollout.yml`. CODEOWNERS asks the dev lead and
the security owner. Allow one extension per gate.

Current dates (set 14 Dec 2026; suggestions until the backlog is sized on the real repo):

| Gate | Mode | Blocks from |
| --- | --- | --- |
| PR-07-BASICAUTH | warn | 28 Dec 2026 |
| PR-05 backlog | block-new | 28 Dec 2026 |
| PR-01-CA, PR-01-MED | warn | 11 Jan 2027 |
| PR-02, PR-07 backlog | block-new | 11 Jan 2027 |
| Everything else | block | now |

## 6. Alert owners and routes

The single list is `harness/config/alert-routes.yml`. This table is a copy for reading; the
file wins if they differ.

### Wake-up list (ag-harness-page: SMS and voice, any hour)

**Acknowledge within 15 minutes or it escalates to the backup.** Acknowledge in the Azure portal
(Monitor > Alerts > the alert > Change state > Acknowledged) or in the Azure mobile app. This
only works when the escalation Logic App is deployed. **Without Azure there is no SMS, no voice
and no escalation:** a page is a Teams post marked `[PAGE]`, and someone must be watching Teams.

| Id | What | Source | Owner | First step |
| --- | --- | --- | --- | --- |
| W-1 | Privileged directory role added | azure-monitoring rule `harness-w1-priv-role-added` | [Entra admin] | Ask the actor in the audit log to confirm now. Unconfirmed: remove the role, revoke sessions, treat as an incident. |
| W-2 | Credential, secret or certificate added to a service principal or app | `harness-w2-sp-credential-added` | [Entra admin] | Confirm with the app owner. Unconfirmed: delete the credential, review sign-ins for that principal. |
| W-3 | App Service or Function deploy or config change by a non-pipeline identity | `harness-w3-app-change-outside-pipeline` | [Dev lead] | Record the deployment details before changing anything, redeploy the approved package, rotate the app's credentials. |
| W-4 | Diagnostic settings or monitoring changed or deleted | `harness-w4-diagnostic-settings-changed` | [Security owner] | Restore from Bicep, then find who changed it. Treat as an incident until explained. |
| W-5 | Production down for 5 minutes or more | UptimeRobot SMS, or the App Insights availability test | [On call] | Check the last deployment. Roll back if it is recent. |
| W-6 | KEV match on an internet-facing component | advisory-watch and EST-01, through the notify step (route `page`) | [Network owner] for Fortinet, else [Security owner] | Read the KEV entry, record affected or not, mitigate by the KEV due date; for FortiOS apply the vendor workaround now. |

### Not wake-up (Teams and e-mail, working hours)

| Id | What | Owner | First step |
| --- | --- | --- | --- |
| N-1 | PR gate failure, including a secret in a PR | PR author; [Security owner] for secrets | A secret found in CI is leaked: rotate it the same day, then remove it. |
| N-2 | Nightly FAIL or INFRA | Check owner (`checks.yml`) | Read the check's response card (section 7). |
| N-3 | Exposure URL finding (Swagger, Hangfire) | [Dev lead] | Turn the feature off in app settings, then find the change that enabled it. |
| N-4 | New user or guest invite | [Entra admin] | Confirm with the inviter the same working day. |
| N-5 | Role assignment at resource group scope | [Entra admin] | Confirm with the actor; remove if not approved. |
| N-6 | Key Vault access policy or RBAC change (Sev 1, daytime) | [Security owner] | Confirm with the actor the same day; revert if not approved. |
| N-7 | Advisory match that is not in KEV | [Security owner]; [Network owner] for Fortinet | Read the advisory. Record affected or not affected. |
| N-8 | Role assignment at subscription scope, new app registration or consent grant | [Entra admin] | Confirm with the actor the same working day. |

### How the GitHub side routes

The notify step (`harnesslib notify`) sends each alert to one route:

- `page`: only for `advisory-watch` and `EST-01`, only for KEV sources, only with `page=true`.
  Teams post marked `[PAGE]` plus a `HarnessResults_CL` row; the Azure rule `harness-w6-kev-page`
  turns that row into an SMS and voice page through `ag-harness-page` (with escalation).
- `teams`: Teams post plus a `HarnessResults_CL` row.
- `summary`: job summary, run archive and `HarnessResults_CL` only.

Pull request failures go to `summary` only: the author sees the red check. A failure on `main`
goes to Teams, because deploys are held.

Alert state: an alert is **Open** when it is first sent. It becomes **Resolved** automatically, with
a `[RESOLVED]` Teams post, when the same check passes again. An open alert is not sent again on
every run. **Acknowledged** is set by a person (in Azure today; a GitHub-side acknowledgement is a
later item).

Delivery records: every send attempt (Teams, Azure Monitor, heartbeat, escalation) is recorded
with the dedup key, channel, time, outcome (HTTP status or error) and retry count, in
`deliveries.jsonl` in the run archive and as `RecordType=delivery` rows in `HarnessResults_CL`.
A failed Teams post is retried on the next run. After 3 attempts it is a final failure, and the
run reports INFRA.

### Exposure monitoring (Swagger and Hangfire)

Teams only, never a page.

- **Before deploy:** test T04 (`test/HarnessSample.ProductionExposureTests`, check PR-06-SEC) fails the PR gate
  if Swagger or Hangfire would be served in Production.
- **After deploy, UptimeRobot:** add a **Keyword** monitor per production URL
  (`https://<prod>/swagger/index.html`, `https://<prod>/hangfire`), keyword `swagger-ui` and
  `Hangfire Dashboard`, alert type **"keyword exists"**. Send its alerts to the Teams channel
  only.
- **After deploy, Azure alternative:** `azure-monitoring/main.bicep` parameter `exposureUrls`
  creates App Insights standard tests that expect 404 (Swagger) or 401 (Hangfire) and fail if
  the page text appears. They route to `ag-harness-notify`.

## 7. Response cards

Each check in `harness/config/checks.yml` names a card.

**secret-found** (PR-04, PR-04-KEYS, EST-07 secret alerts). Treat the secret as leaked, even in a
PR that was never merged. Rotate it at the source the same day. Then remove it from the code
and move it to Key Vault or a GitHub secret. Rewriting history does not undo a leak.

**vulnerable-dependency** (PR-01, PR-01-MED, PR-03, EST-06). Upgrade the package to the fixed
version in the advisory, regenerate `packages.lock.json` (`dotnet restore --force-evaluate`), and
push. If no fix exists, add a suppression with a compensating control.

**code-finding** (PR-01-CA, PR-02, PR-05). Read the rule message. For PR-05 (ABP guard), add
`[AbpAuthorize(...)]` to the method or class. If the method must be anonymous, add it to
`test/HarnessSample.SecurityTests/Security/anonymous-allowlist.txt` with a reason; T01 then
agrees. T01 is the authority; the Semgrep rule is the early warning.

**test-failure** (PR-06, PR-06-SEC). PR-06 is the unit tests. PR-06-SEC is the security tests,
in their own job "Security tests (T01-T04 and yours)". A security test failing is a real finding,
not a flaky test: T01 (anonymous endpoints), T02 (tenant filter), T03 (ABP defaults), T04
(production exposure). Skipped tests also fail: skip is not pass. To add a security test, put it
in any test project whose name ends in `.SecurityTests`, or add your pattern to
`security_test_projects` in `harness/config/guard.yml`. If no project matches, PR-06-SEC fails
with `no_security_tests_found`. See `harness/SECURITY-TESTS.md`.

**iac-finding** (PR-07, PR-07-BASICAUTH). Fix the Bicep in `infra/`. For PR-07-BASICAUTH add
the two `basicPublishingCredentialsPolicies` children (`azure-monitoring/snippets/disable-basic-auth.bicep`).

**runtime-behind** (PR-09, EST-02). Raise `global.json` to the newest SDK in the same feature
band that includes the latest security release, or move off an out-of-support channel. PR-09
blocks only when the pull request changes `global.json`; otherwise it warns.

**gate-drift** (WF-01, GH-BASELINE). Someone weakened a workflow or a repo setting. WF-01: fix
the workflow (permissions, SHA pins, `persist-credentials: false`, timeouts, no secrets on PR
jobs). GH-BASELINE: run `repo-baseline plan`, review, then `--apply`.

**advisory-match** (advisory-watch, EST-01). See W-6 or N-7 above.

**watch-missed** (AW-HEARTBEAT). The watch has not completed in 10 hours. Open the Actions tab,
check whether `advisory-watch` was disabled (in a public repo, GitHub disables scheduled
workflows after 60 days without repo activity) or failed, and run it by hand.

**fortigate-change** (EST-04, optional). A watched FortiGate section changed without an approved
change file. Confirm with the network owner; revert if not approved.

**unknown-deployment** (EST-05, optional). The deployed runtime or package hash does not match
the last approved deployment. Treat like W-3.

## 8. Dashboards

- **With Azure:** the Workbook "Security harness" (deployed by `harness/azure/main.bicep`) shows
  `HarnessResults_CL` and the Azure alert tables together. See `SETUP-GUIDE.md` section 3.
- **Without Azure:** each nightly and watch run uploads `dashboard/dashboard.html` inside its run
  archive. The job summary links the artefact. Download it and open it in a browser: it is one
  self-contained file with no external requests, built from the run's results plus 30 days of
  history kept in the Actions cache.
- **Never** publish it with GitHub Pages: on the Team plan a Pages site from a private repo is
  public.

## 9. Files

| Path | What |
| --- | --- |
| `harness/config/checks.yml` | Which checks each workflow must report, owners, response cards |
| `harness/config/rollout.yml` | Gate modes and dates |
| `harness/config/suppressions.yml` | Time-limited exceptions |
| `harness/config/alert-routes.yml` | Wake-up and not wake-up lists, GitHub routes |
| `harness/config/estate.yml` | Nightly settings and optional modules |
| `harness/config/guard.yml` | Solution, security test project patterns (PR-06-SEC), T01 allowlist path, key file types |
| `harness/config/gitleaks.toml`, `semgrep/`, `checkov/` | Custom scanner rules |
| `harness/config/baselines/` | Dated backlog baselines (Checkov, Semgrep) |
| `harness/harnesslib/` | Result contract, aggregator, per-job status, parsers, notify, report |
| `harness/SECURITY-TESTS.md` | The security tests T01 to T04, and how to add your own |
| `harness/report/build_dashboard.py` | Offline dashboard |
| `harness/azure/` | Table, DCR, Workbook and harness alert rules (Bicep) |
| `harness/tools/` | Vendored `advisory-watch` and `repo-baseline` |
| `harness/validate/run-local.sh` | Run the PR gate locally with Docker |
| `harness/tests/` | Unit tests (`pytest`) |

Run the unit tests locally:

```sh
python3.12 -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r harness/requirements.txt -r harness/requirements-dev.txt
cd harness && python -m pytest -q
```
