# Security harness: setup guide

For a .NET developer who is not a security specialist. Follow the parts in order. Each step says
**where** you do it, **who** can do it, **what** to type or set, and **how to check** it worked.

Anything marked **VERIFY** has not been proven end to end. It was built and checked locally
(lint, unit tests, scanners on copies of the sample app), but not run against a real GitHub
repository, Azure tenant, Teams channel or phone. Run the fire drill in part 5 to prove it.

Examples use the harness repository `OWNER/dotnet-security-harness` and a product repository
`OWNER/APP`. Replace them with yours.

---

## 0. Before you start

### 0.1 What you get

- **Part 1 (GitHub only)** gives you the full PR gate, the advisory watch every 4 hours, the
  nightly estate check, Teams posts, job summaries, run archives and an offline HTML dashboard.
  This works with no Azure at all.
- **Part 2 (Azure)** adds near-real-time alerts on Entra and Azure changes, SMS and voice paging,
  escalation to a backup person, the Grafana dashboard in the Azure portal, and the link that sends GitHub
  results to it (so KEV pages from GitHub reach SMS). One script (`harness/azure/setup.sh`) does it
  all, or you follow the same steps by hand.
- **Part 3** is the dashboard: Azure Monitor dashboards with Grafana (free, built into the portal),
  team access, and the offline HTML version.

Without Azure: no SMS, no voice, no escalation, no Entra or RBAC alerts. A GitHub page is a Teams
post marked `[PAGE]`, and someone has to be watching Teams.

What the checks protect against (details per check: [CHECKS.md](CHECKS.md)):

<!-- generated:check-table from harness/config/checks.yml by `python -m harnesslib.checktable`; do not edit by hand -->
| Check | Protects against | When | <sub>Tool and id</sub> |
| --- | --- | --- | --- |
| **Secrets** | | | |
| Secrets in code | Passwords, keys and tokens committed to the repository | Pull requests | <sub>Gitleaks, `PR-04`</sub> |
| Private key files | Certificate and private key files (.pfx, .p12, .key and similar) committed to the repository | Pull requests | <sub>Harness file check, `PR-04-KEYS`</sub> |
| **Dependencies** | | | |
| Vulnerable packages (High, Critical) | Shipping a NuGet package with a known High or Critical vulnerability | Pull requests | <sub>NuGet Audit, `PR-01`</sub> |
| Vulnerable packages (Moderate) | Shipping a NuGet package with a known Moderate vulnerability | Pull requests | <sub>NuGet Audit, `PR-01-MED`</sub> |
| New dependencies review | A pull request adding a dependency with a known vulnerability | Pull requests (needs GitHub Code Security) | <sub>GitHub dependency review, `PR-03`</sub> |
| Known exploited vulnerabilities | Running software with a vulnerability attackers are exploiting now (CISA KEV) | Nightly | <sub>CISA KEV, `EST-01`</sub> |
| .NET runtime and SDK version | Running or building on a .NET version that no longer gets security fixes | Nightly | <sub>.NET release feed, `EST-02`</sub> |
| Vulnerable packages on main | New advisories for packages already merged to main | Nightly | <sub>NuGet Audit, `EST-06`</sub> |
| Open GitHub security alerts | Dependabot, secret scanning and code scanning alerts left open past their due date | Nightly | <sub>GitHub security alerts, `EST-07`</sub> |
| New advisories for our stack | A new advisory for software we run going unnoticed for days | Every 4 hours (optional) | <sub>Advisory feeds, `advisory-watch`</sub> |
| Known exploited vulnerabilities (shared services) | A shared cloud or network service (Entra ID, FortiGate, App Service) with a vulnerability attackers are exploiting now | Nightly, harness repo | <sub>CISA KEV, `EST-01-ESTATE`</sub> |
| New advisories for our shared services | A new advisory for a shared cloud or network service going unnoticed for days | Every 4 hours, harness repo (optional) | <sub>Advisory feeds, `estate-watch`</sub> |
| **Code** | | | |
| Build and .NET security analysers | Code that does not build, and unsafe code the .NET security analysers find | Pull requests | <sub>.NET analysers, `PR-01-CA`</sub> |
| Code security scan (community rules) | Injection, unsafe APIs and hard-coded secrets in C# code | Pull requests | <sub>Semgrep, `PR-02`</sub> |
| Code security scan (harness rules) | High-confidence unsafe patterns such as raw SQL built from strings in EF Core | Pull requests | <sub>Semgrep, `PR-02-HX`</sub> |
| ABP framework rules | ABP application services that anyone can call without an authorization check | Pull requests | <sub>Semgrep, `PR-05`</sub> |
| **Tests** | | | |
| Unit tests | Merging code that breaks the unit tests | Pull requests (optional) | <sub>xUnit, `PR-06`</sub> |
| Security tests | Endpoints open without login, data leaking between tenants, template secrets in config and unsafe production settings | Pull requests | <sub>xUnit, `PR-06-SEC`</sub> |
| **Infrastructure** | | | |
| Azure infrastructure settings | Insecure Azure settings in the Bicep files, such as open network access or missing encryption | Pull requests (optional) | <sub>Checkov, `PR-07`</sub> |
| Basic-auth publishing on web apps | Web apps that accept deployments with a username and password | Pull requests (optional) | <sub>Bicep guard, `PR-07-BASICAUTH`</sub> |
| Firewall configuration changes | Unreviewed changes to the FortiGate configuration | Nightly, harness repo (Azure) (optional) | <sub>FortiGate config diff, `EST-04`</sub> |
| Deployed app runtime and package | A deployed app that differs from what the pipeline built | Nightly, harness repo (Azure) (optional) | <sub>Azure App Service, `EST-05`</sub> |
| Sign-in and Azure activity logs arriving | The Entra and Azure activity alerts going quiet because a log export was deleted, redirected or stopped | Nightly, harness repo (Azure) (optional) | <sub>Azure Monitor diagnostic settings, `EST-08`</sub> |
| **Pipeline and exceptions** | | | |
| .NET SDK version | Building with a .NET SDK that no longer gets security fixes | Pull requests | <sub>global.json check, `PR-09`</sub> |
| Security gate wiring | A workflow change that weakens or skips the security gate | Pull requests | <sub>Workflow check, `WF-01`</sub> |
| Workflow hygiene | Unpinned actions, broad token permissions and other risky workflow settings | Pull requests | <sub>Workflow check, `WF-02`</sub> |
| Switched-off or ignored scanners | Scanner ignore files and NuGet Audit settings that hide findings | Pull requests | <sub>Suppression audit, `HX-SUPPRESS`</sub> |
| Repository settings | Branch rules, required checks and security settings drifting from the baseline | Nightly | <sub>repo-baseline, `GH-BASELINE`</sub> |
| Who can access the repos | A new admin, deploy key, webhook, app or self-hosted runner going unnoticed | Nightly | <sub>GitHub access inventory, `GH-ACCESS`</sub> |
| Merges went through the real security gate | A merge let through by a fake Final verdict check, [skip ci], or a cancelled or deleted gate run | Nightly | <sub>GitHub Actions runs, `GH-GATEPROOF`</sub> |
| Who can access the organisation | A new organisation owner, a wider base permission, two-factor switched off or a new organisation-wide app going unnoticed | Nightly, harness repo (optional) | <sub>GitHub organisation inventory, `GH-ORG`</sub> |
| Harness self-test | A harness change that breaks the harness's own tests | Pull requests (harness repo only) | <sub>pytest, `HX-SELFTEST`</sub> |
| Workflow file errors | Broken workflow and caller template files in the harness | Pull requests (harness repo only) | <sub>actionlint, `HX-ACTIONLINT`</sub> |
| Advisory watch is running | New advisories going unnoticed because the advisory watch stopped | Nightly | <sub>Heartbeat, `AW-HEARTBEAT`</sub> |
| Tool versions and updates | Scanners and actions falling behind, and dependency updates not running | Nightly | <sub>Versions check, `HX-VERSIONS`</sub> |
| Shared services all watched | A shared service a product repo depends on that no advisory watch covers | Nightly, harness repo | <sub>Stack manifests, `EST-09`</sub> |
| Harness releases are genuine | A harness release tag that points at an unreviewed commit or an image the release workflow did not build | Nightly, harness repo | <sub>releasecheck verify, `HX-RELEASE`</sub> |
| Estate advisory watch is running | New advisories for the shared services going unnoticed because the estate watch stopped | Nightly, harness repo | <sub>Heartbeat, `AW-HEARTBEAT-ESTATE`</sub> |
<!-- end generated:check-table -->

### 0.2 People and roles

| Role | Needed for | Typical person |
| --- | --- | --- |
| GitHub repo **admin** | Part 1 (variables, secrets, environment, rulesets) | Dev lead |
| GitHub **organisation owner** | Buying Code Security or Secret Protection; org-level tokens policy | Owner |
| Teams channel **owner** | Creating the Workflows webhook | Whoever owns the alert channel |
| Azure **Owner** on the subscription (or Contributor plus User Access Administrator) | Part 2: resource group, Activity Log export, role assignments (2.1 lists them per stage) | Azure admin |
| Entra **Global Administrator** or **Security Administrator** | Entra diagnostic setting (2.5) | Entra admin |

### 0.3 Licences and plans

| Item | Needed for | Notes |
| --- | --- | --- |
| GitHub **Team** plan (or higher) | Rulesets and environments on a private repo | Public repos get them on Free |
| GitHub **Code Security** (optional) | CodeQL and dependency review (`HARNESS_CODE_SECURITY`) | Per active committer |
| GitHub **Secret Protection** (optional) | Push protection, secret scanning alerts (`HARNESS_SECRET_PROTECTION`) | Per active committer. Gitleaks runs either way. |
| Entra ID (Free is enough) | Exporting Entra audit logs (W-1, W-2, N-4, N-8) | AuditLogs export works on Entra ID Free (tested). SignInLogs need P1 or P2; the rules do not use them. |
| Azure subscription | Part 2 | Pay as you go is fine. About USD 6 a month at 15-minute alert rules, USD 16 at 5 minutes, plus ingestion (2.1). |
| UptimeRobot (optional) | Heartbeats, production-down SMS, exposure keyword monitors | Heartbeat monitors need a paid plan (VERIFY) |

### 0.4 Tools on your machine

- `git`, `gh` (GitHub CLI, signed in as a repo admin)
- Python 3.12
- Docker (for the local run and for Bicep builds)
- Azure CLI 2.60 or later, with the Bicep CLI at the version in `harness/versions.yml`:
  `az bicep install --version v0.49.2` (Part 2; every deploy needs it). The nightly check HX-VERSIONS tells you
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

A product repo does not copy the harness code. It keeps six short caller workflows, a settings
folder `.harness/` and its own security tests; the harness runs from a released, versioned image
(`harness/README.md#central-harness`). The examples below use release `v3.3.1`, the harness repo
`OWNER/dotnet-security-harness` and the product repo `OWNER/APP`, cloned side by side. Replace
them with yours.

### 1.1 Copy the callers and settings in

(Harness repo owner, once, after the 3.3.1 merge: check that "Mirror scanner images to ghcr.io" ran
green on `main` (the merge starts it; if it did not run, Actions, Run workflow). The five
`scanners/<tool>` packages are public while the harness repo is public. When it goes private, give
each product repo read access to them under "Manage Actions access", as for the harness image. See
`harness/README.md#scanner-mirror`.)

**Where:** your machine. **Who:** any developer, reviewed by the dev lead.

1. Clone the harness at the release tag, and the app repo on a new branch:
   ```sh
   gh release view v3.3.1 -R OWNER/dotnet-security-harness     # the release notes carry the image digest
   git -c advice.detachedHead=false clone --branch v3.3.1 https://github.com/OWNER/dotnet-security-harness
   git clone https://github.com/OWNER/APP && git -C APP switch -c harness/setup
   SHA=$(git -C dotnet-security-harness rev-parse HEAD)         # the release commit to pin
   ```
   Pin the release's commit SHA, never a branch or a tag name: WF-01 fails a call to a branch, a
   tag or any other source, and a harness commit without a pinned image refuses to run.
   The release tags are annotated, so some Git versions print `warning: refs/tags/v3.3.1 ... is
   not a commit!` or a "detached HEAD" note while cloning. Both are harmless: the clone is at the
   release commit, and `rev-parse HEAD` above prints that commit's SHA.
2. Copy the caller workflows into `.github/workflows/` and pin them. Replace `OWNER` with the
   harness owner, `CHANGE-ME-40-char-commit-sha` with `$SHA`, and `vX.Y.Z` with the tag:
   ```sh
   HARNESS_OWNER=OWNER                                          # the owner of the harness repo
   T=dotnet-security-harness/harness/templates
   mkdir -p APP/.github/workflows
   for f in "$T"/caller/*.yml; do
     sed -e "s|OWNER/dotnet-security-harness|$HARNESS_OWNER/dotnet-security-harness|" \
         -e "s|CHANGE-ME-40-char-commit-sha|$SHA|" -e "s|# vX.Y.Z|# v3.3.1|" \
         "$f" > "APP/.github/workflows/$(basename "$f")"
   done
   ```
   Each `uses:` line now reads `OWNER/dotnet-security-harness/.github/workflows/<name>.yml@<40-char sha> # v3.3.1`.
   Keep each caller's `packages: read` grant: the jobs pull the harness image with it.
   Keep the comment: Dependabot bumps the SHA and the comment together. Keep the caller's
   `verdict` job in `pr-gate.yml` as it is (it reports the required "Final verdict"): WF-01
   requires exactly one such job, shaped like the template's.
   The callers trigger on `main` (`branches: [main]  # your default branch ...` in `pr-gate.yml`,
   `codeql.yml` and `dependabot-auto-merge.yml`). If the repo's default branch is not `main`,
   those lines must name it, or the gate never runs and nothing turns red. `repo-baseline init`
   (1.3) reads the default branch from GitHub and rewrites the marked lines; to do it by hand:
   `gh repo view OWNER/APP --json defaultBranchRef -q .defaultBranchRef.name`. The nightly's
   HX-VERSIONS warns when a caller leaves the default branch out.
3. Copy the settings folder and the Dependabot file:
   ```sh
   cp -R "$T/settings" APP/.harness
   cp "$T/dependabot/dependabot.yml" APP/.github/dependabot.yml
   ```
   Do not copy `harness/config/checks.yml` or `fix-hints.yml`: they come with the release, and a
   copy in `.harness/` is ignored.
4. Edit `.harness/app.yml`. (On a pull request the gate reads these scope keys from the base commit,
   so a first install reads the pull request's own file, but a later change applies from the next
   pull request; see `harness/README.md`, "What the gate scans comes from the base commit".) If the solution, `global.json` and `infra/` are at the repo root, the
   defaults fit. Otherwise set `root` (and any other path) to the right folder, and the NuGet
   folder (`directory` in `.github/dependabot.yml`, `directories` in `.harness/updates.yml`) to
   the same folder. The solution may be a `.sln` or a `.slnx`; with more than one in `root`, set
   `solution`. The .NET SDK is the one your `global.json` pins.
   If the app has methods that are anonymous on purpose (health checks, a login page), set
   `anonymous_allowlist_file` to the allowlist file of your security tests (the one the login test, UnauthenticatedRejectionTests, reads;
   format `Namespace.Class.Method # reason`, one per line). Each line also needs an active PR-05
   suppression for the same method in `.harness/suppressions.yml` (`check: PR-05`,
   `finding: Namespace.Class.Method`, owner, a different approver, reason, expiry up to 365 days),
   or HX-SUPPRESS blocks the first pull request. The ABP-04 guard (PR-05) then accepts those
   methods. Leave it commented out when there are none.
   `.harness/stack-manifest.yml` lists what the advisory watch and EST-01 follow (1.7). It is
   required: without it HX-POLICY blocks every pull request. Fill it in now, keeping each
   component's `kev_canary` and `match.kev_product_patterns` from the template (EST-01 is ERROR
   `kev_canary_missing` when no component has a `kev_canary`; an unknown key is a configuration
   error). Two optional keys per component (3.3.1): `managed_by: vendor` marks a service the vendor
   runs and patches (Entra ID, the App Service platform, Azure SQL, Key Vault): its advisories are
   listed as informational, with no due date and no alert, unless the advisory is in CISA KEV (it
   pages as before) or MSRC says customer action is required. `scope: estate` marks a shared cloud
   or network component: one repo, the estate owner (`estate_owner_repo` in the harness's advisory
   watch `config.yml`; empty means the harness repo), tracks its advisories for the whole estate,
   and every other repo alerts only its KEV matches. Leave both out for the app's own code (.NET
   runtime, ABP): the defaults are `team` and `repo`. 3.3.0 refuses both keys, so add them in the
   same pull request that moves the callers to 3.3.1.
5. Commit on the branch. Do not merge yet: finish 1.2 to 1.6 first, then open the pull request (1.9).

**Check:** `.github/workflows/` holds `pr-gate.yml`, `nightly-estate.yml`, `advisory-watch.yml`,
`codeql.yml`, `dependabot-auto-merge.yml` and `full-scan.yml`, each with the 40-character SHA and `# v3.3.1`;
`grep -rn CHANGE-ME .github/workflows` finds nothing. `.harness/` holds the settings files.

**No infrastructure code (no `infra/` folder).** Set `infra_dir: none` in `.harness/app.yml`.
PR-07 (Checkov) and PR-07-BASICAUTH then show as NOT_CONFIGURED with that reason, and the
verdict does not count them. With `none` and a `.bicep` file anywhere in the repo, both checks
fail instead (`infra_none_but_bicep_present`): set `infra_dir` to the folder that holds the Bicep.

**No unit test project.** PR-06 runs every test project in the solution that is not a security
test project. With none, PR-06 shows as NOT_CONFIGURED with the reason `no_unit_test_projects`,
listed under "Not running in this repo", and the verdict does not count it. To make a missing
unit test project fail the gate instead, set `require_unit_tests: true` in `.harness/app.yml`:
PR-06 then fails with `no_unit_tests_found` ("the solution has no other test projects"). Adding a
small xUnit project to the solution is the better fix either way.

**Security tests.** Security tests (the examples and yours) run in their own job, "Security tests
(access, tenants, secrets)", as check PR-06-SEC. A test project counts when its name ends in
`.SecurityTests` (or `.ProductionExposureTests`), or matches a pattern you add to
`security_test_projects` in `.harness/app.yml`. With none, PR-06-SEC fails with
`no_security_tests_found`. The four example tests in the harness repo (`examples/security-tests/`)
were written for the first sample app: use them as models and write your own before you rely on
that job (see `harness/github/pr-gate/PR-06-SEC-security-tests/README.md` in the harness repo).

**Default branch not `main`.** The templates assume `main`. With another default branch (for
example `master` or `develop`):

| What | Change |
| --- | --- |
| `.github/workflows/pr-gate.yml` | `branches: [main]` under both `pull_request` and `push`, to your branch. The `notify` job runs on that push |
| `.github/workflows/codeql.yml` | `branches: [main]` under both `pull_request` and `push` |
| `.github/workflows/dependabot-auto-merge.yml` | `branches: [main]` under `pull_request` |
| `nightly-estate.yml`, `advisory-watch.yml` | Nothing: scheduled runs always use the default branch |
| The branch ruleset | Nothing: it targets `~DEFAULT_BRANCH` |
| The `harness-main` environment | Nothing when repo-baseline applies it (1.3): `plan --apply` reads the real default branch and allows only that branch. By hand (1.2), add your branch instead of `main` |

WF-01 checks the `uses:` pins and the `verdict` job, not the triggers, so these edits do not
fail it.

### 1.2 Variables and secrets

**Where:** GitHub > repo > Settings. **Who:** repo admin.

First create the environment the scheduled and main-only jobs use. repo-baseline (1.3) creates
it for you; to do it by hand first:

1. Settings > Environments > **New environment** > name `harness-main` > Configure.
2. **Deployment branches and tags** > Selected branches and tags > Add rule > your default
   branch (`main`).
3. Leave "Required reviewers" off (scheduled runs would wait for a person).

Secrets go on the `harness-main` environment, so a pull request job can never read them. The
harness jobs that need them (notify, the nightly, the watch) run in that environment.

A **repository** secret of the same name works as well: the caller passes the secret by name
(`BASELINE_TOKEN: ${{ secrets.BASELINE_TOKEN }}`), and GitHub hands the reusable workflow's
`harness-main` job the environment secret when one exists, else the repository secret (on a name
clash the environment secret wins; GitHub docs, "Reuse workflows"). Prefer the environment: a repository
secret can be read by any workflow on any branch that names it.

| Name | Kind | Where | Value | Needed for |
| --- | --- | --- | --- | --- |
| `HARNESS_CODE_SECURITY` | Variable | Set by repo-baseline (1.3, 1.5) | `true` or `false` | Tier 1 (1.5) |
| `HARNESS_SECRET_PROTECTION` | Variable | same | `true` or `false` | Tier 1 (1.5) |
| `TEAMS_WEBHOOK_URL` | Secret | Environments > harness-main > Environment secrets | Teams Workflows URL (1.10) | Teams posts |
| `HEARTBEAT_URL` | Secret | same | UptimeRobot heartbeat URL for the nightly | Nightly heartbeat (1.11) |
| `ADVISORY_WATCH_HEARTBEAT_URL` | Secret | same | UptimeRobot heartbeat URL for the watch | Watch heartbeat (1.11) |
| `BASELINE_TOKEN` | Secret | same | Fine-grained token, read-only (below) | GH-BASELINE reads every setting; EST-07 reads the alerts |
| `ESTATE_READER_TOKEN` | Secret | same | Optional: a separate token for the alerts | EST-07 uses it first when set |
| `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID` | Variables | Variables | Set by part 2 (2.10). If the repo already holds one of them with another value (for its own deploys), `setup.sh` stops and says so | Azure Monitor sink |
| `AZURE_MONITOR_DCR_ENDPOINT`, `AZURE_MONITOR_DCR_ID` | Variables | Variables | Set by part 2 (2.10) | Azure Monitor sink |
| `HARNESS_AZURE_SCHEMA` | Variable | Variables | Set by part 2 (2.10) after the 3.3.0 results template is deployed | Must be 3: below 3 nothing is sent to Azure and notify fails (the rules and dashboards of an older template read other words) |

One token serves every reader (optional but recommended; full table in
`harness/README.md#versions-and-updates`, "Reader tokens"): GitHub > your avatar > Settings > Developer settings > Fine-grained
tokens > Generate. Resource owner: the org. Repository access: only this repo. Expiry: 90 days.

- `BASELINE_TOKEN` (GH-BASELINE, repo-baseline `verify`, EST-07 and GH-ACCESS): Repository permissions, all
  **Read**: Administration, Metadata (collaborators with write access, for the single-maintainer
  check), Variables, Environments, Actions (OIDC subject template; GH-ACCESS reads the nightly's
  run history), Issues (labels), Contents (CODEOWNERS and its errors, `codeowners.floor`), Webhooks (GH-ACCESS), Code scanning alerts, Secret scanning alerts, Dependabot alerts. This is the
  one list; Appendix B, `harness/README.md` "Reader tokens" and the repo-baseline README use it. A missing
  permission makes the rows that need it ERROR, and the row names the permission to add (for
  example `give it the fine-grained permission 'Code scanning alerts: read'`). It is never
  reported as the feature being off. When the repo belongs to an organisation, also give the
  organisation permission **Administration: Read**. GH-BASELINE reads the organisation's
  two-factor requirement with it (`access.two_factor_required`), and GH-ACCESS reads the
  organisation's installed GitHub Apps. Without it those rows are ERROR. Alternatively, set
  `[access] require_two_factor = false` in baseline.toml and review two-factor in the
  organisation's settings by hand. On a personal account neither exists: both report
  NOT_CONFIGURED with the reason.
- `ESTATE_READER_TOKEN` is only needed if the team wants a separate token for the alerts
  (Dependabot, code scanning and secret scanning alerts: Read, Metadata: Read). EST-07 takes it
  first when it is set.

Without a token those checks report ERROR ("could not read"), never PASS. The nightly job asks for
`vulnerability-alerts: read` on the job token (`GITHUB_TOKEN`), so EST-07 may read Dependabot
alerts without a token. This worked on the public sample repo; check it on yours: if
EST-07 says HTTP 403, add the token. Dependabot alerts must be switched on for the repo either way (1.4).

**Token expiry.** HX-VERSIONS reads the expiry date GitHub sends back for each token and warns
14 days before it. A rejected token (expired or revoked) is ERROR in HX-VERSIONS, with what to do. Rotate it before the
date: generate a new token with the same permissions and replace the secret.

**For a team, prefer a GitHub App to a personal token.** A personal token belongs to one person:
it stops working when that person leaves or loses access, and it acts as them. A GitHub App owned
by the org, installed on this repo only, with the same read permissions, has no personal owner.
Its installation tokens last one hour and are created per run (for example with
`actions/create-github-app-token`). The harness ships with the token secrets because they are
quicker to set up; moving to an App is a change to the harness's nightly workflow (a harness
release), not to the checks.

**Check:** Settings > Environments > harness-main shows the secrets you set and the default
branch rule.

### 1.3 Repo settings with repo-baseline

**Where:** your machine, in the app checkout. **Who:** repo admin (the tool uses your `gh` sign-in).

repo-baseline runs from the harness release you cloned in 1.1. Run it from the app checkout, so
it reads the app's `.github/dependabot.yml` for the labels:

```sh
cd APP
RB=../dotnet-security-harness/harness/github/repo-baseline/repo-baseline
```

1. Set up the owners and reviewers (asks for the dev lead, security owner, approvals and prod
   reviewers, and checks each user or team has write access):
   ```sh
   python3.12 $RB init --repo OWNER/APP
   ```
   It writes `.harness/baseline.toml`, `.harness/owners.yml` and a marked block in
   `.github/CODEOWNERS` (owners for `.github/`, the build files such as `Directory.Build.props`,
   `global.json`, `NuGet.Config`, `*.props` and `*.targets`, and `.harness/`;
   `harness/README.md#trust-boundaries` lists them), fills the role placeholders in `.harness/rollout.yml` and
   `.harness/alert-routes.yml`, and adds the harness workflows
   (`OWNER/dotnet-security-harness/.github/workflows/*@*`) to the allowed actions. It also reads
   the repo's default branch and sets the callers' marked `branches:` lines to it (or says which
   callers to set when they are not copied yet). It reads the
   harness source from the clone's `origin` remote; pass `--harness-source OWNER/REPO` when the
   clone has no such remote. Run every repo-baseline command from the app checkout: the tool
   looks for `.github/dependabot.yml` from the current folder first, so run from the harness
   clone it would plan the harness repo's Dependabot labels instead of the app's. For a scripted
   run: `init --repo OWNER/APP --config answers.toml --yes` (here `--config` is the
   answers file). Commit the files it wrote.

   The answers file is TOML with these keys (any other key is refused):

   | Key | Value | Default |
   | --- | --- | --- |
   | `dev_lead` | `@login` or `@org/team` (required) | |
   | `security_owner` | `@login` or `@org/team` (required) | |
   | `network_owner` | `@login` or `@org/team` | the security owner |
   | `required_approvals` | 0 to 6; 0 only with `test_repo = true` | 1 |
   | `require_code_owner_review` | `true` or `false`; `false` only with `test_repo = true` | `true` |
   | `require_last_push_approval` | `true` or `false` | `true` |
   | `prod_reviewers` | list of `@login` or `@org/team`, at most 6 | `[]` |
   | `prevent_self_review` | `true` or `false`; refused with a single person as prod reviewer | `true` |
   | `tier` | `free` (no paid GitHub security products) or `ghas` (Code Security and/or Secret Protection bought; see 1.5) | `free` |
   | `plan` | the GitHub plan of the repo owner: `free`, `pro`, `team` or `enterprise`. A repo under a personal account is `free` or `pro` (your account's plan); an org repo is the org's plan. It decides what a private repo can have: rulesets and environments need `pro`, `team` or `enterprise`; required reviewers on environments need `enterprise`. On a public repo all of these work on any plan | `team` |
   | `test_repo` | `true` for a one-person test repo: allows 0 approvals and no code owner review (written as `single_maintainer = true` with a reason; verify then reports `ruleset.branch.floor.approvals` as NOT_CONFIGURED, never PASS), marks the values `# TEST REPO`, and drops the one-person code owner warning. Never for a team repo | `false` |

   With one person as both code owners and `require_code_owner_review = true`, that person cannot
   get their own change to the code-owned paths approved (nobody approves their own pull request).
   `init` warns about this outside a test repo; in a test repo with 0 approvals nothing blocks.
2. Dry run, changes nothing (`--config` goes before the subcommand):
   ```sh
   python3.12 $RB --config .harness/baseline.toml plan --repo OWNER/APP --resolve
   ```
3. Read the plan. It lists every API call: the default branch ruleset (`~DEFAULT_BRANCH`) with
   "Final verdict" as the required check, bound to the GitHub Actions app (`integration_id` 15368), and
   code-owner review; Dependabot alerts and security updates; Actions permissions (read-only
   token, SHA pinning, allowed actions including the harness workflows); environments `dev`,
   `prod` and `harness-main`; the tier variables `HARNESS_SECRET_PROTECTION` and
   `HARNESS_CODE_SECURITY` (1.5); the labels Dependabot puts on its pull requests (every label
   used in `.github/dependabot.yml`, plus `[labels]` in `baseline.toml`; without them Dependabot
   says "labels could not be found"); and Tier 1 settings when `tier = "ghas"` (or `--tier ghas`).
4. Apply:
   ```sh
   python3.12 $RB --config .harness/baseline.toml plan --repo OWNER/APP --apply
   ```
   Type the repo name when asked.

**Check:**
```sh
python3.12 $RB --config .harness/baseline.toml verify --repo OWNER/APP
```
Every row should say `PASS` (or `SKIPPED` with a reason, for a setting your plan or tier does not
have). A row that says `ERROR` ("could not read") needs a token with more rights: run `verify` as
a repo admin (that is what `BASELINE_TOKEN` gives the nightly).

**Order: dry run now, apply after the merge.** Do steps 1 to 3 now. Run step 4 (`--apply`) and
the check above only after the harness pull request (1.9) is merged. The ruleset requires
"Final verdict" from the moment it is applied, and with Code Security a finished CodeQL analysis too;
applied earlier, the setup pull request itself cannot merge without an admin bypass. Steps 1.4
to 1.6 do not need the ruleset.

### 1.4 Dependabot

**Where:** the repo. **Who:** repo admin.

1. `.github/dependabot.yml` is already copied in (1.1). Three update jobs: NuGet at the solution
   folder, npm for every `package.json` in the repo (`**/*` with exclude-paths, so there is no
   folder to set; a repo with no `package.json` needs no change), and GitHub Actions, which bumps
   the harness release SHA and its `# vX.Y.Z` comment in the callers. Each has a matching entry in
   `.harness/updates.yml`; WF-02 fails when the two disagree. App version updates (NuGet, npm)
   are on by default (weekly, up to 3 pull requests per ecosystem; set `app_version_updates: off`
   in `updates.yml` and `open-pull-requests-limit: 0` in the `dependabot.yml` entry to turn them
   off); app security updates arrive at once, grouped. See
   `harness/README.md#versions-and-updates`, "Who updates what". The harness's own components
   (its Python packages, scanner images and actions) are updated in the harness repo and reach
   you with a release.
2. repo-baseline (1.3) switched on Dependabot alerts and security updates. **Dependabot alerts
   must be on**: EST-07 reads them. Check Settings > Code security > Dependabot alerts.
3. Auto-merge is **off** for every update job. Leave it off unless the team decides otherwise.
   To switch it on for an update job:
   1. Set `auto_merge: patch` or `patch-and-minor` for that job in `.harness/updates.yml`.
      Majors are never auto-merged, whatever you set.
   2. Settings > General > Pull Requests > tick **Allow auto-merge**, and set
      `allow_auto_merge = true` under `[repo]` in `.harness/baseline.toml`, so GH-BASELINE does
      not report drift.
   3. Make sure "Final verdict" is a required check on the default branch (1.8). The workflow refuses
      to turn on auto-merge without it.
   Leave "Allow auto-merge" off while every job is off.

**Check:** after merge, Insights > Dependency graph > Dependabot shows the update jobs with
"Last checked" times. Security tab > Dependabot shows any open alerts. The next nightly's
HX-VERSIONS row lists each update job with its last successful run.

A harness upgrade is the Dependabot pull request that bumps the SHA in the callers. The
github-actions update job runs weekly with a 7-day cooldown, so it opens about a week or two after
a release (bump the SHA and `# vX.Y.Z` by hand to go sooner). Read the harness `CHANGELOG.md`
section "Upgrading" for that release: some releases need hand edits the bump does not make (a
template comment, a new settings key, an Azure deploy first). Then let "Final verdict" gate it like any
other change.

### 1.5 Tier switches

**Where:** `.harness/baseline.toml`, then repo-baseline (1.3). **Who:** repo admin, after the org
owner has bought the add-on.

repo-baseline sets the two variables `HARNESS_CODE_SECURITY` and `HARNESS_SECRET_PROTECTION`
from `tier`; do not set them by hand (GH-BASELINE fails when they drift).

| Bought | Set in `.harness/baseline.toml`, then re-run 1.3 step 4 |
| --- | --- |
| Neither (private repo) | `tier = "free"`: both variables `false` |
| Code Security and Secret Protection | `tier = "ghas"`: both `true` |
| Only one of them | `tier = "ghas"`, and under `[harness_variables]` set the other to `false` |
| Nothing, but the repo is public | `tier = "free"` is enough: with "auto", both are `true`, because these features are free on public repos |

With `HARNESS_CODE_SECURITY` true, `plan --apply` also adds a `code_scanning` rule to the
default-branch ruleset (CodeQL, security alerts high or higher, alerts at error level): a high or
critical CodeQL alert on a pull request then blocks the merge, and GitHub holds the merge until
the CodeQL analysis of the pull request has finished. Keep `.github/workflows/codeql.yml` on every
pull request to the default branch (no `paths` filter). Opt out with
`require_code_scanning = false` under `[branch_ruleset]`.

**Check:** on the next pull request, the `CodeQL (C#, build-mode none)` and
`New dependencies review (needs GitHub Code Security)` jobs run instead of showing as skipped,
and `verify` shows `ruleset.branch.code_scanning` as PASS.

### 1.6 Rollout dates

**Where:** `.harness/rollout.yml`. **Who:** dev lead and security owner agree.

1. Run the Full security scan once and use its results to set the dates. The setup pull request
   does not show the backlog: Semgrep (PR-02, PR-02-HX, PR-05) scans only the files a pull request
   changes, so the first push to the default branch scans everything and can turn "Final verdict" red
   there on day one. The Full security scan sizes every gate over the whole tree first, and finds
   secrets in old commits that need rotating (`harness/README.md#full-security-scan`):
   - copy `harness/templates/caller/full-scan.yml` with the other callers (1.1 copies every file
     in `caller/`) and merge it to the default branch (a manual workflow can only be run from
     there; you can merge it in its own small pull request first);
   - Actions > **Full security scan (run by hand)** > **Run workflow** on the default branch (about 10 to 20 minutes);
   - read the `Full security scan report` summary: rotate any secret marked "still in current
     code" now, then use the "By area" counts to pick each gate's mode and date. The
     `full-scan-report` artifact has `semgrep.baseline.json` for a dated baseline
     (`harness/README.md#sizing-the-backlog`).
   Then open the pull request (1.9) and check that its counts match.
2. Set each gate's date: 2 to 4 weeks from switch-on for gates with a backlog.
3. Gates with no backlog: `block`. PR-04, PR-04-KEYS and HX-SUPPRESS always block, whatever the
   file says.
4. Dated baselines (Checkov, WF-02): on a pull request they are read from the base commit, so the
   setup pull request (1.9) shows existing Checkov and WF-02 findings as new, blocking ones. Write
   the baseline files in a pull request of their own after the setup pull request merges, changing
   nothing but the baseline files and the `baselines:` key of rollout.yml: with no baseline on the
   base commit such a pull request is judged against its own baseline and passes with a warning
   (`harness/README.md#rollout-dates`). The setup pull request itself is red on those findings:
   merge it before the ruleset that requires "Final verdict" is applied (1.3), or fix or suppress them.

**Check:** the verdict summary shows "Gates in warn mode" with the dates and days left.

### 1.7 The advisory watch's first run (finish it after 1.10)

**Where:** GitHub > Actions. **Who:** repo admin. **When:** after the callers are on the default
branch (1.9) **and** Teams is connected (1.10), or Azure (part 2). Do the step at the end of 1.10.

There is nothing to seed by hand. The watch always runs with `--baseline-if-missing`: a run that
finds no saved state (the first run ever, or a lost cache) records today's advisories as the
baseline instead of sending each one. That run is ERROR (`state_reset`, red, once, by design): it
sends one Teams post naming what it absorbed ("Advisory watch state was missing and has been
re-seeded"), and it still alerts every KEV match and every paging match, because a baseline never
absorbs those. The template manifest has the FortiGate component commented out (3.3.1), so a repo that does not run
FortiGate gets no FortiOS pages; if you uncomment it, expect about 21 FortiOS KEV entries, each a
page (`[PAGE]` in Teams; SMS and voice once Azure is connected). Remove every component you do not
run before the first run.

Why after 1.10: a page that reaches no channel (no Teams webhook, no Azure) keeps notify at exit 2,
so the watch does not save its state and the run stays red. Between merging the callers (1.9) and
connecting Teams, the scheduled runs (every 4 hours) are therefore red: expected, nothing is lost.
Since 3.3.1 this holds for every alert, not only pages: with no Teams webhook and no Azure, any run
that finds a new match is red and its state is not saved until a channel exists, so
`TEAMS_WEBHOOK_URL` is required in Part 1 (Azure is the other channel).

1. After 1.10: Actions > advisory-watch > **Run workflow** > the default branch > Run. Leave the
   "Baseline: ..." box unticked: with no state the run is a baseline anyway. (Ticked, it starts a
   manual baseline: also ERROR, with the same post.)
2. Wait for it to finish (a few minutes).
3. Read the absorbed list in the Teams post, or in `advisory-watch-summary.json`
   (`baseline_absorbed`) inside the run archive `harness-run-advisory-watch-<run id>-<attempt>`.
4. For each KEV page, check whether you are affected and act by the KEV due date (W-6 in
   `harness/README.md#alert-routes`). A critical advisory on an internet-facing component that is
   not in KEV goes to Teams and escalates after 24 hours (with Azure) until it has a decision in
   `.harness/advisory-decisions.yml`; a decision for a KEV page changes nothing (pages are not
   tracked). Since 3.3.1 a decision needs an owner, `approved_by` (not the owner) and `expires`
   (at most 365 days after its date); an expired decision opens the item again with a new due
   time, and the watch stops with a configuration error on an entry without them.

**Check:** this run is red (ERROR `state_reset`) and Teams has the one post plus any `[PAGE]`
posts. The next scheduled run (within 4 hours) is green: PASS, or FAIL listing only advisories
published since.

### 1.8 Make "Final verdict" the required check

repo-baseline (1.3) does this. To check or do it by hand:

**Where:** Settings > Rules > Rulesets > the `baseline-default-branch` ruleset >
"Require status checks to pass". **Who:** repo admin.

1. Add `Final verdict` (exactly, with the capital F and the space), with source **GitHub
   Actions**. Only "Final verdict"; not "Draft verdict", which a draft reports. The individual
   jobs are its inputs. Bound to GitHub Actions, a "Final verdict" from another GitHub App does not
   satisfy it. A check run or commit status posted with a workflow job's own token does (tested in
   3.3.0): WF-01 fails any job that could post one, and code owner review of `/.github/` with
   approval of the last push (the repo-baseline floor) stops a pull request that adds such a job or
   switches the gate off. A workflow on another branch can also post a fake without any change under
   `/.github/` in the pull request (3.3.1): the nightly GH-GATEPROOF finds every merge that had no
   real gate run, and the organisation required workflow below prevents it. See [What "Final verdict" proves](../README.md#required-check-trust).
2. Tick "Require branches to be up to date before merging".

"Final verdict" is the small job in your `pr-gate.yml` caller (job id `verdict`). It passes only when the harness verdict
passed; the full fix-it summary is on the `Security checks / Results and fix-it summary` check. Each scan job also shows its
own result in the pull request's checks list. A job is red when one of its checks would block the
verdict, or could not finish. It stays green, with a warning, when the check's gate is still in
warn mode. Findings show as annotations on the files. These job results help the author see what
failed. Do not make them required: "Final verdict" applies the same rules and also fails on missing
results, skipped tests and ERROR.

**Check:** open any pull request. The merge box lists "Final verdict" as required.

**Recommended for a repo in an organisation: require the gate as a workflow.** An organisation
ruleset can "Require workflows to pass before merging" and name a workflow file in another repo
(for example the gate caller kept in a central repo, pinned to a commit). GitHub then runs that
file, not the pull request's copy, and waits for that run, so neither a check posted by another
workflow nor a pull request that switches its own gate off can satisfy it. Organisation rulesets
only (Settings of the organisation > Repository > Rulesets, organisation owner); a personal account
cannot use it, and the harness has not tested it yet (docs/TODO.md). Until then the floor above
(code owner review of `/.github/`, approval of the last push) is the control.

### 1.9 Open the pull request

1. Push the branch and open a pull request to the default branch.
2. Wait for the "Security gate (pull requests and main)" run. A red job in the checks list tells
   you which check failed. Read the
   `Security checks / Results and fix-it summary` summary for the full list.
3. Fix or suppress anything that blocks (only `.harness/suppressions.yml` entries count; see
   `harness/README.md#suppressions`), or set the rollout dates (1.6). Merge.

**Check:** the push to the default branch runs `pr-gate` again, and the `notify` job runs (on
that push only).

### 1.10 Teams Workflows webhook

**Where:** Microsoft Teams. **Who:** the channel owner, a person. Never automated.

1. In the alert channel: **...** > **Workflows** > search "webhook" > **Post to a channel when a
   webhook request is received**.
2. Name it `Security harness`, pick the team and channel, **Add workflow**.
3. Copy the URL it shows. It ends in a long signature: treat it as a password.
4. Put it in the `harness-main` environment secret `TEAMS_WEBHOOK_URL`.

The harness only posts to hosts ending in `.logic.azure.com`, `.powerplatform.com` or
`.azure-api.net` (the Teams Workflows webhook hosts). Any other URL is refused, including an old
Office 365 connector URL on `webhook.office.com`: every notify then ends with a final failure.

5. Now run the advisory watch for the first time by hand (1.7).

**Check:** see the fire drill, 5.5.

### 1.11 UptimeRobot (optional)

**Where:** uptimerobot.com. **Who:** the on-call owner.

Heartbeats (a missed run alerts you):

1. **+ New monitor** > type **Heartbeat** > name `harness advisory-watch` > interval **10 hours**
   (or the nearest above). Copy the URL into `ADVISORY_WATCH_HEARTBEAT_URL`.
2. Same again: `harness nightly-estate`, interval **26 hours**, into `HEARTBEAT_URL`.
3. Alert contacts: Teams or e-mail. Not SMS: a missed run is not a wake-up item.

The harness pings only `https://heartbeat.uptimerobot.com/...`, and only when the run did its work:
the watch (or the nightly's checks) and notify both ran and neither ended in a configuration error
or a crash. A run that is red because of findings or an ERROR still pings; a run that stopped on a
configuration error (exit 3) does not, so the heartbeat goes down.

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

### 1.12 Local secret hook (optional)

**Where:** your machine, in the app repo. **Who:** any developer, reviewed by the dev lead and
security owner (CODEOWNERS owns `/.githooks/`).

A pre-commit hook that runs Gitleaks with the PR-04 rules on staged changes, so a secret is
caught before it is pushed (`harness/README.md#local-secret-hook`). The pull request gate stays
the enforcement.

1. From the app checkout, with the harness release tree cloned next to it (1.1):
   ```sh
   ../dotnet-security-harness/harness/bin/install-hooks.sh --target . --msbuild
   ```
   It writes `.githooks/` (the hook, a copy of the PR-04 Gitleaks config, the MSBuild snippet),
   turns the hook on in this clone, and adds the import to `Directory.Build.targets` (or prints the
   line to add when the file exists).
2. Commit `.githooks/` (on Windows also `git add --chmod=+x .githooks/pre-commit`) and
   `Directory.Build.targets` in a pull request.
3. Tell the team to install Gitleaks 8.19 or later (`brew install gitleaks`, `winget install --id
   Gitleaks.Gitleaks`). Their next local build turns the hook on; without Gitleaks the hook prints
   how to install it and lets the commit through.
4. After each harness upgrade, run step 1 again so the copied rules match the gate.

**Check:** stage a file with `"SecurityKey": "<any 8+ characters>"` and run `git commit`. The commit
is refused with the file, line and rule `abp-jwt-security-key`, and the value shows as `REDACTED`.
Unstage it afterwards.

### 1.13 Work in drafts, mark ready to merge

**Where:** every pull request. **Who:** every developer and every coding agent.

A draft pull request runs the **quick checks** only: secrets and key files (PR-04, PR-04-KEYS),
Semgrep (PR-02, PR-02-HX, PR-05), and the workflow and policy guards (PR-09, WF-01, WF-02,
HX-SUPPRESS, HX-POLICY, HX-RESULTS). The build, NuGet Audit, analysers, unit and security tests,
Checkov, dependency review and CodeQL wait. Their rows read "not run:
draft". The required check does not run on a draft (3.3): the caller's verdict job reports
as **Draft verdict** instead, green when the quick checks pass and red when they find
something, with one plain line: "Draft: quick checks passed. The full security checks run when you
mark this pull request ready for review (gh pr ready). Merging needs the full checks." (or "Draft:
N problems found, see below."). The required "Final verdict" shows as "Expected, waiting for status",
which never counts as passed. Marking the pull request ready (`gh pr ready`) runs the full gate on
its head commit, which reports "Final verdict"; every later push to it runs the full gate too. The one pull
request comment is updated on drafts as well: the draft headline, the quick-check results with
their fixes, and the checks not run, so a coding agent can read what to fix.

1. Make sure the callers list `ready_for_review` (the `pr-gate.yml` and `codeql.yml`
   templates do) and pass `draft-quick-checks: true` in `pr-gate.yml`.
2. Agents: paste `harness/templates/agents/draft-pull-requests.md` into `AGENTS.md`, `CLAUDE.md`
   or the Copilot instructions file (.github/copilot-instructions.md).
3. People: open pull requests with **Create draft pull request**, mark them ready when done.

When a pull request that is not a draft has 3 or more gate runs within an hour, the comment
suggests converting it to a draft while iterating.

| Mistake | What happens |
| --- | --- |
| Forget to open as a draft | Every push runs the full gate: more Actions minutes, same safety |
| Forget to mark ready | "Final verdict" stays "expected"; the pull request cannot merge until it is marked ready and the full gate passes |
| Mark ready too early | The full gate runs; convert back with `gh pr ready --undo` to iterate cheaply |
| A caller without `ready_for_review` | Marking ready starts no run; push a commit (or update the caller) to run the full gate |

Forgetting costs minutes, never safety: a draft verdict is never a pass, and the draft flag comes
from GitHub's event payload, not from anything in the pull request. The job's name and its exit
code read the same harness output, so only a full run's pass can turn "Final verdict" green, and WF-01
holds the caller's verdict job (its name expression included) to the template.

**Check:** open a draft pull request: the run shows the quick-check jobs, the rest skipped,
"Draft verdict" green (or red with the problems), and in the merge box "Final verdict" expected,
waiting for status. Mark it ready: a new run with every job, and "Final verdict" reports.

**Upgrading from 3.2.1:** copy the `verdict` job from the 3.3 caller template (its `name:` is now an
expression that gives "Final verdict" or "Draft verdict"). WF-01 fails an older verdict job as
"differs from the template job". The required check changes from `verdict` to "Final verdict", so
the ruleset changes too. In one short window: (1) run `repo-baseline plan`, then `plan --apply`, with the 3.3
`baseline.toml` (`required_status_checks = ["Final verdict"]`); (2) merge the pull request that
copies the 3.3 callers and bumps the pin, which reports "Final verdict". Pull requests opened
before that still report `verdict` and stay blocked until they merge the default branch: that
fails closed.

---

## 2. Azure

Everything in this part is deployed from your machine. GitHub Actions never deploys it. There are
two ways to do it, and both do the same stages in the same order:

- **Path 1, the script** (2.2): `harness/azure/setup.sh` asks for the values that vary per
  organisation, shows the plan, and then does stages A to E. Use it when the person running it
  has the roles below. It is safe to run again.
- **Path 2, by hand** (2.3 to 2.10): the same stages as portal or CLI steps, for when nobody may
  run a script with these rights, or you want to see each step. Every command names the
  subscription with `--subscription`; do not rely on `az account set`. Path 2 uses the Bicep
  defaults, which are the names of installs from before 3.2.0 (`law-harness`,
  `dcr-harness-results`, `ag-harness-page`, `harness-w1-priv-role-added`, ...); the script
  derives names from the resource group instead (2.2).

| Stage | What | Section |
| --- | --- | --- |
| A | Resource group and Log Analytics workspace | 2.3 |
| B1 | Activity Log export (subscription) | 2.4 |
| B2 | Entra audit log export (tenant) | 2.5 |
| C | Action groups and identity and control-plane alert rules (`harness/azure/alerts/`) | 2.6 |
| E1 | Managed identity for GitHub Actions and its federated credential | 2.7 |
| D | Table `HarnessResults_CL`, data collection rule, Grafana dashboard, harness alert rules, role on the DCR | 2.8 |
| C2 | Escalation Logic App (optional) | 2.9 |
| E2 | GitHub environment and the six variables | 2.10 |

### 2.1 Before you start

**Tools:** Azure CLI 2.60 or later **with the Bicep CLI** (`az bicep install`, see 0.4; without it
every deploy fails), `gh` signed in as a repo admin, Python 3.12, bash.

**Roles** (the script needs all of them; by hand, each stage lists its own):

| Role | Where | Needed for |
| --- | --- | --- |
| **Owner** (or Contributor plus User Access Administrator) | Subscription | Creating the resource group, registering the `Microsoft.Dashboard` resource provider (the Grafana dashboard), the Activity Log export, the role assignments (GitHub identity on the DCR; escalation identity on the subscription and the DCR) |
| **Security Administrator** or **Global Administrator** | Entra ID | The Entra export (B2) |
| Repo **admin** | GitHub | Environment and variables (E2) |

**Licence:** the AuditLogs export works on **Entra ID Free** (tested). SignInLogs need **Entra ID
P1 or P2** (on a Free tenant, reading sign-in logs is refused as "non-premium tenant"). The
harness rules (W-1, W-2, N-4, N-8) use AuditLogs only.

**Cost** (Azure Monitor list prices, VERIFY for your region):

| Item | Cost |
| --- | --- |
| Alert rules, every 15 minutes (17 rules) | about USD 8.50 a month (USD 0.50 per rule) |
| Alert rules, every 5 minutes | about USD 19.50 a month (11 rules at USD 1.50, and 6 hourly rules at USD 0.50: the four missed-run rules, collector missed included, and the two overdue rules) |
| Escalation rule (optional) | one more rule at the same frequency, plus a metric alert on the escalation Logic App's failed runs (`RunsFailed`, about USD 0.10 a month) |
| Teams Logic App failed runs (3.3.1) | one metric alert (`RunsFailed`, about USD 0.10 a month) to the page group, severity 1: a Teams flow that is turned off no longer drops every Teams alert silently |
| Source-silent rules (3.3.0, W-4b and W-4c) | 2 hourly rules, USD 0.50 each: no AuditLogs, or no Activity Log, for 48 hours (parameters `auditLogsSilentHours`, `activityLogSilentHours`, 24 to 48) |
| Without the Activity Log export | 5 rules fewer (W-3, W-4, W-4c, N-5, N-6 are not created) |
| Without the Entra export | 5 rules fewer (W-1, W-2, W-4b, N-4, N-8 are not created) |
| Missed-run rules off | 4 hourly rules fewer (created disabled; turn them on later, 2.2) |
| Security rules (3.2.0, `SECURITY_ALERT_RULES`) | 3 rules: critical or high finding opened (at the chosen frequency), item overdue and KEV item overdue (hourly, USD 0.50 each) |
| Log Analytics retention | 31 days included in the ingestion price. Harness rows are kept 365 days by default (`HARNESS_TABLE_RETENTION_DAYS`): about USD 0.10 per GB a month beyond 31 days (VERIFY for your region), cents for the harness, which writes well under 1 GB a year per repo. The workspace default (`RETENTION_DAYS`, AzureActivity and AuditLogs) stays 30 unless you change it; `HARNESS_ACTIVITY_RETENTION_DAYS` sets AzureActivity on its own |
| Log Analytics ingestion | small for the harness rows; AuditLogs and AzureActivity depend on the tenant |
| SMS and voice | a few cents per message; Logic App runs a few cents a month |

The script's plan prints the cost of exactly the rules it is about to create.

The frequency is one setting, `evaluationFrequencyMinutes` (5, 10 or 15), in both templates. 15 is
the cheaper choice; an alert can then arrive up to 15 minutes later.

**Side effects to expect:**
- Each action group sends every receiver a "you were added to an action group" e-mail or SMS.
- A deploy writes alert rules, action groups, the DCR, the table, the Logic Apps and the federated
  credential. Rule W-4 (sev 0, pages) watches exactly those operations (3.3.0: also alert processing
  rules, metric alerts, web tests and table deletes), so a re-deploy after W-4 exists pages once, and
  so does `--add-repo` (its new federated credential). Tell the on-call person first.
- W-4b and W-4c (notify) fire on a new install until the first AuditLogs and Activity Log rows
  arrive (the exports can take a few hours), and resolve themselves. They wait 48 hours by default
  (3.3.0): a small tenant can go a day without a directory event and a quiet subscription a day or
  two without an Activity Log entry. 48 hours is the most, not 7 days, because Azure limits a log
  alert's window to 2 days. In a quiet tenant W-4b and W-4c fire after 48 hours with the export
  intact (3.3.1): check the diagnostic setting; if it exists and sends to the workspace, close the
  alert. A real fix is planned for 3.4.0.
- The missed-run rules fire once on a new install, because no workflow has sent a row yet. They
  resolve themselves when the first nightly and watch rows arrive. To avoid that, set
  `missedRunRulesEnabled` (script: "Turn on the missed-run rules now") to false until 2.11 passes,
  then turn them on with `harness/azure/setup.sh --config harness/azure/setup.env --yes --only missed-run-rules`
  (it redeploys `harness/azure/results` only and saves `MISSED_RUN_RULES='yes'`; by hand: set
  `missedRunRulesEnabled` to `true` in your copy of the results parameters and re-run the 2.8 deploy).
  It writes alert rules, so W-4 pages once.
- **A second install in the same subscription or tenant** (another workspace, for example a test
  install next to production):
  - Each install has its own Activity Log and Entra export. The script derives their names from the
    resource group (`diag-<stem>-activity-log`, `diag-<stem>-entra-audit-<4 characters of the
    subscription id>`, 2.2; setup.env keys `ACTIVITY_LOG_SETTING`, `ENTRA_SETTING`); Path 2 uses
    `harness-activity-log-<resource group>-<workspace>` and `harness-entra-<resource group>-<workspace>`.
    Up to 3.1.2 the names were fixed, so a second install
    redirected the first one's export to its own workspace. The script now refuses to change an
    export that sends to another workspace, and also refuses when it cannot read the existing
    settings (Reader on the subscription; Security Administrator for Entra). An install from before
    3.1.3 keeps its old name.
  - The first install's W-4 watches the whole subscription's Activity Log. Deploying the second
    install writes diagnostic settings, alert rules and action groups, so the **first** install's
    on-call is paged. The plan warns when it finds another install's W-4. Tell that on-call person
    first, or disable that install's W-4 rule ("Security harness: monitoring or diagnostic settings
    changed (W-4, page)", named `harness-w4-diagnostic-settings-changed` before 3.2.0) for the
    deploy and turn it back on afterwards. With the recommended settings, the second install does
    not export the Activity Log, so it has no W-3, W-4, N-5 or N-6 of its own (no double page).
  - With `ACTIVITY_LOG_EXPORT='no'` and no other export into the workspace, W-3, W-4, N-5 and N-6 are
    not created (they read `AzureActivity` and could never fire), and a re-run removes existing
    ones. The plan says so.
- **One more product repo on an existing install** needs no Azure deploy: see 2.2, `--add-repo`.
- Azure sends an SMS at most once every 5 minutes per number, and a voice call at most once every
  5 minutes per number. If the primary and the backup are the same number, the backup page can be
  swallowed.

**Never edit the committed parameter files.** Copy the `*.example.json` files (or
`harness/azure/setup.env.example`) and fill in the copy. The real files are gitignored because
they hold phone numbers and e-mail addresses.

### 2.2 Path 1: run the script

**Who:** a person with all the roles in 2.1. **Where:** a clone of the repo.

```sh
az login                      # the account with the roles above
gh auth login                 # a repo admin
harness/azure/setup.sh --dry-run   # answer the questions, see the plan, change nothing
harness/azure/setup.sh             # the same questions (your answers are the defaults), then apply
```

With answers in a file, a dry run asks nothing (it only reads `setup.env` and prints the plan);
the same happens whenever stdin is not a terminal. A required answer that is missing stops the run
with the key to set.

```sh
harness/azure/setup.sh --config harness/azure/setup.env --dry-run   # no questions, change nothing
harness/azure/setup.sh --config harness/azure/setup.env --yes       # no questions, apply
```

It asks for (3.2.0): the resource group, the region (only when the group does not exist yet),
e-mail, SMS and voice contacts for the page and backup groups (phone numbers as
`countrycode:number`, without `+` and the leading 0; since 3.3.1 setup refuses an install that would
alert nobody: the page group needs `PAGE_SMS` or `PAGE_VOICE`, because an e-mail wakes nobody, and
the notify group needs `EMAILS` unless `USE_TEAMS='yes'`; a placeholder address such as
`example.com`, `*.invalid` or `*.test` is refused, also next to a real one; `ESCALATION='yes'`
with no `BACKUP_SMS` or `BACKUP_VOICE` only warns that the backup is nobody new), the GitHub repository (detected with `gh`),
and one question: "Use the recommended settings?". Yes means: rules every 15 minutes, Activity Log
and Entra audit export (Activity Log export off when another harness install already watches this
subscription), missed-run and security rules on, harness rows kept 365 days, no Teams, no
escalation. No walks through each of them (frequency with its monthly cost, retention, Teams with
the webhook URL asked for hidden and never saved, the deploy pipeline identities for W-3, the
exports and SignInLogs, escalation). The subscription is the current `az` one unless `setup.env`
names one; it is always shown in the plan. Everything else is an optional key in `setup.env`
(see `setup.env.example`): an existing workspace elsewhere (`WORKSPACE_MODE`, `WORKSPACE_ID`),
the GitHub environment (`harness-main`), and every resource name.

**Names.** Every name is derived from the resource group. The stem is the group name in lower
case without a leading `rg-`, other characters turned into `-`, with `harness-` in front when it
does not contain `harness` (`rg-harness` gives `harness`). Names follow `<type>-<stem>-<purpose>`
with the Cloud Adoption Framework abbreviations: workspace `log-<stem>`, data collection rule
`dcr-<stem>-results`, identity `id-<stem>-github`, action groups `ag-<stem>-page`,
`ag-<stem>-page-backup`, `ag-<stem>-notify` (short names `HarnessPage`, `HarnessBkup`,
`HarnessInfo`), Logic Apps `logic-<stem>-teams` and `logic-<stem>-escalation`, rules
`alert-<stem>-w1-privileged-role-added` and so on, exports `diag-<stem>-activity-log` and
`diag-<stem>-entra-audit-<4 characters of the subscription id>`. A stem longer than 26
characters is cut and gets 4 characters of a hash (the Logic App limit is 43). Every rule has a
display name that starts with "Security harness:" and ends with its code, for example
"Security harness: privileged directory role added (W-1, page)". Every resource gets the tags
`workload=security-harness`, `harness-install=<stem>` and `managed-by=harness-setup`. The plan
prints the full name table before anything is created.

**Existing installs keep their names.** A name in `setup.env` is always used. A name `setup.env`
does not have yet is taken from the resource group when an install from before 3.2.0 used it
there (`law-harness`, `dcr-harness-results`, `id-harness-github`, `ag-harness-*`,
`la-harness-*`, `harness-*` rules); the plan marks it "kept". Those resources are updated in
place (display names, action group short names, tags); none is recreated, so the DCR id, the
identity's client id and every repo variable stay the same. `setup.sh --adopt` does the same
reading and writes the names to `setup.env` without deploying anything
(`harness/azure/setup.sh --config harness/azure/setup.env --adopt --dry-run` shows them, then run
it without `--dry-run`; `--teardown --dry-run` likewise only prints its plan).
If the group holds more than one workspace or identity and `setup.env` names none, setup refuses
and asks you to set the name. Since 3.3.1 a custom workspace or identity name from before 3.2.0 is
no longer found by being the only one in the group: set `WORKSPACE_NAME` and `IDENTITY_NAME` in
`setup.env`. Only the exact fixed names from before 3.2.0 (`law-harness`, `id-harness-github`) are
still kept.

**Rules that can never fire are removed.** With no Activity Log reaching the workspace
(`ACTIVITY_LOG_EXPORT='no'` and no other setting sending it there), W-3, W-4, N-5 and N-6 are not
deployed. The same for W-1, W-2, N-4 and N-8 when no AuditLogs reach it. Rules that exist but whose
source has gone are not deleted by a re-run (3.3.1): W-3, W-4, W-4c, N-5 and N-6 without the Activity
Log, W-1, W-2, W-4b, N-4 and N-8 without AuditLogs. A lost export would otherwise silence the
alerts that watch for it, so setup stops, names the fix (restore the export) and the override:
`--remove-stale-rules` (one run only, never saved in `setup.env`) deletes them (about USD 2 a
month). The plan lists the deletes ("C3"); a dry run deletes nothing. When the diagnostic settings
cannot be read, existing rules are kept.

The answers are saved to `harness/azure/setup.env` (gitignored). A re-run offers them as
defaults. Phone numbers and e-mail addresses are entered here, at setup, and are never
committed: the harness ships no contacts, and a test fails if one appears under `harness/` or
`.github/`. To run with no questions, for example from a pipeline or for a second environment:

```sh
cp harness/azure/setup.env.example harness/azure/setup.env   # fill it in
harness/azure/setup.sh --config harness/azure/setup.env --yes
```

`--teardown` removes what it created, diagnostic settings first: the Entra and Activity Log
exports (only when they send to this install's workspace; since 3.3.1 also the older
`harness-activity-log-<resource group>-<workspace>` and `harness-entra-<resource group>-<workspace>`
exports of Path 2), the escalation identity's subscription
role, then the workspace (permanently) and the resource group (with the identity in it), but the
group only when setup created it (tag `managed-by=harness-setup`, or `harness=setup` before
3.2.0). In a group setup did not create, or with an existing workspace, it deletes only the
harness resources: those tagged `harness-install=<stem>`, and for an install from before 3.2.0
(no tags) the old `harness-*`, `ag-harness-*`, `la-harness-*`, `wt-harness-*` names of the
harness resource types only. `--teardown --dry-run` prints the plan and deletes nothing.

Retention is never lowered: setup reads the workspace and `HarnessResults_CL` retention and keeps
the current value when `setup.env` asks for less (shrinking deletes older rows). Pass
`--lower-retention` to shrink it on purpose. `--adopt` records the current retention in
`setup.env`. Every name and id in `setup.env` is checked against a strict pattern when it is
loaded; an invalid one stops the run with the key to fix. `--keep-github` leaves the six GitHub
variables. `--only dashboard` deploys just the Grafana dashboard (3.1), for example after changing
it; it touches no rule, action group or GitHub setting. `--only missed-run-rules` turns on the
missed-run rules after 2.11 passes (2.1); it redeploys `harness/azure/results` only.

**Add a second repo to an existing install.** Several product repos can send their rows to one
workspace. For each extra repo, from a clone holding the first install's answers:

```sh
harness/azure/setup.sh --config harness/azure/setup.env --add-repo your-org/second-repo --dry-run   # the plan
harness/azure/setup.sh --config harness/azure/setup.env --add-repo your-org/second-repo             # apply
```

It adds a federated credential for that repo's `harness-main` environment on the existing identity
(`github-<owner>-<repo>-<environment>-<8-character hash>`; a credential made before 3.3.0 keeps its
name), creates the environment limited to the default branch if it is missing, and sets the six
variables (2.10) to the same values as the first repo. Since 3.3.1 it also redeploys
`harness/azure/results` (the table, the DCR, the dashboards and every harness rule at this version),
so the missed-run rules list the new repo at once; the action groups are not redeployed, so no
action group sends its "you were added" message. The redeploy writes alert rules, so W-4 pages
once: tell the on-call person. `setup.env` is not changed. Like the
first setup, it stops when the repo already holds `AZURE_CLIENT_ID`, `AZURE_TENANT_ID` or
`AZURE_SUBSCRIPTION_ID` with another value (the repo's own deploys may use these names): the plan
shows the values, and `--teardown` deletes only values this install wrote.

The missed-run rules are per repo (3.3.0): each repo gets its own alert when its watch or nightly
goes quiet. A repo that has never sent a row is reported only when it is on the rules' expected
list, which setup fills from `GITHUB_REPO` and every repo with a credential on the identity. A repo
added with `--add-repo` joins that list at once (3.3.1: the add redeploys the results template); a
repo silent for more than 2 days (the rules' window) drops out and its alert resolves by itself.
The harness repo itself, when connected,
runs its watch once a day: list it in `DAILY_WATCH_REPOS` in `setup.env` (its watch-missed limit is
then 30 hours, not 10), or its watch-missed alert fires every day. Run 2.11 for the new repo with
`| where repo == "your-org/second-repo"`.

**Check:** the script ends with "Done" and prints the dashboard link. Then do 2.11.

### 2.3 Stage A: resource group and workspace

**Who:** Contributor on the subscription (or an existing resource group).

```sh
SUB=<subscription id>; RG=rg-harness; LOC=eastus; WS=law-harness
az group create --subscription $SUB -n $RG -l $LOC
az monitor log-analytics workspace create --subscription $SUB -g $RG -n $WS -l $LOC --retention-time 30
WS_ID=$(az monitor log-analytics workspace show --subscription $SUB -g $RG -n $WS --query id -o tsv)
```

Portal: Log Analytics workspaces > Create, same name, region and resource group.

**Check:** `az monitor log-analytics workspace show --subscription $SUB -g $RG -n $WS --query provisioningState` prints `"Succeeded"`.

### 2.4 Stage B1: Activity Log to the workspace

**Who:** Owner or Monitoring Contributor on the subscription. **Portal:** Monitor > Activity log >
Export Activity Logs > Add diagnostic setting > all categories > Send to `law-harness`.

```sh
az deployment sub create --subscription $SUB -n harness-activity-log-$RG-$WS -l $LOC \
  -f harness/azure/alerts/activity-log.bicep -p workspaceId=$WS_ID settingName=harness-activity-log-$RG-$WS
```

Name the setting after your workspace. First list the existing ones
(`az monitor diagnostic-settings subscription list --subscription $SUB -o table`): if a setting of
that name already sends to another workspace, it belongs to another install, and deploying would
redirect it. A subscription can hold at most 5 diagnostic settings.

Repeat for every subscription that hosts your apps.

**Check:** after 15 minutes, in the workspace > Logs: `AzureActivity | where TimeGenerated > ago(1h) | take 10`.

### 2.5 Stage B2: Entra audit logs to the workspace

**Who:** Security Administrator or Global Administrator. **Licence:** Entra ID Free is enough for
AuditLogs (2.1).

Portal (simplest): Entra admin centre > Identity > Monitoring and health > **Diagnostic settings**
> **Add diagnostic setting** > name `harness-entra-<resource group>-<workspace>` (not one another install already uses) > tick **AuditLogs** > **Send to Log
Analytics workspace** > `law-harness` > Save.

CLI: a direct PUT. It needs only the Entra role above:

```sh
cat > /tmp/harness-entra.json <<EOF
{"properties": {"workspaceId": "$WS_ID", "logs": [
  {"category": "AuditLogs", "enabled": true}, {"category": "SignInLogs", "enabled": false}]}}
EOF
az rest --method put --body @/tmp/harness-entra.json \
  --url "https://management.azure.com/providers/microsoft.aadiam/diagnosticSettings/harness-entra-$RG-$WS?api-version=2017-04-01"
```

`harness/azure/alerts/entra-diagnostics.bicep` (`az deployment tenant create`) does the same, but a
tenant-scope deployment also needs rights at the tenant root ("/"), which normally means
elevating a Global Administrator. Without that it fails with `AuthorizationFailed`. Prefer the
PUT. `az rest` has no `--subscription`: this setting belongs to the tenant, not a subscription.

**Check:** after 15 minutes: `AuditLogs | where TimeGenerated > ago(1h) | take 10`. No rows: skip
the Entra rules with `enableEntraRules=false` in 2.6. Likewise, without 2.4 (no Activity Log in the
workspace) set `enableActivityRules=false`: W-3, W-4, N-5 and N-6 read `AzureActivity` and could
never fire.

### 2.6 Stage C: action groups and identity alert rules

**Who:** Contributor (or Monitoring Contributor) on the resource group.

1. Copy the example parameters, then fill in the copy:
   ```sh
   cp harness/azure/alerts/main.parameters.example.json ~/harness-monitoring.parameters.json
   ```
   - `workspaceName`: `law-harness`.
   - `pageSmsReceivers`, `pageVoiceReceivers`: the primary on-call person. `countryCode` without
     `+` (your country code, for example `1`); `phoneNumber` without the leading 0. **No phone numbers: set the
     lists to `[]`**, not to an entry with an empty number (the deploy fails).
   - `backupSmsReceivers`, `backupVoiceReceivers`: the backup person, or `[]`.
   - `emailReceivers`: the alert mailbox.
   - `pipelineCallerIds`: the deploy pipeline's identity as it appears in the Activity Log
     (see `harness/azure/alerts/README.md`, "Pipeline identities"), or `[]` (then every App Service
     deploy pages).
   - `enableEntraRules`: `false` if 2.5 is not done.
   - `enableActivityRules`: `false` if no Activity Log reaches this workspace (2.4 not done and no
     other export sends it here).
   - `enableEscalation`: `false` for now (2.9).
   - `evaluationFrequencyMinutes`: `15` (cheaper) or `5` (2.1).
   - `useTeamsLogicApp`: `true` only together with a webhook URL. **An empty Teams URL silently
     skips the Teams Logic App and the Teams receiver**: no error, no Teams posts.
2. Deploy. The Teams URL is a secret: it goes into a second parameters file that only you can read
   and that is deleted after the deploy, never onto the command line (the process list and shell
   traces show command lines):
   ```sh
   read -rs TEAMS_URL && export TEAMS_URL   # paste the Teams Workflows URL, then Enter (or leave empty: no Teams)
   TEAMS_PARAMS=$(umask 077; mktemp)
   python3 -c 'import json, os, sys; json.dump({"contentVersion": "1.0.0.0", "parameters": {"teamsWebhookUrl": {"value": os.environ["TEAMS_URL"]}}}, open(sys.argv[1], "w"))' "$TEAMS_PARAMS"
   az deployment group create --subscription $SUB -g $RG -n harness-monitoring -f harness/azure/alerts/main.bicep \
     -p @$HOME/harness-monitoring.parameters.json -p @"$TEAMS_PARAMS"
   rm -f "$TEAMS_PARAMS"; unset TEAMS_URL
   PAGE_AG=$(az deployment group show --subscription $SUB -g $RG -n harness-monitoring --query properties.outputs.pageActionGroupId.value -o tsv)
   NOTIFY_AG=$(az deployment group show --subscription $SUB -g $RG -n harness-monitoring --query properties.outputs.notifyActionGroupId.value -o tsv)
   ```

**W-4 and Entra.** W-4 pages on changes to diagnostic settings, alert rules and action groups,
from the subscription Activity Log. A change to the **Entra** diagnostic setting
(`microsoft.aadiam`) is a tenant-level operation and is not in any subscription's Activity Log, so
W-4 cannot see it. Protect that setting with Entra roles (few Security Administrators) and check
it in the monthly review; see `harness/azure/alerts/README.md`.

**Check:** portal > Monitor > Alerts > **Alert rules**: the `harness-*` rules are Enabled.
Monitor > Alerts > **Action groups**: `ag-harness-page`, `ag-harness-page-backup`,
`ag-harness-notify`.

### 2.7 Stage E1: managed identity and federated credential for GitHub Actions

**Who:** Contributor (or Managed Identity Contributor) on the resource group.

```sh
REPO=<owner>/<repo>
az identity create --subscription $SUB -g $RG -n id-harness-github -l $LOC
CLIENT_ID=$(az identity show --subscription $SUB -g $RG -n id-harness-github --query clientId -o tsv)
PRINCIPAL_ID=$(az identity show --subscription $SUB -g $RG -n id-harness-github --query principalId -o tsv)
SUBJECT=$(harness/github/repo-baseline/repo-baseline oidc --repo $REPO --environment harness-main --subject-only)
echo "$SUBJECT"
FIC=$(printf 'github-%s-harness-main' "${REPO/\//-}" | tr -c 'A-Za-z0-9_-' '-' | cut -c1-120)   # as setup.sh names it
az identity federated-credential create --subscription $SUB -g $RG --identity-name id-harness-github \
  --name "$FIC" --issuer https://token.actions.githubusercontent.com \
  --subject "$SUBJECT" --audiences api://AzureADTokenExchange
```

One credential per product repo and environment: each repo that sends results gets its own, named
`github-<owner>-<repo>-<environment>`, on the same identity. `harness/azure/setup.sh` (stage E1)
and `repo-baseline oidc --repo $REPO --environment harness-main` use exactly this name and this
managed identity; the `oidc` command prints the ready `az identity federated-credential create`
line.

**The subject must be exactly what GitHub puts in the token.** GitHub now issues **immutable
subjects** for many repos: `repo:<owner>@<owner id>/<repo>@<repo id>:environment:harness-main`,
not the classic `repo:<owner>/<repo>:environment:harness-main`. The `oidc` command reads the
prefix GitHub uses from `GET /repos/{owner}/{repo}/actions/oidc/customization/sub`
(`sub_claim_prefix`) and falls back to the classic form only when it cannot read it (it then says
so). To check by hand:

```sh
gh api repos/$REPO/actions/oidc/customization/sub
# {"use_default":true,"use_immutable_subject":true,"sub_claim_prefix":"repo:acme@123/app@456"}
# subject = <sub_claim_prefix>:environment:harness-main
```

The subject names the `harness-main` environment, and that environment only allows the default
branch (1.2, 2.10). A pull request job has a different subject (`...:pull_request`), so Azure refuses
its token. The PR jobs in `pr-gate.yml` also never request a token.

**Check:** `az identity federated-credential list --subscription $SUB -g $RG --identity-name id-harness-github -o table`
shows exactly one credential, with the subject printed above.

### 2.8 Stage D: table, data collection rule, Grafana dashboard and harness rules

**Who:** Contributor on the resource group. The role assignment at the end needs Owner (or User
Access Administrator) on the resource group; so does the template itself, but only when you set
its `harnessPrincipalId` parameter instead. Registering a resource provider (step 0) needs
Contributor on the subscription; it is done once per subscription.

0. Register the resource provider for Azure Monitor dashboards with Grafana (free; once per
   subscription; already registered is fine):
   ```sh
   az provider register --subscription $SUB --namespace Microsoft.Dashboard --wait
   ```
1. Copy the example parameters and fill in the copy: `workspaceName`, `pageActionGroupId`
   (`$PAGE_AG`), `notifyActionGroupId` (`$NOTIFY_AG`), `evaluationFrequencyMinutes`. Leave
   `harnessPrincipalId` empty (the role is granted in step 3).
   ```sh
   cp harness/azure/results/main.parameters.example.json ~/harness.parameters.json
   ```
2. Deploy:
   ```sh
   az deployment group create --subscription $SUB -g $RG -n harness-results -f harness/azure/results/main.bicep \
     -p @$HOME/harness.parameters.json
   DCR_ENDPOINT=$(az deployment group show --subscription $SUB -g $RG -n harness-results --query properties.outputs.dcrEndpoint.value -o tsv)
   DCR_IMMUTABLE_ID=$(az deployment group show --subscription $SUB -g $RG -n harness-results --query properties.outputs.dcrImmutableId.value -o tsv)
   DCR_ID=$(az deployment group show --subscription $SUB -g $RG -n harness-results --query properties.outputs.dcrResourceId.value -o tsv)
   ```
3. Let the GitHub identity write to this DCR only (not the workspace, not the group):
   ```sh
   az role assignment create --subscription $SUB --assignee-object-id $PRINCIPAL_ID \
     --assignee-principal-type ServicePrincipal --role "Monitoring Metrics Publisher" --scope $DCR_ID
   ```

This creates the custom table `HarnessResults_CL` (365 days retention by default, `retentionDays`), the data
collection rule `dcr-harness-results` (kind Direct, so no data collection endpoint), the Grafana
dashboards `security-harness-action`, `security-harness-health` and `security-harness-activity` (module `harness/azure/grafana/dashboard.bicep`), and six alert rules on the harness rows (plus three security rules, below): W-6 KEV page and verdict failed on
main (every `evaluationFrequencyMinutes`), and, per repo (3.3.0), advisory watch missed (no completed run
in 10 hours, 30 for a repo in `dailyWatchRepos`) and nightly missed (no completed run in 26 hours; a run that ends in ERROR every time counts as late, 3.3.1), and, from 3.3.1, collector missed (hourly, notify, per repo: a nightly collector, Dependabot pull requests or Actions runs, with no PASS or WARN marker for 26 hours, or an ERROR marker), and, from 3.3.0, a push to main with no gate result (the
nightly collector saw a pr-gate push run that sent no check row: its verdict and notify jobs both
died; notify), hourly. The first two missed-run rules resolve themselves when the next run
arrives; the third alerts once per run. From 3.2.0 (`securityRulesEnabled`, default on) three more: a critical or high
finding opened by the nightly or the watch (notify), an item past its due date (notify, hourly)
and an actively exploited (KEV) item past its due date (page, hourly). The template's
`schemaVersion` output is 3: set it as `HARNESS_AZURE_SCHEMA` in 2.10.

**Check:** portal > Monitor > **Dashboards with Grafana** > `security-harness-action` opens with the
tiles at the top. From the command line:
`az resource show --subscription $SUB -g $RG -n security-harness-action --resource-type Microsoft.Dashboard/dashboards --query properties.provisioningState -o tsv`
says `Succeeded`.
`az role assignment list --subscription $SUB --assignee $PRINCIPAL_ID --all -o table` shows one
row: Monitoring Metrics Publisher, scope ending in `dataCollectionRules/dcr-harness-results`.

### 2.9 Stage C2: escalation Logic App (optional)

**Who:** Owner on the subscription (the template gives the Logic App's own identity a role at
subscription scope).

1. In your copy of the monitoring parameters set `enableEscalation` to `true`,
   `escalationWaitMinutes` (default 15), and `harnessDcrEndpoint`, `harnessDcrImmutableId`,
   `harnessDcrResourceId` to `$DCR_ENDPOINT`, `$DCR_IMMUTABLE_ID`, `$DCR_ID`.
2. Re-run the 2.6 deploy command.

The template creates `la-harness-escalation` with a **system-assigned identity** and gives that
identity **Monitoring Reader on the subscription** (to read whether the alert was acknowledged)
and **Monitoring Metrics Publisher on the DCR** (to write its steps to `HarnessResults_CL`). The
first run after a deploy can fail for a few minutes while the role assignments propagate.

What happens when a wake-up alert fires:
- The primary gets SMS and a voice call; the Logic App writes a `pending` row.
- **Acknowledge within the wait or it escalates to the backup.** Acknowledge in the Azure portal
  (Monitor > Alerts > the alert > **Change state** > Acknowledged) or the Azure mobile app.
- Not acknowledged: the Logic App writes a `sent` row, and rule `harness-escalate-to-backup`
  pages the backup at its next run: the wait plus up to `evaluationFrequencyMinutes`.

**Check:** Logic apps > `la-harness-escalation` > Identity shows a system-assigned identity.
Subscription > Access control (IAM) > Role assignments shows it with **Monitoring Reader**.

### 2.10 Stage E2: GitHub environment and variables

**Who:** repo admin.

The `harness-main` environment, limited to the default branch, is created in 1.2 (or by repo-baseline, 1.3).
Then set the six variables (Settings > Secrets and variables > Actions > Variables, or). If the
repo already holds `AZURE_CLIENT_ID`, `AZURE_TENANT_ID` or `AZURE_SUBSCRIPTION_ID` for its own
deploys, stop: these names would replace them (`setup.sh` refuses in that case):

```sh
gh variable set AZURE_CLIENT_ID --repo $REPO --body "$CLIENT_ID"
gh variable set AZURE_TENANT_ID --repo $REPO --body "$(az account show --subscription $SUB --query tenantId -o tsv)"
gh variable set AZURE_SUBSCRIPTION_ID --repo $REPO --body "$SUB"
gh variable set AZURE_MONITOR_DCR_ENDPOINT --repo $REPO --body "$DCR_ENDPOINT"
gh variable set AZURE_MONITOR_DCR_ID --repo $REPO --body "$DCR_IMMUTABLE_ID"   # dcr-..., not the resource id
gh variable set HARNESS_AZURE_SCHEMA --repo $REPO --body 3   # only once the 3.3.0 results template is deployed
```

`HARNESS_AZURE_SCHEMA` tells the workflows which template the workspace runs: the ingestion API
drops columns the DCR does not declare, and the 3.3.0 rules and dashboards read ERROR (the old status word is gone)
and BASELINE. Below 3 the notify step and the collectors send nothing to Azure and fail, naming the
variable, until setup.sh has redeployed. `setup.sh` sets it on every repo
with a federated credential on the identity, after the results deploy succeeds.

These are identifiers, not secrets. If you ever delete and recreate the DCR, its immutable id
changes: set `AZURE_MONITOR_DCR_ID` again and grant the role in 2.8 step 3 again.

### 2.11 Confirm rows arrive

1. Actions > nightly-estate > Run workflow (on the default branch; the environment refuses other branches).
2. Wait 5 to 10 minutes after it finishes (the first rows into a new table can take longer).
3. Workspace > Logs:
   ```kusto
   HarnessResults_CL
   | where TimeGenerated > ago(1h)
   | summarize count() by RecordType, workflow
   ```

**Check:** rows with `RecordType` `check` and `result` for `nightly-estate`. `delivery` rows appear
only when the run tried to send an alert (Teams, e-mail): a quiet first run has none. The
`azure_monitor` send itself is not a row (it is the batch the rows came in): the notify step's
log says `azure_monitor sent N rows (HTTP 204)`, and the run archive's `deliveries.jsonl` has its
record. The first rows into a new table can take 10 minutes or more; wait and run the query
again before you troubleshoot. If nothing arrives after 30 minutes, see 7.1 and 7.2.

Then check that the dashboard has what it reads (2.8): the latest outcome per check, the same
data as its "Latest status per check" panel:
```kusto
HarnessResults_CL
| where TimeGenerated > ago(1d) and RecordType in ("check", "result")
| summarize arg_max(TimeGenerated, status, reason) by repo, workflow, check_id
| order by check_id asc
```
One row per check of the nightly, with `repo` your repo. Open the dashboard (3.1) and pick that
repository: "Latest status per check" shows the same checks.

### 2.12 Teams Logic App

Deployed by 2.6 when `useTeamsLogicApp` is `true` and a webhook URL is given. It turns Azure's
alert format into a Teams card with an "Open the alert" button.

**Check:** portal > Logic apps > `la-harness-teams` > Overview shows Enabled. Run the action group
test in 5.6 and look at "Runs history": the run should be green and the card in Teams.

If you set `useTeamsLogicApp=false`, Azure posts its raw alert JSON to the webhook. The Teams
Workflows template expects a card and may reject it (VERIFY).

### 2.13 Turn off basic-auth publishing

**Where:** `infra/*.bicep` in the app repo. **Who:** the infra owner (whoever owns `infra/`).

1. For every App Service and Function App, and every slot, add the two child resources from
   `harness/github/pr-gate/PR-07-BASICAUTH-basic-auth-publishing/disable-basic-auth.bicep` (`scm` and `ftp`, `allow: false`).
2. Open a pull request. `PR-07-BASICAUTH` turns green.
3. Deploy through the pipeline.

Why: a deploy with a publish profile may not show who did it in the Activity Log (VERIFY), so
rule W-3 could not tell it from a pipeline deploy. PR-07-BASICAUTH warns until 28 Dec 2026, then
blocks.

**Check:** portal > the app > Configuration > General settings: "SCM Basic Auth Publishing
Credentials" and "FTP Basic Auth Publishing Credentials" are **Off**.

---

## 3. The dashboard

### 3.1 The Grafana dashboards

The dashboards are **Azure Monitor dashboards with Grafana**: the Grafana dashboards built into the
Azure portal, at no cost and with nothing to set up. They are not Azure Managed Grafana (a paid
service you do not need). Each dashboard is an Azure resource (`Microsoft.Dashboard/dashboards`)
in your resource group; stage D (2.8) deploys three (3.3.0):

| Resource | Title | For |
| --- | --- | --- |
| `security-harness-action` | Action needed | What a person must act on now. Before 3.3.1 it was named `security-harness`; update bookmarks, and delete the old resource by hand (a redeploy does not) |
| `security-harness-health` | Harness health | Whether the harness itself runs and delivers |
| `security-harness-activity` | Pull requests and Actions | Trends: gate outcomes, blocking checks, durations and minutes |

Open them: portal > Monitor > **Dashboards with Grafana** (or the links that `setup.sh` prints at
the end). Each has links to the other two in its top bar and in a line of text at the top. Checks
are shown by their plain title (`title` in `harness/config/checks.yml`) with the id in its own
**Id** column. The harness's own health checks (`internal: true`) are on Harness health, not on
Action needed.

| Dashboard | Where | Shows |
| --- | --- | --- |
| All | Top bar | Time range (default last 30 days), Data source, Subscription, Workspace, Repository, and the Workflow, Status, State (default Open) and Show filters where a panel uses them |
| All | Row: What the words mean | Folded glossary: PASS, FAIL, ERROR, WARN, NOT_CONFIGURED, alert states, Sev0 to Sev4, page and notify, KEV, GHSA, due dates, draft and full gate runs, estimated minutes, the check id prefixes |
| Action needed | Tiles | Open page alerts, main blocked, overdue Dependabot alerts, critical and high alerts, security pull requests waiting, suppressions expiring |
| Action needed | Tables | Open alerts (pages first), what blocks the latest gate run on main, open critical and high Dependabot alerts (severity, KEV, due date, overdue), failed security updates, Dependabot security pull requests waiting for approval (verdict on the head commit, review decision), suppressions expiring in 14 days |
| Action needed | Rows | Advisories (matches by severity and component, pages sent); Identity (Azure alerts): alerts fired by the harness rules, Entra and control-plane changes, escalation steps |
| Harness health | Tiles | Checks in ERROR, late workflows, collectors failing, delivery failures, tokens expiring, components behind |
| Harness health | Tables | Heartbeat per workflow and repo, nightly collectors, checks in ERROR, latest status per check, delivery failures, harness version per repo, settings drift (GH-BASELINE), reader tokens, gates in warn mode, the harness's own alerts |
| Harness health | Row: Versions and updates | Harness version and update health, Dependabot update jobs, pinned components |
| Pull requests and Actions | Tiles | Pull request gate runs, blocked runs %, gate minutes in the last 30 days (compare with the gate restructure note in `harness/docs/TODO.md`), draft share of gate minutes, runs without archive, Dependabot pull requests merged |
| Pull requests and Actions | Charts and tables | Gate outcomes per day (PASS, PASS with warnings, BLOCKED, ERROR, DRAFT), checks that block most, warnings per check over time, minutes by gate mode (draft or full), run durations and estimated minutes per workflow, minutes per day, Dependabot pull requests opened and merged, recent gate runs, check results over time and main branch gate runs |

The pull request, Actions run and Dependabot pull request panels read rows from the nightly
collectors (three jobs of `nightly-estate`, 3.3.0; `harness/lib/harnesslib/collect.py`). They fill
after the first nightly with the 3.3.0 schema deployed; until then those panels say "No data" (or a
query error, on a table without the new columns). **Upgrading to 3.3.0:** redeploy the results
(`setup.sh`, stage D) before or together with the caller bump. The Harness health tile "Results
schema: 3.3.0 columns missing" shows 0 once the table has the new columns.
Estimated minutes round each job up to a whole minute, as GitHub bills private repositories.

Click a row title to fold or unfold it. **Subscription** and **Workspace** open on the ones the
deploy used; pick another workspace to look at another install. **All** in Repository, Workflow
and Status means no filter (rows with an empty value are kept).

**Tabs.** The dashboards use collapsible rows. Azure has temporarily disabled Grafana dynamic
dashboards (the portal says "The Dynamic Dashboard feature is temporarily disabled" and shows tabs
as rows). The generator can already write the same panels as tabs (Overview, one tab per row,
glossary): when Azure turns the feature back on, run
`python3 harness/azure/grafana/build_dashboard.py --layout tabs` (or set `LAYOUT = "tabs"` in the
script) and redeploy.

**Links.** A blue cell opens what it names, always in a new tab:

| Click | Opens |
| --- | --- |
| A tile | Failing or ERROR: the run of such a check; warn gates: the rollout dates; versions: open Dependabot pull requests; page alerts: Azure Monitor alerts |
| Run, Name, Status, Last run, When, Latest run, Latest result | The GitHub Actions run (job logs). Rows without a run id open the workflow's runs |
| Heartbeat: Last success | The workflow's successful runs |
| Check, Gate, Source | The response cards in `harness/README.md` at the commit that ran |
| Commit, Repository, Workflow | The commit, the repository, the workflow's run history |
| Alert, Title, Advisories | The advisory (its own URL, GitHub Advisory Database for GHSA ids, NVD for CVE ids), else the run |
| Update job, Open PRs, Pending PR | The open Dependabot pull requests for that job, or the pull request itself |
| Component, Latest | The component's releases (GitHub releases, PyPI), else `harness/versions.yml` |
| Identity: Rule, Last fired, State, Alert | The alert rule, or the newest alert itself in the portal (acknowledge or close it there) |
| Identity: Operation | The Activity log of the resource that changed |

Nothing else is clickable: the data source's own "View in Azure Portal" links (they open the
query, not the thing) are switched off on every field of every panel, and a column not in this
table has no link.

**ERROR** (ERROR: could not run, not a pass): the check could not run (permission, outage,
timeout, no results). It is never a pass; fix the setup, not the code. **Heartbeat** shows each workflow's latest run with its
overall result, the newest run whose result is PASS ("Last success"), and the hours since the
last completed run (PASS or FAIL).

**Tables.** Each table pages at the bottom and scrolls inside its panel. Click a column header to
sort; tables with a time column open newest first ("Recent important alerts" stays most urgent
first). Each column has a filter (the funnel next to its name). Words are coloured by value,
never by threshold, so a word that is not listed stays uncoloured instead of green:

| Colour | Words |
| --- | --- |
| Red | FAIL, BLOCK, LATE, CONFIG_ERROR, Open, New (nobody acknowledged it), Sev0, high, failed |
| Dark red | critical |
| Orange | ERROR, Acknowledged, Sev1, medium, pending |
| Yellow | WARN, Sev2 |
| Blue | BEHIND, BASELINE (shown as "baseline recorded"), Sev3, low |
| Green | PASS, OK, Resolved, Closed, sent |
| Grey | NOT_CONFIGURED, NOT_TRACKED, Sev4, skipped, cancelled |

In "Azure identity and control-plane alerts", **State** is the current state of the newest alert
of the rule (Azure Resource Graph, so a close in the portal shows at the next refresh) and **Still
new** counts the rule's alerts nobody acknowledged or closed. Long text wraps; the
cell menu (Inspect) shows the full value. **Sent to** shows the latest attempt per channel in plain
words ("Teams: not set up" when `TEAMS_WEBHOOK_URL` is empty, "Teams: sent 17:32", "Teams: failed
(HTTP 400)"). A row routed to page goes through Azure Monitor: it says "Azure alert: see Alert
history", and its **Azure alert** cell links to the portal's Alert history, which a Log Analytics
query cannot join.

**Changing them.** The dashboards are generated by `harness/azure/grafana/build_dashboard.py` into
`dashboard-action.json`, `dashboard-health.json` and `dashboard-activity.json`; never edit them by
hand, and do not rely on edits saved in the portal: the next deploy of stage D replaces them.
Change the script, run it with the harness's Python packages installed (`pip install --require-hashes -r harness/requirements.txt`: it reads the check titles through the harness's own checks.yml reader), check every query offline with `--queries`, and redeploy:
```sh
python3 harness/azure/grafana/build_dashboard.py
python3 harness/azure/grafana/build_dashboard.py --queries > /dev/null
harness/azure/setup.sh --config harness/azure/setup.env --yes --only dashboard
```
`--only dashboard` deploys the three dashboards and nothing else (no rule, action group or GitHub
change). By hand: `az deployment group create --subscription $SUB -g $RG -n harness-dashboard -f harness/azure/grafana/dashboard.bicep -p workspaceName=<workspace>`.
`DASHBOARD_NAME` in `setup.env` is the shared start of the three names (`<name>-action`,
`<name>-health`, `<name>-activity`; default `security-harness`), so it can have at most 21
characters. Teardown removes the old `security-harness` dashboard of an earlier install (it carries
the install tag).

**Import by hand instead** (another organisation, or no script), once per file:

1. Portal > Monitor > **Dashboards with Grafana** > **New** > **Import**.
2. Select `harness/azure/grafana/dashboard-action.json` (then `dashboard-health.json` and
   `dashboard-activity.json`), then **Load**.
3. Name: `security-harness-action` (then `security-harness-health`, `security-harness-activity`). Choose
   the subscription, the resource group that holds the workspace, and its region. Import.
4. Open the dashboard. In the top bar pick the **Subscription** and the **Workspace** that holds
   `HarnessResults_CL` (a hand import opens on the first one in each list). **Save** so it opens
   there next time. The links between the dashboards only work after a deploy with the Bicep
   template (a hand import keeps placeholder links to the portal home page).

### 3.2 Team access

**Who:** Owner on the resource group.

To view the dashboard a person needs **Reader** on the dashboard (or its resource group) and read
access to the data it queries: **Monitoring Reader** (or Log Analytics Reader) on the workspace,
and Monitoring Reader on the subscription for the Identity row (it reads alerts through Azure
Resource Graph). One assignment per group:

```sh
RG_ID=$(az group show --subscription $SUB -n $RG --query id -o tsv)
az role assignment create --subscription $SUB --assignee <group object id> --role "Reader" --scope $RG_ID
az role assignment create --subscription $SUB --assignee <group object id> --role "Monitoring Reader" --scope /subscriptions/$SUB
```

To create, import or change the dashboard: **Contributor** on the resource group, or **Azure
Monitor Dashboards with Grafana Contributor** (dashboards and their definitions only).

The on-call people also need **Monitoring Contributor** to acknowledge alerts (VERIFY the
narrowest role that allows "Change state").

**Check:** a team member opens the dashboard and sees the tiles without an access error.

### 3.3 The offline dashboard (no Azure needed)

Every nightly and watch run uploads `dashboard/dashboard.html` inside the run archive.

1. Actions > nightly-estate (or advisory-watch) > the latest run.
2. The summary has a line "Dashboard and run archive". Click it, download the zip.
3. Open `dashboard/dashboard.html` in a browser.

It is one file with no external requests. It shows 30 days of history, kept in the Actions cache.
Never publish it with GitHub Pages: on the Team plan, Pages from a private repo is public.

**Check:** the "Latest status per check" tile lists the nightly checks with today's date.

---

## 4. Azure alerts and GitHub results together

The Azure alert rules (`harness/azure/alerts/`) read `AuditLogs` and `AzureActivity` in the same workspace, and the
escalation writes its rows into `HarnessResults_CL`. The Grafana dashboard shows both. Once 2.11 passes
there is nothing more to connect. Part 5 tests every path.

---

## 5. How to test (fire drill)

Do this on a test repo first (a throwaway copy of your app is ideal), then once on the real repo.
Every plant goes on a throwaway branch and into a pull request that you close without merging.
Never use a real secret or a real password: make values up.

### 5.1 Plant findings in a pull request

**Where:** GitHub and your machine. **Who:** any developer.

1. Start from the default branch with the harness installed and "Final verdict" green.
2. For each plant below, create a branch (`git switch -c drill/pr-04`), make the change, push,
   and open a pull request. One plant per pull request shows each gate on its own; one pull
   request with every plant shows them all at once.
3. Read the `Security checks / Results and fix-it summary` summary and the pull request comment. Close the pull request and
   delete the branch.

Expected result per plant (each one alone on top of the default branch):

| Plant | What to change | Check that must block |
| --- | --- | --- |
| Test secret | Add a SQL connection string (`Server=...;User Id=...;Password=...`) with a made-up password of 12 or more characters to an `appsettings*.json` file | PR-04 (Gitleaks) |
| Key file | Commit any file named `drill.pfx` | PR-04-KEYS |
| Vulnerable package | Add a package version with a known High advisory, for example `System.Data.SqlClient` 4.8.5 (GHSA-98g6-xh36-x2p7), then `dotnet restore --force-evaluate` so the lock file follows | PR-01 (NU1903) |
| SQL by string concatenation | `new SqlCommand("SELECT * FROM Users WHERE Id = " + id)` in app code | PR-02 (Semgrep) |
| Failing unit test | `Assert.True(false);` in a unit test | PR-06 |
| Skipped test | `[Fact(Skip = "drill")]` on a unit test | PR-06 (skip is not pass) |
| Failing security test | Break what one of your security tests checks, for example make an endpoint it covers anonymous | PR-06-SEC |
| Insecure Bicep (only with `infra_dir`) | A storage account with `minimumTlsVersion: 'TLS1_0'` and `allowBlobPublicAccess: true` | PR-07 (CKV_AZURE_44, HX_AZURE_1) |
| Old SDK pin | Lower the `sdk.version` in `global.json` to an old patch, for example `8.0.100` | PR-09 (blocks because the pull request changes `global.json`) |
| Harness pin moved | Change the `uses:` ref in `.github/workflows/pr-gate.yml` from the SHA to the tag, `@v3.3.1` | WF-01 (a tag is not a commit SHA) |
| Second `verdict` job | Add another job named `Final verdict` (or `verdict`) to any workflow | WF-01 |

A plant whose gate is in warn mode in `.harness/rollout.yml` shows as WARN, not BLOCK; that is
the rollout working. PR-04, PR-04-KEYS and HX-SUPPRESS always block.

**Scanner-native suppressions must not work.** Only entries in `.harness/suppressions.yml` (for
PR-01, PR-01-MED, PR-01-CA, PR-02-HX, PR-03, PR-04-KEYS, PR-05, PR-07 and EST-07, with `severity`
and `created`; `harness/README.md#suppressions`) can except a finding.
Try each of these on top of the matching plant above; each must still block:

| Try | Expected |
| --- | --- |
| A `gitleaks:allow` comment on the secret's line | PR-04 still fails (Gitleaks runs with the comment ignored) |
| A `.gitleaksignore` file with the finding | HX-SUPPRESS fails; PR-04 still fails |
| A `// nosemgrep` comment on the SQL line | PR-02 still fails |
| A `.semgrepignore` file listing the file | HX-SUPPRESS fails |
| A `checkov:skip=CKV_AZURE_44` comment in the Bicep | PR-07 still fails (a skip counts as a finding unless an active PR-07 entry covers it) |
| A `.checkov.yaml` with `skip-check` | HX-SUPPRESS fails |
| `<NuGetAudit>false</NuGetAudit>`, or `NU1903` in `<NoWarn>`, in a project or `Directory.Build.props` | HX-SUPPRESS fails; PR-01 still fails (the gate forces NuGet Audit on) |
| A `.harness/suppressions.yml` entry for PR-04 | Refused as a configuration error (HX-POLICY); PR-04 still fails |
| `PR-04: { mode: warn, ... }` in `.harness/rollout.yml` | The verdict fails with a configuration error (`CONFIG_ERROR`, "mode warn is not allowed for secrets checks") |

In the pull request's checks list, the job that owns each failing check turns red (for example
"Secrets and private keys in code" for PR-04, "Pipeline safety and .NET version" for PR-09, WF-01
and HX-SUPPRESS), and "Final verdict" fails. Each failed test is listed by name under PR-06 or
PR-06-SEC in the verdict summary, and as an annotation on its job.

What a pass on the default branch looks like: "Final verdict" green, every job green; checks still in
warn mode show WARN with their dates; checks that do not apply show NOT_CONFIGURED with the
reason (for example PR-07 with `infra_dir: none`).

**If it differs:** a gate shows PASS on a plant, or a scanner-native suppression hides a
finding: the gate is broken, stop and investigate before relying on it. A gate shows ERROR:
re-run once; if it repeats, see part 7.

### 5.2 Run the nightly and the watch by hand

Actions > nightly-estate > **Run workflow** (the default branch). Then the same for advisory-watch.

**Expected:** both finish in under 15 minutes. The nightly summary lists EST-04 and EST-05 under
"Not configured". Without the optional tokens, EST-07 and parts of GH-BASELINE show ERROR. The
watch shows PASS (or matches, sent to Teams).

### 5.3 Feed outage, expect ERROR

**Where:** your machine, in the harness clone from 1.1 (the `harness-main` environment only
allows the default branch, so a drill branch cannot run the scheduled jobs). **Who:** any
developer.

1. Make a copy of the watch config with a broken KEV URL:
   ```sh
   AW=harness/github/advisory-watch; mkdir -p /tmp/drill
   python3.12 -c "import yaml,sys; c=yaml.safe_load(open('$AW/config.yml')); c['feeds']['cisa_kev']['options']['url']='https://kev.example.invalid/feed.json'; yaml.safe_dump(c,open('/tmp/drill/config.yml','w'))"
   ```
2. Run only that feed:
   ```sh
   (cd $AW && python3.12 -m advisory_watch --config /tmp/drill/config.yml --manifest "$PWD/stack-manifest.yml" \
     --rules "$PWD/../../config/alert-routes.yml" --state-dir /tmp/drill/state --feed cisa_kev --sink stdout \
     --result-file /tmp/drill/aw.result)
   cat /tmp/drill/aw.result
   ```

**Expected:** `[STATUS] ERROR ... cisa_kev feed could not be read`, and the result file says
`STATUS=ERROR REASON=feed_error`. It is never PASS. (Proven locally on 14 Dec 2026.) In Actions
the same result goes through the aggregator, so the run turns red. One feed ERROR goes to the
`status` route only; Teams hears about the feed when it is ERROR on two runs in a row
(`advisory_watch.error.escalate_after_consecutive` in `alert-routes.yml`, default 2).

To see it end to end in Actions (VERIFY): in a test copy of the harness, merge the broken URL to
its default branch, run the watch by hand, then revert.

### 5.4 Expired suppression

1. On a branch with the vulnerable package plant from 5.1, add an entry for it to
   `.harness/suppressions.yml`, shaped like the example in `harness/README.md#suppressions`:
   every field, `check: PR-01`, the advisory as `finding` and its `nuget_advisory_url`,
   `severity: high`, and `created` and `expires` at most 30 days apart, both in the past (for
   example `created: 2026-11-01`, `expires: 2026-11-30`).
2. Open a pull request.

**Expected:** "Final verdict" fails with HX-POLICY BLOCK "expired", and PR-01 still fails because the
expired entry no longer covers the advisory. Move both dates so that `expires` is in the future
(still at most 30 days after `created`): PR-01 passes and the summary lists the suppression.
Close the pull request.

### 5.5 Test Teams card

**Where:** your machine. **Who:** whoever holds the webhook URL, with the channel owner's
agreement. This sends a real post.

```sh
read -rs TEAMS_WEBHOOK_URL; export TEAMS_WEBHOOK_URL   # paste, Enter; keeps it out of shell history
PYTHONPATH=harness/lib python3.12 -m harnesslib notify --workflow drill --event workflow_dispatch \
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
3. Wait `escalationWaitMinutes` plus up to `evaluationFrequencyMinutes` (15 plus 15 with the
   defaults).

**Expected:** the backup receives SMS and a call. `HarnessResults_CL` shows, for that alert id,
an escalation `pending` row and then a `sent` row (the dashboard's Identity row lists them).
Repeat, acknowledging within the wait: expect a `cancelled` row and no backup page. If the
primary and the backup share a number, the backup SMS can be dropped by Azure's limit of one SMS
per number every 5 minutes.

### 5.8 Heartbeat by disabling the watch

1. Actions > advisory-watch > **...** > Disable workflow.
2. Wait 10 hours (or set the UptimeRobot heartbeat to a shorter interval for the drill).

**Expected:** UptimeRobot alerts that the watch heartbeat is down. The next nightly shows
AW-HEARTBEAT FAIL. With Azure, the rule "Advisory watch: no completed run in 10 hours" fires.
Enable the workflow again.

---

## 6. Day-2 operations

### 6.1 Add a suppression

Follow `harness/README.md#suppressions`. Pull request, security owner approves, at most 30 days for
High and 7 days for Critical (a PR-05 entry, one method callable without a login: up to 365 days,
whatever its severity). Secrets are never suppressed.

### 6.2 Change rollout dates

Edit `.harness/rollout.yml`, pull request, dev lead and security owner approve. One
extension per gate.

### 6.3 Add a component to the watch

1. Edit `.harness/stack-manifest.yml` in the app repo (the security owner reviews it, CODEOWNERS):
   add the component, its version, whether it is internet facing, and its `match` patterns,
   including `kev_product_patterns` and a `kev_canary` where the template has one (copy the
   shape of a component in `harness/templates/settings/stack-manifest.yml` in the harness repo).
   An unknown key is a configuration error, and HX-POLICY blocks the pull request with the line.
2. Pull request and merge.
3. The next scheduled run sees that the manifest changed and reads each feed's long history once:
   it alerts every advisory that matches the new component (KEV and paging matches page; with the
   Teams cap of 20 posts a run, a long history arrives over several runs). To hold back the
   non-KEV history instead, run advisory-watch by hand straight after merging with the
   "Baseline: ..." box ticked: that run is ERROR `baseline_run`, names what it absorbed in one
   Teams post, and still alerts KEV and paging matches.

### 6.4 Rotate the on-call person

1. Re-run `harness/azure/setup.sh` and change the page and backup numbers (or edit your copy of
   the parameters from 2.6: `pageSmsReceivers` / `pageVoiceReceivers` and the backup arrays).
2. Script: it applies the change. By hand: re-run the 2.6 deploy command.
3. Test with the action group **Test** button (5.6).
4. Update the owner names in `.harness/alert-routes.yml` if the role holder changed.

Without Azure: change the UptimeRobot SMS contact.

### 6.5 Where results live

| What | Where | Kept |
| --- | --- | --- |
| PR verdict | The pull request's checks and the run summary | GitHub default (90 days) |
| Run archive (results, verdict, report, payloads, deliveries, dashboard) | Run artefact `harness-run-pr-gate-<run id>` (one per run), `harness-run-nightly-estate-<run id>-<attempt>`, `harness-run-advisory-watch-<run id>-<attempt>` | 90 days (nightly, PR gate), 30 days (watch) |
| History for the dashboard | Actions cache `harness-history-<workflow>-*` (one entry per workflow; each dashboard reads all three) | 30 days of records; the cache itself is evicted after 7 days unused |
| Alert state and pending retries | Actions cache `harness-notify-<workflow>-*` | Same |
| Watch state | Actions cache `advisory-watch-state-*` | Same |
| Everything, long term | `HarnessResults_CL` in Log Analytics | 365 days (`HARNESS_TABLE_RETENTION_DAYS`, the `retentionDays` parameter; 31 are included in the price) |
| Azure alert history | Monitor > Alerts | 30 days (Azure default, VERIFY) |

---

## 7. Troubleshooting

### 7.1 `AADSTS700213` or "No matching federated identity record found"

The OIDC subject does not match. The job must run in the `harness-main` environment on `main`.
Check the federated credential's subject (2.7) is exactly what GitHub sends. GitHub may use the
immutable form `repo:<owner>@<owner id>/<repo>@<repo id>:environment:harness-main`; print it with
`harness/github/repo-baseline/repo-baseline oidc --repo <owner>/<repo> --environment harness-main --subject-only`
(case matters).
Pull request jobs are refused on purpose.

### 7.2 Rows do not arrive in `HarnessResults_CL`

- The notify delivery record for `azure_monitor` says `403`: the role from 2.8 step 3 is missing or not
  yet active (role assignments can take up to 10 minutes).
- It says `404`: `AZURE_MONITOR_DCR_ID` must be the immutable id (`dcr-...`), not the resource id.
- It says `not_configured`: one of the six variables in 2.10 is empty.
- It says `400` with "invalid or reserved" columns: a custom table refuses the names `title` and
  `latest`. The harness sends `alert_title` and `latest_version`; redeploy `harness/azure/results/main.bicep`
  from this version so the table and the DCR use the same names.
- The first rows into a new table can take 15 minutes or more.

### 7.3 ERROR from missing token permissions

EST-07 says `HTTP 403` or `404` for Dependabot alerts: check that Dependabot alerts are on (1.4),
then add `BASELINE_TOKEN` with the alert permissions (1.2).
GH-BASELINE rows say "could not read": add `BASELINE_TOKEN`. AW-HEARTBEAT says `403`: the
nightly job needs `actions: read` (it has it; check nobody removed it).

### 7.4 The Actions cache state was lost

Caches unused for 7 days are deleted, and the repo cache limit is 10 GB. The watch re-seeds
itself (`--baseline-if-missing`) and sends one ERROR alert saying so (KEV and paging matches still
alert). Open alerts are forgotten, so a still-failing check is announced again as new. The
dashboard history restarts. GH-ACCESS, with `baseline_recorded_at` committed, compares with
`accepted-access.yml` only and reports unaccepted high entries as `state_lost`. Nothing is lost
from Log Analytics.

### 7.5 Teams returns 429 (too many requests)

The notify step records the failed post and retries it on the next runs. From the third failed
attempt (`retry.max_attempts`) every run that still cannot post it reports ERROR, until Teams takes
it. If it repeats, the channel is overloaded: check that pull request failures are not being sent
(they go to `summary` only) and see 7.6.

### 7.6 Many posts from the watch's first run

The first watch run (1.7) never floods: with no saved state it records the existing advisories as
the baseline and names them in one post. What it does send one by one is every KEV match and every
paging match (about 21 FortiOS KEV pages if you run FortiGate and uncommented it in the manifest), because a baseline never
absorbs those. That is by design: read each one (W-6 in `harness/README.md#alert-routes`). If a
component in `.harness/stack-manifest.yml` is not something you run, remove it; the matches stop
with it. Its open items are sent once as Resolved on the next run (3.3.1).

### 7.7 "Final verdict" fails with "missing result"

A job did not upload its result files, often because it was cancelled or timed out. Re-run the
failed jobs. If the same check is always missing, the job's `harness-results-*` artefact upload
failed: check the job log.

### 7.8 PR-06 or PR-06-SEC ERROR "no_trx_files", or PR-06-SEC FAIL "no_security_tests_found"

ERROR "no_trx_files": the build failed, so no tests ran. Fix the build first (PR-01 tells you
why). Note: a vulnerable package (PR-01) does not stop the build or the security tests; only a
compile error or a failed locked restore does. The security tests job builds on its own, with
NuGet Audit off, so a red build job never hides the security tests.

FAIL "no_security_tests_found": no test project in the solution has a name that matches
`security_test_projects` in `.harness/app.yml` (default `*.SecurityTests` and
`*.ProductionExposureTests`). Rename your security test project or add its pattern there. This
is never a pass. See `harness/github/pr-gate/PR-06-SEC-security-tests/README.md`.

### 7.9 PR-01 fails with NU1004 or "lock file out of date"

`CI=true` turns on locked restore. Run `dotnet restore --force-evaluate` locally, commit the
updated `packages.lock.json` files.

### 7.10 Scheduled workflows stopped running

In a public repo GitHub disables scheduled workflows after 60 days without activity. Actions >
the workflow > Enable. AW-HEARTBEAT and the UptimeRobot heartbeat tell you when this happens.

### 7.11 Entra rules never fire

2.5 was not done or was removed. Check `AuditLogs | take 1` returns a row. (Entra ID Free is enough.)

### 7.12 Rule W-3 fires for every pipeline deploy

`pipelineCallerIds` does not match what the Activity Log records. Run the KQL in
`harness/azure/alerts/README.md` ("Pipeline identities") after one pipeline deploy and use that value.

---

## Appendix A. Checklist

Part 1, GitHub
- [ ] Callers copied and pinned to a release SHA with its `# vX.Y.Z` comment; `.harness/` and `dependabot.yml` copied; `app.yml` set
- [ ] `repo-baseline init` run; `baseline.toml`, `owners.yml` and the CODEOWNERS block committed
- [ ] Environment `harness-main` created, deployment branch the default branch only
- [ ] Secrets set on `harness-main` (Teams, heartbeats, optional tokens)
- [ ] repo-baseline `plan` reviewed; after the harness pull request is merged, `--apply` run and `verify` all PASS
- [ ] Dependabot alerts and updates on; `dependabot.yml` merged; the update jobs ran
- [ ] Auto-merge left off in `updates.yml` (or, if chosen: "Allow auto-merge" on and in baseline.toml)
- [ ] Reader token expiry dates noted; GitHub App considered for the team
- [ ] Tier variables set to match what was bought
- [ ] Rollout dates set from the real backlog counts
- [ ] Harness pull request merged, "Final verdict" green on the default branch
- [ ] "Final verdict" is the only required check
- [ ] advisory-watch first run done by hand after Teams is connected (1.7); its post read
- [ ] After the first nightly: GH-ACCESS baseline reviewed and `baseline_recorded_at` committed to `.harness/accepted-access.yml` before the second night
- [ ] Teams Workflows webhook created by the channel owner
- [ ] UptimeRobot heartbeats, production SMS monitor, exposure keyword monitors (optional)

Part 2, Azure (script or by hand)
- [ ] Roles checked (2.1); Bicep CLI installed
- [ ] Workspace created (A)
- [ ] Activity Log export on every app subscription (B1); Entra AuditLogs export (B2)
- [ ] Action groups and identity rules deployed, rules enabled (C)
- [ ] Identity `id-harness-github`, one federated credential with the subject read from GitHub (E1)
- [ ] Table, DCR, Grafana dashboard, harness rules; Monitoring Metrics Publisher on the DCR only (D)
- [ ] Escalation Logic App, its two roles, wait tested (C2, optional)
- [ ] Six Azure variables set (E2)
- [ ] `HarnessResults_CL` rows seen with the KQL in 2.11
- [ ] Teams Logic App green on a test
- [ ] Basic-auth publishing off on every app and slot; PR-07-BASICAUTH green

Part 3, Dashboard
- [ ] Grafana dashboards `security-harness-action`, `security-harness-health` and `security-harness-activity` open with their tiles, and the links between them work
- [ ] Team has read access
- [ ] Offline dashboard downloaded and opened once

Part 5, Fire drill
- [ ] Every plant blocked by its gate; scanner-native suppressions refused; the default branch passes
- [ ] Nightly and watch run by hand
- [ ] Feed outage gives ERROR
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
| `HARNESS_AZURE_SCHEMA` | Variable | Repo | For Azure (3.3.0) | same | `schemaVersion` output (3) |
| `TEAMS_WEBHOOK_URL` | Secret | Environment `harness-main` | Required when Azure is not set up (Part 1); recommended otherwise | pr-gate notify, watch, nightly | Teams Workflows URL |
| `HEARTBEAT_URL` | Secret | Environment `harness-main` | Optional | nightly | `https://heartbeat.uptimerobot.com/...` |
| `ADVISORY_WATCH_HEARTBEAT_URL` | Secret | Environment `harness-main` | Optional | watch | `https://heartbeat.uptimerobot.com/...` |
| `BASELINE_TOKEN` | Secret | Environment `harness-main` (a repo secret works too; 1.2) | Recommended | nightly GH-BASELINE, EST-07 and GH-ACCESS; HX-VERSIONS reads its expiry | One fine-grained token, all **Read**: Administration, Metadata, Variables, Environments, Actions, Issues, Contents, Webhooks, Code scanning alerts, Secret scanning alerts, Dependabot alerts; on an organisation repo also organisation Administration (1.2) |
| `ESTATE_READER_TOKEN` | Secret | Environment `harness-main` (or repo) | Optional | nightly EST-07 (first when set); HX-VERSIONS reads its expiry | Only for a separate alerts token: Dependabot, code and secret scanning alerts: Read |
| `GITHUB_TOKEN` | Automatic | Job | Always | all | Set by GitHub; read-only per job |

Azure deployment settings (not GitHub settings): the answers in `harness/azure/setup.env`
(from `setup.env.example`), or by hand copies of `harness/azure/alerts/main.parameters.example.json`
and `harness/azure/results/main.parameters.example.json`. All three real files are gitignored. The Teams
webhook URL for Azure is asked for hidden (script) or read into a temporary parameters file that only
you can read and that is deleted after the deploy (by hand, 2.6). It is never on the command line and
never saved in `setup.env`.
