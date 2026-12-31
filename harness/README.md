# Security harness: operator guide

This folder and `.github/` hold the security harness. What GitHub Actions runs is in `.github/`
and `harness/github/`; what is deployed to Azure is in `harness/azure/`, split by part: core
(`core/`, `notify/`: the results table, the identities, the action groups), github (`github/`: the
harness alert rules and dashboards, redeployed by every upgrade) and Azure and Entra (`estate/`: the
starter kit the team owns after install).

**Start with the Setup and usage guide**: [docs/USING.md](docs/USING.md) (how to use the harness),
[docs/SETUP-GUIDE.md](docs/SETUP-GUIDE.md) (how to set it up), the local page
`harness/setup-guide/index.html` built from both (open it from disk; it works offline and holds this
page too), and the Claude Code skill `/harness-setup` (the whole setup step by step, GitHub then Azure, and "how do I ..."
questions: `/harness-setup how do I add a suppression?`). Why the Azure part is split this way is in
[docs/DECISIONS-3.4.md](docs/DECISIONS-3.4.md). This page is the operator reference the guide links to.

<a id="what-runs-when"></a>

## 1. What runs when

| Workflow | When | What it checks | Blocks merges? |
| --- | --- | --- | --- |
| `pr-gate` (called by `gate` here, by the caller in a product repo) | Every pull request (the light check on any base branch; the full gate into `main`, the default branch, and the branches in `HARNESS_GATE_BRANCHES`), every push to `main` | Secrets (Gitleaks, key files: .pfx, .p12, .jks, .keystore, .key, .publishsettings, and .pem or .snk holding a private key), Semgrep CE (PR-02), the harness's own Semgrep rules (PR-02-HX) and the ABP guard, build with NuGet Audit and the security analysers, xUnit unit tests (PR-06), the example security tests and yours in their own job (PR-06-SEC), Checkov and the basic-auth guard on `infra/`, SDK currency, workflow hardening, the harness's own tests (HX-SELFTEST), actionlint (HX-ACTIONLINT) and ShellCheck on its shell scripts (HX-SHELLCHECK, new findings block), all only in this repo. Dependency review in Tier 1. 4.0.0: npm and yarn audit (PR-01-JS), the app starts (PR-10), package licences from the build's SBOM (PR-11), agent pull requests (HX-BOTPR, in the policy job); an agent's pull request always gets the full gate, draft or not. | Yes, through the single required check "Final verdict" |
| `codeql` | Pull requests, pushes to `main`, Mondays 01:41 UTC | CodeQL for C#, and JavaScript and TypeScript when the repo holds any, `build-mode: none`. Only when `HARNESS_CODE_SECURITY` is `true`. | Yes when `HARNESS_CODE_SECURITY` is `true` (a public repo, or Code Security bought): repo-baseline adds a `code_scanning` rule to the default-branch ruleset (CodeQL, security alerts high or higher, alerts at error level). GitHub then also holds the merge while the CodeQL analysis is in progress. Without Code Security there is no such rule and CodeQL does not run. |
| `repo-watch` | **Every 4 hours: cron `17 */4 * * *`** (00:17, 04:17, 08:17, 12:17, 16:17 and 20:17 UTC) in product repos; once a day (05:17 UTC) in the harness repo itself, whose repo watch never pages (its `estate-watch` does); and by hand | New advisories in CISA KEV, Fortinet PSIRT, MSRC, .NET, ASP.NET Boilerplate and the GitHub Advisory Database that match the product's `.harness/stack-manifest.yml` (required in a product repo; the harness repo has its own `.harness/stack-manifest.yml` since 3.4.0; `harness/github/advisory-watch/stack-manifest.yml` is the full example). A vendor-managed component's advisory (`managed_by: vendor`) is informational unless KEV or customer action is required; an estate component (`scope: estate`) is skipped here and tracked once, KEV pages included, by the harness repo's `estate-watch` (`harness/github/advisory-watch/README.md`) | No |
| `repo-nightly` | 00:23 UTC (off the hour, because GitHub delays scheduled runs at the start of an hour), and by hand | KEV full sweep of the repo's own components (EST-01), .NET currency (EST-02), dependency rescan of `main` (EST-06), Dependabot and GHAS alerts (EST-07), repo settings drift (GH-BASELINE), who can access the repo (GH-ACCESS), the watch heartbeat (AW-HEARTBEAT), versions and updates (HX-VERSIONS), merges that had no real gate run (GH-GATEPROOF). 4.0.0: what nothing covers (HX-COVERAGE), flaky tests (HX-FLAKY), the app starts on the default branch (EST-10), self-improvement misuse also while it is off (HX-SELFIMPROVE), and with `HARNESS_FINDING_ISSUES` set to `on` one issue per finding and a backlog issue on Mondays. No Azure read: it logs in only to write its rows. | No |
| `estate-github` (harness repo only) | 00:53 UTC, and by hand | Once for the whole estate, no Azure login for checks: KEV sweep of the shared services in the harness repo's manifest (EST-01-ESTATE), every estate component a product repo lists is watched (EST-09), organisation owners, members, apps, two-factor and base permission (GH-ORG, optional), every harness release tag is a reviewed main commit and an attested image (HX-RELEASE), the estate watch heartbeat (AW-HEARTBEAT-ESTATE) | No |
| `estate-azure` (harness repo only) | 01:23 UTC, and by hand | The only job with the read-only Azure identity (`harness-estate` environment, default branch only): Entra and Activity Log exports in place and rows arriving (EST-08). Optional: FortiGate configuration diff (EST-04), deployed runtime and hash (EST-05). A separate report job sends the rows, so a broken Azure read login shows as ERROR here and hides nothing elsewhere | No |
| `estate-watch` (harness repo only) | Every 4 hours: cron `47 */4 * * *`, and by hand | New advisories for the shared services (`scope: estate`: Entra ID, Azure services, the FortiGate, GitHub Actions) in the harness repo's `.harness/stack-manifest.yml`, once for every repo; its KEV matches page (W-6) | No |
| `dependabot-auto-merge` | Dependabot pull requests to `main` | Labels every Dependabot pull request (security-update or routine-update). Merges nothing while every update job's `auto_merge` is `off` (the default); otherwise turns on auto-merge for allowed patch or minor updates. See section 10. | No; it relies on "Final verdict" |
| `full-scan` (Full security scan) | By hand only (Actions > Full security scan (run by hand) > Run workflow); never scheduled, never on a pull request | Secrets in every commit of every branch and tag, and every current-code check above over the whole tree. A digestible report: headline, "do this first", findings by severity and area. See [Full security scan](#full-security-scan). | No; informational |
| `ghcr-cleanup` (harness repo only) | Sundays 03:41 UTC, and by hand | Lists `ci-<commit>` images of this repo's package older than 30 days (all tags `ci-*`, not pinned by a `v*` release, never untagged versions). Never deletes: the package admin deletes from a laptop ([GHCR housekeeping](#ghcr-housekeeping)), so this repo keeps the Write role on the package. Stops when the protected release digests are not complete. An old package under another name is not touched: delete it in its package settings. | No |
| `self-improve` (4.0.0, off by default) | Mondays 03:41 UTC (the scan and the health check), a finished gate run, issue labels and `/snooze` or `/wontfix` comments, agent pull requests, and by hand. Every job is skipped unless the repo variable `HARNESS_SELF_IMPROVE` is exactly `on` and `.harness/self-improve.yml` says `enabled: true` | Finds gaps and breakages (HX-COVERAGE, failing Dependabot pull requests, checks in ERROR, deprecations, flaky tests, drills), opens one issue per root cause, and with a go-ahead has an AI plan, write and review the fix; the full gate runs until it is green, then people review a ready pull request. The repo nightly's HX-SELFIMPROVE checks for misuse. [SELF-IMPROVEMENT.md](docs/SELF-IMPROVEMENT.md) | No; people always approve and merge. Its pull requests pass "Final verdict" like any other, and HX-BOTPR judges them |
| `drills` (harness repo only, 4.0.0) | The 3rd of each month 04:41 UTC, and by hand | The live drills (T3) on the test repos in `HARNESS_DRILL_REPOS`, one Azure row per drill; a drill that is not blocked turns the run red and raises SI-5 ([TESTING.md](docs/TESTING.md)) | No |
| Harness alert rules (`harness/azure/github/alerts.bicep`) | Every 5 to 15 minutes, or hourly, in Azure | KEV pages (W-6), missed runs of the five scheduled workflows, the gate failing or missing on main, findings opened, items overdue, monitoring changed (W-4); self-improvement SI-1 to SI-5 (4.0.0: a guard violation, misuse, a limit reached, a missed weekly run, a drill not blocked) | No; they page or post to Teams |
| Azure and Entra rules (`harness/azure/estate/`, the team's after install) | Every 5 to 15 minutes, in Azure | Privileged roles, credentials on apps, app changes outside the pipeline, the Activity Log export changed (W-4c), users and guests, role assignments, Key Vault access, and optionally VPN sign-ins (V-0 to V-6b) | No; they page or post to Teams |

### Workflows

The name is what the Actions tab shows. A product repo sees its caller's name (from
`harness/templates/caller/`); the shared workflow it calls runs inside that caller's run.

| File | Shown as | Runs when | Where | Required? |
| --- | --- | --- | --- | --- |
| `pr-gate.yml` | Security gate (shared, called by product repos); a product caller shows "Security gate (pull requests and main)" | Called by the gate caller: every pull request to `main`, every push to `main` | Product repos (caller), and the harness repo through `gate.yml` | Yes: its `verdict` job is the required check "Final verdict" |
| `gate.yml` | Security gate: harness repo (pull requests and main) | Pull requests and pushes to `main` of the harness repo | Harness repo only | Yes, in the harness repo |
| `repo-nightly.yml` | Repo nightly check (main, settings, updates) | 00:23 UTC, and by hand | Product repos and the harness repo | Yes (scheduled; never blocks a merge) |
| `repo-watch.yml` | Repo advisories watch (every 4 hours) | Every 4 hours in a product repo, once a day in the harness repo, and by hand | Product repos and the harness repo | Yes (scheduled; never blocks a merge) |
| `estate-github.yml` | Estate nightly check (GitHub, harness repo) | 00:53 UTC, and by hand | Harness repo only (not reusable) | Yes in the harness repo (scheduled; never blocks a merge) |
| `estate-azure.yml` | Estate nightly check (Azure, harness repo) | 01:23 UTC, and by hand (default branch only) | Harness repo only (not reusable) | Yes in the harness repo once `setup.sh core-reader` ran |
| `estate-watch.yml` | Estate advisories watch (every 4 hours, harness repo) | Every 4 hours, and by hand | Harness repo only (not reusable) | Yes in the harness repo (scheduled; never blocks a merge) |
| `codeql.yml` | CodeQL code scan | Pull requests, pushes to `main`, weekly | Product repos and the harness repo | Optional: runs only when `HARNESS_CODE_SECURITY` is `true` |
| `dependabot-auto-merge.yml` | Dependabot auto-merge (optional) | Dependabot pull requests | Product repos and the harness repo | Optional: labels only; merges nothing while every `auto_merge` is `off` (the default) |
| `full-scan.yml` | Full security scan (shared, called by product repos); a product caller shows "Full security scan (run by hand)" | By hand only | Product repos (caller) | Optional, informational |
| `full-scan-harness.yml` | Full security scan: harness repo (run by hand) | By hand only | Harness repo only | Optional, informational |
| `release.yml` | Release a harness version (harness repo only) | By hand, two steps, each approved in `harness-release` | Harness repo only | Needed for a release |
| `ghcr-cleanup.yml` | Clean up test images (harness repo only) | Sundays 03:41 UTC, and by hand (lists only) | Harness repo only | Optional |
| `self-improve.yml` | Self-improvement (harness) | Weekly on Mondays, on gate runs, issue events and agent pull requests, and by hand (`task`: scan, manual, report, health) | Product repos (caller `harness/templates/caller/self-improve.yml`) and the harness repo | Optional, 4.0.0, off by default |
| `drills.yml` | Scheduled drills (monthly, harness repo) | The 3rd of each month, and by hand (`only`) | Harness repo only (not reusable) | Optional: needs the environment `harness-drills` and test repos |

### What each check protects against

One row per check in `harness/config/checks.yml`, grouped. Details per check: [docs/CHECKS.md](docs/CHECKS.md).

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
| Vulnerable npm packages | Shipping an npm or yarn package with a known High or Critical vulnerability | Pull requests (optional) | <sub>npm audit, `PR-01-JS`</sub> |
| Package licences | Shipping a package whose licence is denied, copyleft or unknown | Pull requests (optional) | <sub>SBOM licence scan, `PR-11`</sub> |
| Known exploited vulnerabilities | Running software with a vulnerability attackers are exploiting now (CISA KEV) | Nightly | <sub>CISA KEV, `EST-01`</sub> |
| .NET runtime and SDK version | Running or building on a .NET version that no longer gets security fixes | Nightly | <sub>.NET release feed, `EST-02`</sub> |
| Vulnerable packages on main | New advisories for packages already merged to main | Nightly | <sub>NuGet Audit, `EST-06`</sub> |
| Open GitHub security alerts | Dependabot, secret scanning and code scanning alerts left open past their due date | Nightly | <sub>GitHub security alerts, `EST-07`</sub> |
| New advisories for our stack | A new advisory for software we run going unnoticed for days | Every 4 hours (optional) | <sub>Advisory feeds, `repo-watch`</sub> |
| Known exploited vulnerabilities (shared services) | A shared cloud or network service (Entra ID, FortiGate, App Service) with a vulnerability attackers are exploiting now | Nightly, harness repo | <sub>CISA KEV, `EST-01-ESTATE`</sub> |
| New advisories for our shared services | A new advisory for a shared cloud or network service going unnoticed for days | Every 4 hours, harness repo (optional) | <sub>Advisory feeds, `estate-watch`</sub> |
| **Code** | | | |
| Build and .NET security analysers | Code that does not build, and unsafe code the .NET security analysers find | Pull requests | <sub>.NET analysers, `PR-01-CA`</sub> |
| Code security scan (community rules) | Injection, unsafe APIs and hard-coded secrets in C# code | Pull requests | <sub>Semgrep, `PR-02`</sub> |
| Code security scan (harness rules) | High-confidence unsafe patterns such as raw SQL built from strings in EF Core | Pull requests | <sub>Semgrep, `PR-02-HX`</sub> |
| ABP framework rules | ABP application services that anyone can call without an authorization check | Pull requests | <sub>Semgrep, `PR-05`</sub> |
| Shell script problems | Unquoted variables, unsafe expansions and other shell bugs in the harness's own scripts | Pull requests (harness repo only) | <sub>ShellCheck, `HX-SHELLCHECK`</sub> |
| **Tests** | | | |
| Unit tests | Merging code that breaks the unit tests | Pull requests (optional) | <sub>xUnit, `PR-06`</sub> |
| Security tests | Endpoints open without login, data leaking between tenants, template secrets in config and unsafe production settings | Pull requests | <sub>xUnit, `PR-06-SEC`</sub> |
| The app starts | A dependency update or agent change that builds and passes the tests but stops the app from starting | Pull requests (optional) | <sub>Startup smoke test, `PR-10`</sub> |
| The app starts (nightly) | A merged change that stops the app from starting, found the same night | Nightly (optional) | <sub>Startup smoke test, `EST-10`</sub> |
| Flaky tests | Tests that pass and fail on the same code, and quarantined tests left quarantined past their date | Nightly (optional) | <sub>Test result history, `HX-FLAKY`</sub> |
| **Infrastructure** | | | |
| Azure infrastructure settings | Insecure Azure settings in the Bicep files, such as open network access or missing encryption | Pull requests (optional) | <sub>Checkov, `PR-07`</sub> |
| Basic-auth publishing on web apps | Web apps that accept deployments with a username and password | Pull requests (optional) | <sub>Bicep guard, `PR-07-BASICAUTH`</sub> |
| Container files | Containers that run as root, privileged or with the host's Docker socket, and images that can change under the same name | Pull requests (optional) | <sub>Checkov and compose rules, `PR-07-DOCKER`</sub> |
| Firewall configuration changes | Unreviewed changes to the FortiGate configuration | Nightly, harness repo (Azure) (optional) | <sub>FortiGate config diff, `EST-04`</sub> |
| Deployed app runtime and package | A deployed app that differs from what the pipeline built | Nightly, harness repo (Azure) (optional) | <sub>Azure App Service, `EST-05`</sub> |
| Sign-in and Azure activity logs arriving | The Entra and Azure activity alerts going quiet because a log export was deleted, redirected or stopped | Nightly, harness repo (Azure) (optional) | <sub>Azure Monitor diagnostic settings, `EST-08`</sub> |
| **Pipeline and exceptions** | | | |
| .NET SDK version | Building with a .NET SDK that no longer gets security fixes | Pull requests | <sub>global.json check, `PR-09`</sub> |
| Security gate wiring | A workflow change that weakens or skips the security gate | Pull requests | <sub>Workflow check, `WF-01`</sub> |
| Workflow hygiene | Unpinned actions, broad token permissions and other risky workflow settings | Pull requests | <sub>Workflow check, `WF-02`</sub> |
| Switched-off or ignored scanners | Scanner ignore files and NuGet Audit settings that hide findings | Pull requests | <sub>Suppression audit, `HX-SUPPRESS`</sub> |
| Agent pull requests cannot weaken the gate | A bot or AI agent pull request that edits workflows or settings, or weakens a check, to get its change through | Pull requests | <sub>Harness agent guard, `HX-BOTPR`</sub> |
| Repository settings | Branch rules, required checks and security settings drifting from the baseline | Nightly | <sub>repo-baseline, `GH-BASELINE`</sub> |
| Who can access the repos | A new admin, deploy key, webhook, app or self-hosted runner going unnoticed | Nightly | <sub>GitHub access inventory, `GH-ACCESS`</sub> |
| Merges went through the real security gate | A merge let through by a fake Final verdict check, [skip ci], or a cancelled or deleted gate run | Nightly | <sub>GitHub Actions runs, `GH-GATEPROOF`</sub> |
| Code and files no check covers | A new language, package ecosystem, infrastructure or pipeline file type arriving with no check that looks at it | Nightly | <sub>Coverage inventory, `HX-COVERAGE`</sub> |
| Who can access the organisation | A new organisation owner, a wider base permission, two-factor switched off or a new organisation-wide app going unnoticed | Nightly, harness repo (optional) | <sub>GitHub organisation inventory, `GH-ORG`</sub> |
| Harness self-test | A harness change that breaks the harness's own tests | Pull requests (harness repo only) | <sub>pytest, `HX-SELFTEST`</sub> |
| Workflow file errors | Broken workflow and caller template files in the harness | Pull requests (harness repo only) | <sub>actionlint, `HX-ACTIONLINT`</sub> |
| Advisory watch is running | New advisories going unnoticed because the advisory watch stopped | Nightly | <sub>Heartbeat, `AW-HEARTBEAT`</sub> |
| Tool versions and updates | Scanners and actions falling behind, and dependency updates not running | Nightly | <sub>Versions check, `HX-VERSIONS`</sub> |
| Self-improvement is safe and healthy | Agent activity while switched off, a go-ahead from someone not allowed, a merge by a harness identity, or a cap reached unnoticed | Nightly (optional) | <sub>Self-improvement controller, `HX-SELFIMPROVE`</sub> |
| Shared services all watched | A shared service a product repo depends on that no advisory watch covers | Nightly, harness repo | <sub>Stack manifests, `EST-09`</sub> |
| Harness releases are genuine | A harness release tag that points at an unreviewed commit or an image the release workflow did not build | Nightly, harness repo | <sub>releasecheck verify, `HX-RELEASE`</sub> |
| Estate advisory watch is running | New advisories for the shared services going unnoticed because the estate watch stopped | Nightly, harness repo | <sub>Heartbeat, `AW-HEARTBEAT-ESTATE`</sub> |
<!-- end generated:check-table -->

The watch cadence is one value: the cron line in the product repo's own
`.github/workflows/repo-watch.yml` caller (`17 */4 * * *` in the template). If you change it, change `max_hours_since_success` in `.harness/estate.yml` (`harness/config/estate.yml`
in the harness repo) and the UptimeRobot
heartbeat interval to match. Today the heartbeat limit is 10 hours: two missed runs plus slack.

The watch covers the outside world (new advisories). The nightly covers your own estate (what you
run, how it is configured). They stay separate so that a slow or broken feed never delays the
estate checks, and the other way round.

NVD asks clients not to poll more often than every 2 hours. At every 4 hours the watch respects
that without any extra throttling.

Identity and Azure control-plane changes are not checked by GitHub. They are alerted in Azure,
within minutes, by the Azure and Entra rules (`harness/azure/estate/`). Only the harness repo's
`estate-azure` job reads Azure, with its own read-only identity, to check that the log exports those
rules depend on are still in place (EST-08); product repos hold no identity that can read Azure or
the directory.

<a id="reading-the-results"></a>

## 2. Reading the verdict

Start with the pull request's checks list. Each scan job applies the verdict's rules to its own
checks (`harnesslib job-status`), so the job that found the problem is red:

<!-- generated:job-table from harness/config/checks.yml by `python -m harnesslib.checktable`; do not edit by hand -->
| Job | Checks | <sub>Ids</sub> |
| --- | --- | --- |
| Secrets and private keys in code | Secrets in code, Private key files | <sub>`PR-04`, `PR-04-KEYS`</sub> |
| Code security scan (injection, unsafe patterns) | Code security scan (community rules), Code security scan (harness rules), ABP framework rules | <sub>`PR-02`, `PR-02-HX`, `PR-05`</sub> |
| Build, vulnerable packages and unit tests | Vulnerable packages (High, Critical), Build and .NET security analysers, Vulnerable packages (Moderate), Unit tests, Package licences | <sub>`PR-01`, `PR-01-CA`, `PR-01-MED`, `PR-06`, `PR-11`</sub> |
| Security tests (access, tenants, secrets) | Security tests | <sub>`PR-06-SEC`</sub> |
| Azure infrastructure settings | Azure infrastructure settings, Basic-auth publishing on web apps, Container files | <sub>`PR-07`, `PR-07-BASICAUTH`, `PR-07-DOCKER`</sub> |
| Pipeline safety and .NET version | .NET SDK version, Security gate wiring, Workflow hygiene, Switched-off or ignored scanners, Agent pull requests cannot weaken the gate | <sub>`PR-09`, `WF-01`, `WF-02`, `HX-SUPPRESS`, `HX-BOTPR`</sub> |
| Harness self-test (this repo only) | Harness self-test, Workflow file errors, Shell script problems | <sub>`HX-SELFTEST`, `HX-ACTIONLINT`, `HX-SHELLCHECK`</sub> |
| npm and yarn audit (PR-01-JS) | Vulnerable npm packages | <sub>`PR-01-JS`</sub> |
| App starts (PR-10) | The app starts | <sub>`PR-10`</sub> |
| New dependencies review (needs GitHub Code Security) | New dependencies review | <sub>`PR-03`</sub> |
<!-- end generated:job-table -->

On a **draft** pull request (callers with `draft-quick-checks: true`) only the secrets,
Semgrep and workflow and policy jobs run; the other checks read "not run: draft" and the verdict
is `DRAFT`, never a pass. The caller's verdict job then reports as "Draft verdict" (green when
the quick checks pass, red when they find something), and the required "Final verdict" waits as
"expected" until the full run (3.3). Mark the pull request ready for review to run the full gate
(SETUP-GUIDE 1.13).

**Light check on every pull request, full gate where you choose (3.4.0).** Every pull request runs
at least the light check, whatever its base branch: the same quick checks a draft runs (secrets and
key files, Semgrep, workflow and policy guards). It cannot be switched off. The full gate runs on
pull requests into the default branch, always, and into the branches in the repo variable
`HARNESS_GATE_BRANCHES` (comma separated names or GitHub globs such as `feature/**`; not set means
`main`; `repo-baseline init` asks and `plan --apply` sets it). A pull request into any other branch
gets the light check only: pr-gate's first job ("Gate mode") says which mode ran and why, for
example `light: base feature/x not in HARNESS_GATE_BRANCHES`, the skipped checks read "not run:
light (base branch not in HARNESS_GATE_BRANCHES)", and the caller reports "Draft verdict" (green or red), never "Final verdict". Pull requests
into `main` behave exactly as before. A full run into a listed branch reports "Branch verdict" (pass
or fail, the same report): only a pull request into the default branch (or a push) can report the
required "Final verdict", so nothing from a feature-branch pull request can satisfy the default
branch's ruleset, re-run or not. The name comes from the event payload alone (base branch against
the repository's default branch). CodeQL still runs on pull requests into `main` only.

A job is red when one of its checks would block, or could not finish (ERROR). It stays green
with a warning when the check's gate is still in warn mode. Findings show as annotations with the
file and line where the tool gives them. Findings at the same file and line share one annotation.
GitHub shows at most 10 errors and 10 warnings per step (the harness caps a job at 50), so the job
summary and the verdict summary hold the full list. Annotations name the rule, the file
and the test. They never quote the matched code or a test's assertion message.

**The pull request comment.** After the verdict, the `Post results to the pull request` job posts one
comment on the pull request and edits it on every push (it finds its own comment by the hidden
marker `<!-- harness-verdict -->`). It starts with the verdict, then a table of the blocking
checks: what is wrong in plain language, where (file and line, at most 10 per check, then "+N
more"), and how to fix it. Each check links to its job log. Then the checks that could not run
(ERROR), the warnings with the date each starts blocking, and every check in one table grouped as
Secrets, Dependencies, Code, Tests, Infrastructure, Pipeline and exceptions (Check, Protects
against, Mode, Result; the harness's own internal checks collapsed unless one fails). It never
decides anything: "Final verdict" does.

- **Passed with warnings** (3.3). A pass with warned checks reads "PASSED WITH n WARNINGS: nothing
  blocks yet", with the warnings table open. The "Final verdict" check gets one warning annotation per
  warned check, and the comment job adds the yellow label `harness: warnings` (repo-baseline
  creates it) and removes it once the pull request has no warnings or something blocks. In Azure
  the check rows of a passed verdict carry `warnings`, the number of warned checks (schema 2).
- **Run history** (3.3). The comment shows the latest run in full. Each earlier run is its own
  collapsed line, newest first: time, commit, draft (quick checks) or full checks, the result, and
  the findings new and fixed since the run before (only checks that ran in both runs are
  compared, so a draft never reads as everything fixed). Opening it shows that run's tables as
  they were. A run cancelled by a newer push writes nothing, and a run never overwrites a newer
  one (each run's hidden state carries its run id). One comment holds at most 65,536 characters:
  near that, the oldest runs keep only their summary line, with a note. The hidden state holds
  short hashes of the findings, never their text.

- Fix text comes from `harness/config/fix-hints.yml`, by rule id, test name, reason or check id.
  Add a hint there (a reviewed change, like any harness config).
- Failed tests (PR-06, PR-06-SEC) show the test name, the first 300 characters of the assertion
  message and the file and line from the stack trace. No hint is needed for your own tests:
  write the assertion message as the fix instruction (`harness/github/pr-gate/PR-06-SEC-security-tests/README.md`).
- No secret values: Gitleaks findings show the rule and file:line only. Values in assertion
  messages that look like secrets (after `password`, `key`, `secret`, `token`; quoted values
  with letters and digits; long opaque strings) are replaced with `[redacted]`.
- Dependabot pull requests get the comment too, in update wording ("this update brings in a
  package with a known High vulnerability ..."). GitHub gives Dependabot runs a read-only token
  and says the workflow's `permissions` can raise it; the job asks for `pull-requests: write`
  (VERIFY on the first Dependabot pull request). If the token stays read-only, the comment goes
  to the job summary, as for a fork.
- Pull requests from forks get a read-only token, so the same text goes to the job summary
  instead. The job does not fail. The same happens when the token cannot write for any reason.
- The job needs `actions: read` for the job log links (without it the links point to the run)
  and `pull-requests: write` for the comment. It reads no secrets. With a pinned harness image
  (every product repo) it checks nothing out. In the harness repo it runs the harness of the pull
  request's **base commit** (a checkout of `harness/` at the base, copied to `$RUNNER_TEMP` away
  from the run archive; never the pull request's tree or the image the gate built from it): since
  4.0 a pull request from `harness-si/` is written by an agent, so no code from a pull request runs
  beside this write token (SEC10-5). The run archive the verdict job wrote is read as data. A pull
  request that changes the archive format or `bin/archive-digest.sh` can make this display-only job
  say the verdict did not finish; the verdict itself is not affected. The token goes to the harness
  step (it pulls the scanner mirror, which may be private) and to the posting step.
- In the harness repo, a pull request into a branch other than the default branch gets no comment:
  that base is not reviewed code, so its harness is not run beside the write token. The verdict and
  its job summary are the same; only the comment is not posted.
- What each kind of row says:
  - A vulnerable package (PR-01, PR-01-MED) names the project that brings it in, and whether it
    is a direct or a transitive reference. PR-03 names the package, version, advisory and the
    manifest file from the dependency review step.
  - WF-01 and WF-02 give a fix for the exact problem (continue-on-error on the verdict job,
    pull_request_target, a harness call at a branch, an unpinned action, and so on).
  - A failed build (PR-01-CA ERROR `build_failed`) lists the first compile errors with file and
    line under "Could not run".
  - A check with no result says so ("No result: the job that runs this check did not report it"),
    not the text of a finding.
  - **Results changed after they were sealed.** When code in the pull request (a test, a build
    step, an MSBuild target) changed the harness's result files or job outputs, HX-RESULTS blocks
    with its own section: "blocked on purpose", what to remove, and that a re-run does not help.
    The checks of that job are listed as "not counted", never as findings, and block whatever
    their rollout mode. A job that crashed before it sealed its results says "published no seal"
    instead, which a re-run fixes.
  - **Blocks soon.** Within 14 days of a `warn-until` or `backlog_blocks_from` date, a warn gate
    that has findings in this run gets a line at the top: "In 13 days (2026-12-28) PR-07-BASICAUTH
    will block: 2 existing findings". The same line is in the run summary and an annotation. A
    dated baseline that expires within 14 days is listed too (HX-POLICY then blocks every pull
    request). The nightly run lists the same dates as annotations (it cannot see pull request
    findings). See [section 5](#rollout-dates) for what to do.
- The "how to read this" link points at this README in the harness repo at the release the run
  used (`<harness repo>/blob/v<version>/harness/README.md`), not at the product repo, which has no
  copy of it.
- No AI is involved. Anyone with Copilot can also use GitHub's built-in "Explain error" on a
  failed job.
- Where the same summary is: the run's **Summary** page, under the "Results and fix-it summary"
  job and the caller's "Final verdict" job (job summaries), plus one annotation per blocking check
  on the "Final verdict" check.
  The check run's own "output" field (the Checks API) stays empty: writing it needs
  `checks: write` on the caller's `verdict` job, which every product repo would have to add, so
  it is not done.

Only "Final verdict" is required. It reads the result files, not the job colours, so it also fails on a
missing result, a skipped test or a crashed job.

Then open the run's **Summary** tab. The `verdict` job writes one table, followed by the findings
of every check that did not pass (for example each failed security test under PR-06-SEC):

| Result | Meaning | What to do |
| --- | --- | --- |
| **PASS** | The check ran and found nothing it blocks on. | Nothing. |
| **BLOCK** (bold FAIL) | The check found something, and its gate is in blocking mode. | Fix it, or add a suppression (section 3). The response card for the check is in section 7. |
| WARN | The check found something, but its gate is still in warn mode. The table shows the date it starts blocking. | Fix it before that date. |
| **ERROR** | ERROR: could not run, not a pass. The check could not finish: a tool crashed, a feed was down, a token lacked permission. It is never treated as a pass. | Re-run the job. If it repeats, see `harness/docs/SETUP-GUIDE.md` section 7. |
| BASELINE | A first run recorded what exists today and compared nothing (GH-ACCESS `baseline_recorded`, a new advisory feed's `baseline_absorbed`). Shown as "baseline recorded"; no Teams post, the nightly or watch stays green (verdict exit 5), never a pass. Any FAIL or ERROR of the same run is shown instead, and any other check reporting BASELINE blocks. A lost state is never a baseline: it is ERROR. | Review what was recorded (the row's detail and the run archive), then for GH-ACCESS commit `baseline_recorded_at` as the detail says. |
| NOT_CONFIGURED | An optional estate module is switched off. It is left out of the overall status and listed by name. | Nothing, unless you meant to switch it on. |

The pull request's own copy of `harness/config/` and `.github/` decides how it is checked, except
for what the gate reads from the base commit. In a product repo whose settings folder (`.harness/`)
is in the repo, that is the scan scope, the dated baselines, the clock, the `enabled: false`
switches and (4.0.0-beta.6) the rollout modes. There, a pull request that loosens a mode in
`.harness/rollout.yml` (a later date, `warn`, `block-new`, an entry removed) and changes anything
else is still judged with the base commit's mode, so it cannot pass its own verdict that way. Only
a pull request that changes `rollout.yml` alone is judged with its new modes (it changes no code,
so it adds no finding), and the comment says so at the top ([rollout dates](#rollout-dates)).
This does not cover the harness repo itself or a team's copy of it: their modes are the running
harness's own `harness/config/rollout.yml`, which the pull request builds, so a change there is
judged with the pull request's own file. The backstop for that, and for the rest of those paths,
is the ruleset's **required code-owner review** (applied by repo-baseline) and, where installed,
the Integrity add-on: any change to them needs the owners' approval. Reviewers: read harness
changes as carefully as code changes.

Rules the verdict always applies:

- A check that did not report at all fails the verdict.
- A check that reports PASS with no tests run, or with skipped tests, fails the verdict.
- PR-06-SEC fails when no test project matches the security test patterns (`no_security_tests_found`).
- PR-06 is NOT_CONFIGURED (`no_unit_test_projects`, under "Not running in this repo") when the
  solution has no test project besides the security tests and the base commit had none either. A
  unit test project that the pull request removes fails PR-06 (`unit_test_project_removed`)
  instead (3.4.0). With `require_unit_tests: true` in
  `.harness/app.yml` it fails instead (`no_unit_tests_found`); set it in a repo that has unit tests.
- A failed build is PR-01-CA ERROR (`build_failed`); it blocks whatever PR-01-CA's rollout mode.
- An expired suppression or baseline fails the verdict (row `HX-POLICY`).
- The verdict exit codes: 0 pass, 1 blocking failure, 2 ERROR, 3 configuration error, 4 DRAFT
  (a draft pull request's quick checks passed; never a pass), 5 BASELINE (a first run recorded
  what exists; the nightly and the watch only).

Every run also uploads a **run archive** artefact: `harness-run-pr-gate-<run id>` for the PR gate
(one per run; a re-run replaces it), `harness-run-repo-nightly-<run id>-<attempt>` and
`harness-run-repo-watch-<run id>-<attempt>` for the nightly and the watch. It holds the raw result files, the findings files
(file, line and rule per finding; display only, they never decide), the verdict as JSON, the
report, and, for the nightly and the watch, the alert payloads, the delivery records and
`dashboard/dashboard.html`.

<a id="suppressions"></a>

## 3. Adding a suppression

Use this when a finding cannot be fixed yet. Secrets (PR-04) can never be suppressed: rotate them.
A key file that holds no secret (PR-04-KEYS) can stay only through a `key_file_allowlist` line
with its own PR-04-KEYS entry (table below).

1. Open `.harness/suppressions.yml` (`harness/config/suppressions.yml` in the harness repo).
2. Add an entry:

   ```yaml
   - id: EX-2027-001              # next free number
     check: PR-01                 # PR-01, PR-01-MED, PR-01-CA, PR-01-JS, PR-02, PR-02-HX, PR-03, PR-04-KEYS, PR-05, PR-06, PR-06-SEC, PR-07, PR-11 or EST-07 (see below)
     finding: GHSA-xxxx-xxxx-xxxx # the advisory (PR-01, PR-03, EST-07) or Checkov check (PR-07)
     nuget_advisory_url: https://github.com/advisories/GHSA-xxxx-xxxx-xxxx   # PR-01 and PR-01-MED: required
     severity: high                    # required: critical, high, medium or low
     reason: Why it cannot be fixed now.
     compensating_control: What reduces the risk meanwhile.
     owner: "[Dev lead]"
     approved_by: "[Security owner]"   # must not be the owner
     created: 2027-01-04               # required
     expires: 2027-02-03               # at most 7 days for critical, 30 high, 90 medium, 180 low (PR-05: 365)
   ```

3. Open a pull request. CODEOWNERS asks the security owner to review it.

   `approved_by` must differ from `owner`, but the harness compares the text as written: the role
   names `[Dev lead]` and `[Security owner]` pass even when `.harness/owners.yml` maps both to the
   same person. For a real second pair of eyes, give the two roles different people in `init`, and
   rely on the code owner review of the pull request that adds the entry.
4. The gate reads the file on every run and applies an active entry only where it has a way to:

   | check | finding | how it is applied |
   | --- | --- | --- |
   | PR-01, PR-01-MED | GHSA id, with `nuget_advisory_url` | `NuGetAuditSuppress` items (harnesslib nuget-props). An entry whose `severity` is lower than the advisory's own (`severity: low` on a Critical advisory) is not applied; the detail names it |
   | PR-03 | GHSA id | the dependency review action's `allow-ghsas` |
   | PR-07 | Checkov id (`CKV_AZURE_35`), or `CKV_AZURE_35:<resource>` for one resource | the failed check, or a `checkov:skip` comment for it, no longer counts |
   | EST-07 | the GHSA id of a Dependabot alert (open or dismissed), `code-scanning:<alert number>` for a dismissed code scanning alert, or `secret-scanning:<alert number>` for a secret scanning alert resolved other than as revoked | the alert no longer counts. An entry whose severity is lower than the alert's own (a KEV alert counts as critical) is not applied, and the detail names it. Secret scanning alerts have no severity and are not compared |
   | PR-06-SEC | `Class.Method` of a security test, or the name of a security test project, that the base commit has and the pull request does not | the removal is allowed (PR-06-SEC `security_test_removed`). Needs `approved_by`, someone other than the owner |
   | PR-06 | the name of a unit test project that the base commit has and the pull request does not | the removal is allowed (PR-06 `unit_test_project_removed`). Needs `approved_by`, someone other than the owner |
   | PR-01-CA | an analyser rule (`CA3001`), or `CA3001:src/App/Orders.cs` for one file | the analyser warning no longer counts, and HX-SUPPRESS accepts a `#pragma warning disable`, `[SuppressMessage]`, `NoWarn` or config severity for that rule (in that file) |
   | PR-05 | one method, `Namespace.Class.Method` | the method may be called without a login (PR-05 no longer reports it); each line of the login allowlist file (`anonymous_allowlist_file`) needs such an entry. May last up to 365 days, whatever its severity |
   | PR-02-HX | the finding's fingerprint (24 hex characters; `python -m harnesslib locked-findings <semgrep json>` prints ready entries) | that one Semgrep finding no longer counts, until the code on its line changes. Needs `approved_by` and `compensating_control`, severity `high` (30 days) or `critical` (7 days) |
   | PR-02 (4.0.0) | the finding's fingerprint (24 hex characters, `suppress_fingerprint` in the PR-02 findings) | that one community Semgrep finding no longer counts, until the code on its line changes. Never a locked rule's finding (only a PR-02-HX entry covers those). Needs `approved_by` |
   | PR-01-JS (4.0.0) | the GHSA id of an npm or yarn advisory | the advisory no longer counts in the audit. Needs `approved_by` |
   | PR-11 (4.0.0) | `nuget:<id>` or `npm:<name>`, optionally with `@<version>` | that package's licence finding no longer counts. Needs `approved_by` |
   | PR-04-KEYS | one repo-relative file path (no leading `/`, no `..`, no `*`), the same path as its `key_file_allowlist` line in `.harness/guard.yml` | the key file may stay. A `key_file_allowlist` line counts only while such an entry is active; a line without one fails HX-SUPPRESS and the file stays a PR-04-KEYS finding. An entry with no allowlist line lets nothing through. Needs `approved_by` |

   An entry for any other check fails HX-POLICY: an exception that is accepted but never applied
   would only look like one. Backlog for PR-02 and PR-07 goes in a dated baseline (rollout.yml
   `baselines`). Every entry stops applying by itself on the expiry date.
5. Fourteen days before expiry the entry appears under "Suppressions expiring soon" in the
   summary, the dashboard and the Azure dashboard. On the expiry date the verdict fails.

**Scanner-level suppressions do not count.** suppressions.yml is the only place for an
exception. Gitleaks runs with `--ignore-gitleaks-allow` and never reads the repo's
`.gitleaksignore`; Semgrep runs with `--disable-nosem`; a `checkov:skip` comment is a PR-07
finding unless an active PR-07 entry covers it. The checks in the lock table (section 5) always
block: a rollout.yml that puts them in any other mode is a configuration error.

**No file is skipped for its encoding or its attributes** (4.0.0-beta.5). Gitleaks and Semgrep read
bytes, so a file saved as UTF-16 or UTF-32 (a NUL next to every letter) matched no rule and passed as
clean, and git mode reads such a blob as binary. A `.gitattributes` in any folder could also hide
content: `-diff` or `binary` gives git mode no patch to read, and `working-tree-encoding` makes the
checkout write a UTF-8 file as UTF-16. Before any scanner runs, `python -m harnesslib scan-prep`
(PR-04 and the Semgrep job in the gate, the Full security scan, and `validate/run-local.sh` without
changing the repo) does this in the scanner's own throwaway checkout:

- writes `.git/info/attributes` with every content attribute unset (git reads it before any
  `.gitattributes`), and writes again the files a committed attribute had changed;
- rewrites every UTF-16 or UTF-32 file, whatever its name (by its byte order mark, or by where its NUL
  bytes sit), as UTF-8 in place, so dir mode and Semgrep read it; line numbers stay the same. A file
  whose name is not a text or source extension (a `.pfx`, a fixture) keeps its bytes, and its UTF-8
  copy goes with the next item's;
- writes a UTF-8 copy of every UTF-16, UTF-32 or NUL-holding text blob the commits in the range add or
  change (merge commits included), and Gitleaks scans those copies in a third run (`encoded`), mapped
  back to path and commit. Git mode reads no patch for a merge commit, so a file only a merge commit
  has (an evil merge) is copied as it is too;
- writes a copy without its NUL bytes of every tree file and range blob left as binary that holds
  NUL bytes (as the pre-commit hook scans staged binaries), so an ASCII secret in UTF-16 or UTF-32
  text padded to read as neither is still found. Real binaries give no finding: none in about 3,200
  tried with no name skipped (4.0.0-beta.5: fonts, Mach-O executables and libraries, png, jpg, gif,
  bmp, tiff, svg, pdf, woff, dll, exe, bin), tree and copies alike; a `.pfx` is found by its name, as
  before, once. Over 16 MiB only the printable runs of the copy are scanned; a binary whose printable text
  alone is over 16 MiB is ERROR naming the file (in the pull request's commits; everywhere on a full
  scan, where it fails the run and is listed under "Not checked" as "secrets in large binaries"). A
  secret the full scan finds in a copy of a current tree file counts as still in the current code. Every copy starts with a blank line of 64 KiB, longer than any binary signature Gitleaks'
  type check reads (`MZ` at the start, `ustar` at byte 257, the farthest at byte 32769), and the copy of
  a file whose name dir mode skips gets a name it reads (`deploy/settings.gz` is copied as
  `deploy/settings_gz.txt`): Gitleaks dir mode does not read a file whose name holds `.zip`, `.gz`,
  `.tar`, `.7z`, `.rar`, `.bz2`, `.xz`, `.zst`, `.br`, `.lz4`, `.sz`, `.s2` or `.zz` anywhere (so also
  `Directory.Build.targets` or `App.Browser.cs`), or ends in `.lz` or `.mz`, whatever it holds (Gitleaks lower-cases `İ` to `i`; a copy of a file
  whose name is not plain ASCII is renamed too). Other copies keep the file's path, so path-scoped rules read them as the file. No copy is skipped for its bytes or its
  name; the lines and the path reported are the file's own;
- writes such a copy, too, of every plain text tree file that starts like a binary (`MZ`, `%PDF`,
  `%!`, `PK`, `BZh`, `CWS`, `FWS`, `{\rtf`, `dex`, a control byte, `ustar` at byte 257 and the other
  signatures Gitleaks' type check reads) or whose name dir mode skips (`deploy/settings.gz` holding
  text, `Directory.Build.targets`). Dir mode skips such a file, so a secret in a `.env` whose first line
  is `MZ_BUILD=1`, or in such a text file, was not found in the tree. A secret both scans find counts once.

Git mode reads the patch of every commit in the range whatever the file's first bytes or its name:
it is what finds a text secret when a commit adds it. A blob git reads as binary (UTF-16, NUL bytes)
is found through its copy. Dir mode and the copies find a secret already in the tree.

PR-04, PR-02, PR-02-HX and PR-05 are ERROR without its manifest, and ERROR naming the file when a text
or source file the pull request changes holds NUL bytes and is no text encoding (save it as UTF-8; if
it is binary, give it a name that is not a text or source extension). A known limit: EBCDIC and other
code pages whose letters are not ASCII bytes hold no NUL, so scan-prep cannot tell them from text and
no scanner reads them. .NET source and config files are not saved that way in practice.

**No file is skipped for its name** (4.0.0-beta.5). Gitleaks' own default config skips 24 path
patterns in every scan: images (`.svg` too), fonts, office files, `.pdf`, `.bin`, `.exe`, any
`node_modules`, `bower_components` or vendor folder at any depth, lock files (`package-lock.json`,
`yarn.lock`, ...), library-style names (`bootstrap*.js`, `angular*.js`, ...) and any path holding
`gitleaks.toml`, so an `appsettings.json` under a folder named `node_modules` passed with a real secret.
The harness config (`PR-04-gitleaks/gitleaks.toml`) extends a vendored copy of the pinned version's
default rules (`PR-04-gitleaks/default/gitleaks.toml`, source and sha256 in its header) whose path
allowlist keeps only `.git`, in git, dir and encoded scans, the Full security scan, `run-local.sh` and
the local hook. A committed `node_modules`, library or lock file is scanned like any other file; a
false positive measured on real files is allowlisted in the harness config by rule and line shape,
never by path.
The vendored file writes upstream's 16 test values in the `gcp-api-key` allowlist as TOML strings with
the first letter escaped (4.0.0-beta.6): TOML reads the same allowlist, and GitHub secret scanning no
longer reports them as Google API keys in the harness repo or in the hook's `.githooks/gitleaks.toml`.
Every `.gitattributes`, at any depth, is agent-locked, and the coverage inventory reads only the root
one.

HX-SUPPRESS (the suppression audit, in the policy job, always blocking) fails on each of these,
anywhere in the repo, with the file and line:

| What it finds | Where | Would hide |
| --- | --- | --- |
| A `.gitleaksignore` file | any folder | PR-04 (Gitleaks) |
| A `.semgrepignore` file, nested ones included | any folder | PR-02, PR-02-HX and PR-05 (Semgrep) |
| A `.checkov.yaml` or `.checkov.yml` file | any folder | PR-07 (Checkov) |
| `<NuGetAudit>false</NuGetAudit>` | `.csproj`, `.vbproj`, `.fsproj`, `.props`, `.targets` | PR-01, PR-01-MED |
| `<NuGetAuditMode>direct</NuGetAuditMode>` (transitive packages unchecked) | same | PR-01, PR-01-MED |
| `<NuGetAuditLevel>` set to `moderate`, `high` or `critical` | same | PR-01-MED (and PR-01 at `critical`) |
| A NuGet Audit code (`NU1901` to `NU1904`, any `NU19xx`) in `<NoWarn>`, a `NoWarn="..."` attribute (for example on a `PackageReference`) or `<WarningsNotAsErrors>` | same | PR-01, PR-01-MED |
| `TreatAsLocalProperty` naming `NuGetAudit*`, `NoWarn`, `WarningsAsErrors`, `WarningsNotAsErrors` or `CustomAfterMicrosoftCommonProps` (it would override the gate's global properties) | same | PR-01, PR-01-MED |
| A `<NuGetAuditSuppress Include="...">` item whose URL is not the `nuget_advisory_url` of an active suppressions.yml entry | same | PR-01, PR-01-MED |
| `NuGetAudit`, `NoWarn`, `nowarn`, `WarningsNotAsErrors` or `CustomAfterMicrosoftCommonProps` in a response file | `.rsp` (`Directory.Build.rsp`, `*.rsp`) | PR-01, PR-01-MED |
| A security analyser rule (guard.yml `ca_security_rule_pattern`) set to `none`, `silent`, `suggestion` or `default` (`dotnet_diagnostic.CA3001.severity`), or excluded with `dotnet_code_quality.<rule>.excluded_symbol_names` | `*.editorconfig`, `*.globalconfig` | PR-01-CA (an active PR-01-CA entry for the rule accepts it) |
| A security analyser rule in `<NoWarn>`, `NoWarn="..."`, `<WarningsNotAsErrors>`, a rule set (`Action="None"`, `Hidden` or `Info`), a `#pragma warning disable` (`#Disable Warning` in VB) or a `[SuppressMessage]` (GlobalSuppressions.cs included) | MSBuild files, `.ruleset`, `.rsp`, `.cs`, `.vb` | PR-01-CA (an active PR-01-CA entry for the rule, and the file when it names one, accepts it) |
| The analysers or the security mode switched off: `EnableNETAnalyzers`, `RunAnalyzers` or `RunAnalyzersDuringBuild` not `true`; `AnalysisModeSecurity` not `All`; `AnalysisLevel` other than `latest` or `preview` (a version number such as `5` pins an older rule set; `-none` and `-minimum` modes too); `AnalysisLevelSecurity` not `latest`; `WarningLevel` 0; `CodeAnalysisRuleSet`; `<Analyzer Remove>`; `TreatAsLocalProperty` naming an analyser property; a `GlobalAnalyzerConfigFiles`/`EditorConfigFiles` item not named `*.globalconfig`/`*.editorconfig`; these in a response file; `dotnet_analyzer_diagnostic.severity` or `dotnet_analyzer_diagnostic.category-Security.severity` below warning; `generated_code = true`; a `#pragma warning disable` with no rule ids | MSBuild files, `.rsp`, config files, `.cs`, `.vb` | PR-01-CA (no exception) |
| A login allowlist line (`anonymous_allowlist_file`, or `harness_anonymous_allowlist` in `.harness/guard.yml`) with no active PR-05 entry for the method | that file | PR-05 and the security test UnauthenticatedRejectionTests |
| A `key_file_allowlist` line in `.harness/guard.yml` with no active PR-04-KEYS entry for the same path | `.harness/guard.yml` | PR-04-KEYS |
| Forms it cannot read, failed closed (no suppression covers them): a `[SuppressMessage]` whose rule id is not a string literal (a constant, `nameof`, concatenation); a `$( )`, `@( )` or `%( )` reference in `<NoWarn>` or `<WarningsNotAsErrors>` (or a `NoWarn="..."` attribute) other than `$(NoWarn)` or `$(WarningsNotAsErrors)` itself | `.cs`, `.vb`, MSBuild files | PR-01-CA |

**Proof that the analysers ran (PR-01-CA canary).** "No analyser warnings" is only a pass when
the analysers ran. The harness props file compiles two canary files from
`harness/github/pr-gate/PR-01-CA-analysers/canary` into every C# project: one uses MD5 (CA5351),
the other, marked as generated code, TripleDES (CA5350). Both rules are warnings only when the
security analysers run in `AnalysisModeSecurity` All. A solution project whose build log lacks
either canary warning makes PR-01-CA ERROR `analysers_did_not_run`, naming the project (so a
project that turns its analysers off, lowers the security mode, or skips generated code cannot
look clean). The canary warnings are never findings.

Inline markers need no audit, because the scanners ignore them: `gitleaks:allow` (Gitleaks runs
with `--ignore-gitleaks-allow`) and `nosemgrep` (Semgrep runs with `--disable-nosem`). A
`checkov:skip` comment is itself a PR-07 finding. The fix for every row is the same: remove the
setting and, if the finding cannot be fixed yet, add a suppressions.yml entry (above).

<a id="tier-switches"></a>

## 4. Tier switches

Two repository variables (Settings > Secrets and variables > Actions > Variables):

| Variable | `true` means | What changes |
| --- | --- | --- |
| `HARNESS_CODE_SECURITY` | GitHub Code Security is bought for this repo | `codeql.yml` runs; repo-baseline adds the `code_scanning` rule to the default-branch ruleset, so a high or critical CodeQL alert blocks the merge; the `dependency-review` job runs on pull requests (PR-03); the nightly reads code scanning alerts; repo-baseline verifies the Tier 1 settings |
| `HARNESS_SECRET_PROTECTION` | GitHub Secret Protection is bought | The nightly reads secret scanning alerts; repo-baseline verifies push protection |

Unset or anything other than `true` means off. Gitleaks and Semgrep CE run in both tiers.

Do not set these by hand. repo-baseline sets them from `tier` in `baseline.toml`
(`[harness_variables]`, default "auto"): `ghas` turns both on, `free` turns both off, and on a
public repo both are on, because secret scanning, push protection, CodeQL and dependency review
are free there. `verify` (GH-BASELINE) fails when a variable disagrees.

<a id="rollout-dates"></a>

## 5. Rollout dates

`.harness/rollout.yml` (`harness/config/rollout.yml` in the harness repo) sets each gate's mode:

- `block`: a finding blocks.
- `block-new`: a new finding blocks; findings in the dated baseline warn until
  `backlog_blocks_from`, then block too.
- `warn-until:YYYY-MM-DD`: warns before the date, blocks from 00:00 on the date, at UTC plus `timezone_offset_hours` in `rollout.yml` (default 0, so UTC).
- `warn`: always warns, never blocks. Needs a `note` saying why. Not allowed for PR-04 or PR-04-KEYS (secrets must be able to block). Every run, the PR comment and the dashboard list it as "always warns", so it stays visible.

**The lock table** (3.2.0, `harnesslib/policy.py`) limits what each gate may be set to:

| Class | Checks | Allowed modes |
| --- | --- | --- |
| Always blocks | PR-04, PR-04-KEYS, PR-02-HX, WF-01, HX-SUPPRESS, HX-POLICY, HX-RESULTS, EST-01, EST-06, EST-07, AW-HEARTBEAT, GH-BASELINE, GH-GATEPROOF, EST-01-ESTATE, AW-HEARTBEAT-ESTATE, EST-08, EST-09, HX-RELEASE, HX-BOTPR, HX-SELFIMPROVE | `block` only |
| New findings always block | PR-01, PR-03, PR-05, PR-06-SEC, PR-07, WF-02, GH-ACCESS, GH-ORG | `block` or `block-new`: existing findings wait in a dated baseline or a suppression (GH-ACCESS: its existing entries are accepted in `accepted-access.yml`) |
| Free | every other check | any mode, with two limits: a `warn-until` date at most 90 days ahead, and `warn` with no date only for PR-09, PR-01-MED, PR-01-CA, PR-06, EST-04, EST-05, HX-COVERAGE and HX-FLAKY |

`default` must be `block`. EST-01, EST-06, EST-07, AW-HEARTBEAT, GH-BASELINE and GH-GATEPROOF, and
the estate checks EST-01-ESTATE, AW-HEARTBEAT-ESTATE, EST-08, EST-09 and HX-RELEASE, are locked
because a warning is never sent: in warn mode the nightly's KEV page, a dismissed alert, a
quiet advisory watch or a merge past the gate would go unnoticed. GH-ACCESS is not locked to
`block` (a read collaborator is backlog and may wait), but it can never warn: a new admin, write
key, webhook, app or runner always blocks. GH-ORG works the same way for the organisation: a new
owner or organisation-wide app blocks, a new member only warns. HX-BOTPR (the agent pull request
guard) and HX-SELFIMPROVE (self-improvement misuse) are locked because the controls around AI work
must never only warn (4.0.0).

**A check a `rollout.yml` does not list yet** (4.0.0) runs as: HX-COVERAGE and HX-FLAKY `warn`,
PR-01-JS and PR-11 `block-new`, every other check `block` (PR-10 included). Add the new entries from
`harness/templates/settings/rollout.yml` with their dates.

**The beta group and graduation** (4.0.0-beta.7, DECISIONS-4.0 J1 to J9). A check or rule a
self-improvement task adds is a beta check under harness/beta/ (empty until an agent adds one): it runs
in the beta run only and never blocks a pull request. A person graduates it with
`python -m harnesslib.graduate <ID>` (refused without an attack plant and a control plant, or for a rule
id of the wrong shape or one core already uses), which moves its files into the core paths in one change
that needs the `harness-integrity-change` label and a person's review. A graduated check gets
`warn_until` in its own file under harness/config/checks.d/ (by default its `added` + 56 days, capped at
90): a `rollout.yml` that does not list it warns until that day, then blocks. A graduated rule gets a
window file under harness/config/rules.d/: its existing findings warn until the day, even when the check
is locked (the report says "(new rule, blocks from <date>)"), new findings block at once; only the
harness's own config grants that, never a repo's settings
([SELF-IMPROVEMENT.md](docs/SELF-IMPROVEMENT.md#an-agents-new-check-is-a-beta-check)). The
4.0.0-beta.4 registry agent-added.yml (D14) is retired: a copy that still has the file gets a
configuration error naming where each entry goes.

**Switching a check off** (4.0.0): `gates.<id>.enabled: false` in `rollout.yml`, with `owner` and
`note`, stops a check that does not fit the repo; it is listed as "not running" on every run. Never
allowed for the secrets checks (PR-04, PR-04-KEYS), workflow hardening (WF-01, WF-02, HX-SUPPRESS,
HX-BOTPR), the build (PR-01, PR-01-CA), any check in the first two rows of the lock table, or the
harness's own HX-* checks: such a line is a configuration error. The switch counts from the base
commit, so a pull request cannot switch a check off for itself.

**A pull request cannot loosen a mode for itself** (4.0.0-beta.6; a product repo with its settings
folder in the repo). On a pull request each failing
check is decided twice, with the base commit's `rollout.yml` and with the pull request's, both
resolved by the running harness (the same defaults for an unlisted check, the same registry
dates); it blocks if either blocks. So a later `warn-until` or `backlog_blocks_from` date, `warn`,
`block-new` instead of `block`, or an entry removed counts from the next pull request after the
change merges. A stricter mode applies at once. The exception is a pull request that changes only
the settings folder's `rollout.yml`: it changes no code, so it cannot add a finding, and its own
modes judge it (this is how a date that has passed is renewed while the default branch is red).
Split a relaxation from code changes for that reason. `enabled: false` gets no such exception (see
above). A base `rollout.yml` that cannot be read, or a base entry that does not parse, is judged
`block`; a base value the newer lock table would refuse still counts (only the pull request's own
file is checked against the table). Every loosening is named at the top of the pull request comment
and the report ("This pull request loosens PR-06 (block -> warn-until:2027-03-01) ..."), also when
the check passes, and the policy job prints a "This pull request changes what the gate checks" warning.
The harness repo and a team's copy of it are not covered: there the modes come from the running
harness's `harness/config/rollout.yml`, which the pull request itself builds, so base and head are
the same file (the clock and `enabled: false` have the same limit there).

A value the table does not allow is a **configuration error** (3.3.0): the verdict is
CONFIG_ERROR and blocks, and the error names each refused value with the line to write instead.
Refused: any mode other than `block` on an always-blocks check; `warn` or `warn-until` on a
new-findings check (write `block-new` with `backlog_blocks_from`); a `warn-until` date, a
`backlog_blocks_from` date, or a baseline `expires` (checkov, semgrep and workflows) more than 90
days ahead; `warn` on a check outside the short list; a `default` other than `block`. The 90 days
are counted from the day of the run (3.4.0: 3.3.0 capped only the `warn-until` dates and the workflows
baseline). A date in the past simply blocks, and `block-new` with no `backlog_blocks_from` stays
allowed, except on PR-01 and PR-07 (3.4.0 F-07): their files outside the scan (a project outside the
solution, Bicep outside `infra_dir`) are in no baseline, so without a date they would warn for ever. 3.2.x ran these values as a "forced" mode with a note.

Two 3.2.x transitions ended in 3.3.0. A warn mode on WF-01 no longer carries to WF-02: WF-01 is
`block` only, and an unlisted WF-02 runs as `block-new` (existing hygiene findings go in its dated
baseline, `python -m harnesslib wf-baseline`). And the dated Semgrep baseline no longer covers
PR-02-HX: a PR-02-HX finding is never backlog, and its only exception is a fingerprint suppression.

The flip is automatic: nobody needs to change anything on the day. The summary, the dashboard and
the Azure dashboard show every gate still in warn mode with the days left. From 14 days before a
flip, every pull request run whose findings would then block says so at the top of the comment
("In 13 days (2026-12-28) PR-07-BASICAUTH will block: 2 existing findings"), the run summary lists
it under "Blocks soon", and the nightly adds an annotation for each gate and dated baseline that
flips within 14 days.

**Working the backlog before a flip.** On the first push to the default branch (a full scan),
read each warn gate's count in the run summary. Then, per gate:

1. Fix what you can in ordinary pull requests while the gate warns.
2. For findings that must stay for now: PR-02 and PR-07 backlog goes into the dated baseline
   (`baselines:` in rollout.yml, the fingerprint file for Semgrep and Checkov's own
   baseline), package advisories into dated suppressions (section 3).
3. When the "Blocks soon" line appears and the count is not zero, either finish the work or move
   the date with a reviewed pull request (one extension per gate). Do not let the date pass with
   findings left: every pull request turns red on that day, including ones that do not touch the
   code with the findings.

To move a date, open a pull request that changes `rollout.yml`. CODEOWNERS asks the dev lead and
the security owner. Allow one extension per gate.

Current dates (set 14 Dec 2026, moved on 17 Dec 2026; suggestions until the backlog is sized on the real repo):

| Gate | Mode | Blocks from |
| --- | --- | --- |
| PR-07-BASICAUTH | warn | 28 Dec 2026 |
| PR-05 backlog | block-new | 28 Dec 2026 |
| PR-01-CA, PR-01-MED | warn | 11 Jan 2027 |
| PR-02 backlog | block-new | 11 Jan 2027 |
| PR-01 (projects outside the solution), PR-07 backlog (Bicep outside `infra_dir`; Checkov's baseline expires the same day) | block-new | 16 Jan 2027 |
| PR-01-JS, PR-11 (4.0.0; **change each to `block-new` before the date**: left on `warn-until`, from the date they block on everything, build-only packages and unknown licences included) | warn | 21 Jan 2027 |
| PR-10 (4.0.0, the app starts) | warn | 21 Jan 2027 |
| HX-COVERAGE, HX-FLAKY (4.0.0) | warn | never (reports for people) |
| PR-09, WF-02, HX-VERSIONS, GH-ACCESS (default when unlisted) | block-new | now, for new findings |
| Everything else | block | now |

**Which scan sees what.** On a pull request, Semgrep scans only what the pull request changes
(`--baseline-commit`), so its counts are this change's findings, never the backlog. A push to the
default branch runs a full scan: its run summary shows the whole backlog per check (PR-02,
PR-02-HX, PR-05), and that push turns red on any check in `block` mode that has findings. Checkov,
NuGet Audit and the analysers always see the whole tree.

Semgrep scans every tracked C# file, test projects included: the harness writes its own root
`.semgrepignore` before each scan, which turns Semgrep's default ignore list (`test/`, `tests/`,
`build/`, `vendor/` and others, at any depth) off (3.3.0). A C# file Semgrep still leaves out (too
big, timed out, a `.semgrepignore` of the pull request, or code it could not parse) makes PR-02,
PR-02-HX and PR-05 ERROR `semgrep_file_not_scanned`, never a pass. The one exception is a small
unparsed span: one line, at most 80 characters, no quote, `$`, `@`, `+` or backtick in it (a
primary constructor header, a list pattern). That is a note in the detail: Semgrep scanned the rest
of the file. A `$$"""...{{x}}..."""` raw string is a 1-character span (`$`) whose contents Semgrep
did not always see in testing, so it is not scanned. Findings in test code are findings; except one through `suppressions.yml`.

**PR-02-HX** ("Injection flaws", always blocks) is the harness's own Semgrep rules (`harness-*`
other than the ABP guard, today `harness-efcore-raw-sql-concatenation`: SQL text built from
strings into EF Core raw SQL) and, from the dates in `harness/config/locked-rules.yml`, the
community injection rules. Step 1, from 1 February 2027: SQL injection (`csharp-sqli`), unsafe
deserialisation (the BinaryFormatter, FsPickler, LosFormatter, NetDataContractSerializer and
SoapFormatter rules) and XXE (three rules). p/csharp has no OS command injection rule today.
Step 2 (path traversal, `unsafe-path-combine`; and `razor-template-injection`, as p/csharp has no
XSS rule) is listed but not routed. The rule ids are read from the p/csharp pack, which the gate
fetches from the Semgrep registry each run, so they are stable by name only.

Until a step's date its rules stay in PR-02 (its mode and baseline apply, as before), and every run
with such a finding says at the top of the comment "Blocks soon: ... PR-02-HX ... takes over the
Semgrep injection rules", with the count. From the date those findings report to PR-02-HX: they
block whatever PR-02's mode, and the dated baseline does not cover them. The exception is a
PR-02-HX suppression for one finding (section 3): run Semgrep as in "Sizing the backlog" below,
then `PYTHONPATH="$H/harness/lib" python3.12 -m harnesslib locked-findings semgrep-full.json` in the
product repo's root prints a
ready-to-paste entry per finding (fill in `reason` and `compensating_control`). A product repo
may lock more rules: list their ids under `add:` in `.harness/locked-rules.yml`; they report to
PR-02-HX at once. It cannot remove one.

**WF-02 backlog.** WF-02 (workflow hygiene) is `block-new`: a product repo whose older deploy
workflows lack timeouts or pins can record those findings once and fix them over time.
`PYTHONPATH="$H/harness/lib" python3.12 -m harnesslib wf-baseline --out
.harness/baselines/workflows.baseline.json` (run in the product repo's root, `$H` as below) writes today's WF-02 findings; add `workflows: { file: ..., expires: ...,
owner: ... }` under `baselines:` in rollout.yml, `expires` at most 90 days ahead. A finding in the
file warns; any other blocks. On a pull request the baseline is read from the base commit (3.4.0: the Checkov baseline too), so a
pull request cannot baseline its own new findings: the baseline lands in its own reviewed change first.
That change is green through the gate when the base commit has no baseline (or an empty one) and the
pull request changes nothing but the baseline files (`.json` files inside the settings folder, named
by `baselines.checkov`, `.semgrep` or `.workflows`) and the `baselines:` key of rollout.yml: it is
then judged against its own baseline (3.4.0, F-04), since a pull request that changes no code, Bicep
or workflow cannot add a finding. Any other file in the same pull request (or a base commit that has
a baseline already) keeps the base-commit rule, so later additions to a baseline show as new findings
until they merge; the policy job notes which baseline the run used.
WF-01 (gate integrity) has no baseline.

**What the gate scans comes from the base commit (3.4.0).** On a pull request the harness reads the
scan scope from the pull request's base commit, so a pull request cannot narrow the scan that
judges it: `app.yml` `root`, `solution`, `infra_dir`, `test_globs`, `security_test_projects`,
`require_unit_tests` and `projects_not_built`, the dated Checkov baseline and the `rollout.yml`
time zone offset (and the workflows baseline, as before). The rollout modes count from the base
commit too when the pull request loosens them (4.0.0-beta.6, [rollout dates](#rollout-dates)). A change to them applies from the next
pull request after it merges, and the policy job shows a warning naming each changed key. Renaming
or moving the solution, the infra folder or a test project therefore takes more than one pull
request, in an order that keeps the default branch green between merges (3.4.0 F-09): (1) add the
new location next to the old one (`New.sln` beside `Old.sln`, the moved test project beside the old
one, or for list keys `test_globs`, `security_test_projects` and `projects_not_built` the new value
next to the old one); (2) change `app.yml` to the new value; (3) remove the old files or value.
For the infra folder, Bicep in the new folder before step 2 is a PR-07 `bicep_outside_infra_dir`
finding (a warning until PR-07's `backlog_blocks_from`).
Changing `app.yml` first and moving the files second leaves the default branch red between the two
merges (its push run reads `app.yml` from the checkout and finds the new solution or root missing)
and blocks every other open pull request until the second one merges. A repo that leaves
`solution:` unset can rename its only `.sln` in one pull request: the lookup runs on the checkout.
`projects_not_built` written in a pull request does not apply to that pull request either. A first install (no settings folder on the base
commit) reads the pull request's own `app.yml`. A base scope that no longer fits the pull request's
files (the solution or root is gone) is a configuration error, never a fallback to the pull
request's values. A gate caller that passes a `settings-dir` other than the base commit's callers is
WF-01 `wf-settings-dir`. The shared `pr-gate.yml` checks out with full history (`fetch-depth: 0`)
so the base commit is there; a missing one is a configuration error. Three findings come with
this:

- PR-07 `bicep_outside_infra_dir`: a `.bicep` file outside `infra_dir`. The basic-auth guard
  (PR-07-BASICAUTH) reads those files too. It is a backlog finding (warns until PR-07's
  `backlog_blocks_from`, then blocks).
- PR-01 `project_outside_solution`: a project (`.csproj`, `.vbproj`, `.fsproj`) outside the
  solution and its `ProjectReference` closure, which restore, NuGet Audit, the analysers and the
  tests never see. Backlog in the same way; list deliberate ones under `projects_not_built` in
  `app.yml` (read from the base commit, so the same pull request cannot list its own).
- PR-06-SEC `security_test_removed` and PR-06 `unit_test_project_removed`: a security test
  (`Class.Method` of a `[Fact]` or `[Theory]`) or a test project that the base commit has and the
  pull request does not. It blocks unless a dated PR-06-SEC or PR-06 suppression with
  `approved_by` allows it (section 3). A base security test still in the source must also run:
  one made internal or put behind `#if` is reported as "in the source but did not run". A renamed
  test is a removal.

PR-01 is `block-new` with a backlog date in the shipped templates (a stray project warns until
16 Jan 2027; a vulnerable package or a failed restore blocks at once). A NuGet.Config whose audit
sources leave out nuget.org, or whose package sources are cleared to feeds without it, fails
HX-SUPPRESS and makes PR-01 ERROR `nuget_audit_no_vulnerability_source`, never a pass. NuGet's
behaviour with a local-folder-only source is checked statically; a live check is still owed.

<a id="sizing-the-backlog"></a>

**Sizing the backlog and writing the Semgrep baseline.** Two ways to get the fingerprints for
`.harness/baselines/semgrep.baseline.json` (`rollout.yml` `baselines.semgrep.file`):

1. From the first push to the default branch: download its run archive
   (`gh run download <run id> -n harness-run-pr-gate-<run id>`). The file
   `findings/harness-findings-semgrep/semgrep.baseline.json` holds every finding's fingerprint
   from that full scan, in the baseline format. Copy it to `.harness/baselines/`.
2. Before switching on, from your clone of the harness at the release you pin (`$H`), in the
   product repo's root (Docker and Python 3.12 with `pip install -r $H/harness/requirements.txt`):

   ```bash
   IMG=$(sed -n 's/^FROM //p' "$H/harness/images/semgrep/Dockerfile" | head -1)
   docker run --rm -v "$PWD":/src -v "$H/harness":/harness:ro -w /src "$IMG" semgrep scan \
     --config p/csharp --config p/secrets --config /harness/github/pr-gate/PR-02-semgrep/rules \
     --config /harness/github/pr-gate/PR-05-abp-guard/rules --metrics=off --disable-nosem --json --output /src/semgrep-full.json
   PYTHONPATH="$H/harness/lib" python3.12 -m harnesslib semgrep-baseline --report semgrep-full.json \
     --out .harness/baselines/semgrep.baseline.json
   rm semgrep-full.json   # it quotes the matched code; do not commit it
   ```

   `--merge` keeps fingerprints already in the file. The command prints the count. The same
   `semgrep-full.json` sized per rule: `python3 -c "import json,collections; print(collections.Counter(r['check_id'].rsplit('.',1)[-1] for r in json.load(open('semgrep-full.json'))['results']))"`.

The baseline covers PR-02 and PR-05 findings, never PR-02-HX ones (the `harness-*` rules, and a
locked injection rule's findings once its date has come); a finding in it is backlog (warns under
`block-new` until `backlog_blocks_from`), anything else is new. Set `expires` in `rollout.yml`;
an expired baseline fails HX-POLICY. Commit the file in a reviewed pull request.

The easiest way to size every gate at once, before switching on, is the Full security scan
below: its report has the counts per check and severity, and its artifact holds
`semgrep.baseline.json` from the same scan.

<a id="full-security-scan"></a>
### Full security scan

A manual workflow over the whole repo (`.github/workflows/full-scan.yml`, called by the product
repo's `.github/workflows/full-scan.yml` from `harness/templates/caller/full-scan.yml`). Run it once
at install, before you set the rollout dates, and whenever you want a whole-repo picture:
Actions > **Full security scan (run by hand)** > **Run workflow** on the default branch (in the
harness repo: **Full security scan: harness repo (run by hand)**). It never blocks anything, is
never a required check and never runs on a schedule. It needs no secrets and no Azure.

1. **Secrets in all history.** A full clone (every branch and tag; pull request refs are not
   included) scanned by Gitleaks with the PR-04 rules, plus the current tree. Findings are grouped by
   secret, so one key committed in five places is one row: its type, where it was first seen, the
   first commit (date and short SHA), the branches and tags that hold it, whether the current code
   still holds it, and what to do: **Rotate now, then remove from code** when it is still there,
   otherwise **Rotate if still valid; history rewrite optional**. Values are never shown: the
   unredacted Gitleaks reports stay on the runner, are read in memory and deleted in the job.
2. **Every current-code check over the whole tree**, not only changed files: Semgrep (community
   packs, harness rules, ABP guard), NuGet Audit with transitive packages, the analysers, key files,
   Checkov and the Bicep guard, the security tests, workflow hardening, the suppression audit and SDK
   currency. The same scanner images and harnesslib commands as `pr-gate`, with every finding kept
   (the pull request comment keeps 200 per check). Findings in a dated baseline are marked.

**The report** is the `Full security scan report` job's summary: a one-line headline ("3 secrets in
history: 1 still in current code (urgent); 42 code findings: 2 high, ..."), a short "Do this first"
list, the secrets table, findings grouped by severity with what to do, a table per area with the
gate's mode today (use it to set `rollout.yml`), then every finding collapsed. The
`full-scan-report` artifact holds `report.md` (all of it), `findings.csv`,
`history-secrets.baseline.json` and, when Semgrep found anything, `semgrep.baseline.json`. The
report job fails only when a scan could not run (it names it); findings never fail it.

**Hiding reviewed history findings.** After each old secret is rotated (or judged not valid),
record it so later runs hide it: copy `history-secrets.baseline.json` from the run's artifact to
`.harness/baselines/history-secrets.baseline.json`, or build it from the run's `secrets.json`
(artifact `full-scan-part-history`, folder `full-scan/`) with the harness release tree (`$H`):

```bash
PYTHONPATH="$H/harness/lib" python3.12 -m harnesslib.fullscan history-baseline \
  --secrets full-scan/secrets.json --out .harness/baselines/history-secrets.baseline.json --merge
```

Commit it in a pull request reviewed by the security owner (CODEOWNERS owns
`.harness/baselines/`). It holds Gitleaks fingerprints (commit, file, rule, line), never a value or a
hash of one. A secret in the baseline that is still in the current code is still shown.

The scan jobs run the app's build and tests, and their results are not sealed: no verdict reads
them. Rewriting history to remove an old secret is optional and disruptive (every clone must be
re-cloned); rotating the secret is what makes it harmless.

<a id="alert-routes"></a>

## 6. Alert owners and routes

The single list is `.harness/alert-routes.yml` (`harness/config/alert-routes.yml` in the harness
repo). This table is a copy for reading; the
file wins if they differ.

<a id="paging-levels"></a>

### Paging levels (3.4.0)

Each wake-up item has a level in `alert-routes.yml` (`level: call` or `level: text`); every not
wake-up item is notify. The levels below are the harness defaults. The team changes one by a
reviewed pull request to `alert-routes.yml` (CODEOWNERS), then reruns the step that deploys the
item's rule (`setup.sh github-alerts` for W-4 and W-6, `setup.sh estate-alerts --rule NAME` for W-1
to W-3 and W-4c, `setup.sh estate-vpn` for V-3b and V-6b; run `setup.sh notify` first when the text
group does not exist yet). The W-5 web tests and their alerts are redeployed at the new level
with `setup.sh estate-alerts --rule web-tests` (from the team's `estate/alerts.parameters.json`). `setup.sh status` shows the level
each deployed rule has and flags one that differs from the file. `paging_levels.py --check` (run by every
rule step) refuses a file that misses or misspells one of the default wake-up items, and a wake-up item no
Azure rule follows (for example N-7, which only the notify step sends), so a typo never quietly notifies.

| Level | What it does | Action group | Who (setup.env, optional per level) | Default items |
| --- | --- | --- | --- | --- |
| call | Voice call, SMS and e-mail, any hour | `ag-<stem>-page` | `CALL_VOICE`, `CALL_SMS` (empty: `PAGE_VOICE`, `PAGE_SMS`) | W-1, W-2, W-4c, V-6b |
| text | SMS and e-mail, no call, any hour | `ag-<stem>-page-text` | `TEXT_SMS` (empty: `PAGE_SMS`) | W-3, W-4, W-5, W-6, V-3b |
| notify | Teams and e-mail, working hours | `ag-<stem>-notify` | `EMAILS`, Teams | every not wake-up item |

- With no text SMS number (`TEXT_SMS` and `PAGE_SMS` empty) the text group is not created and
  text items page as call; the plan and `status` say so. Voice numbers are asked only when some item
  is at level call.
- Escalation (backup, `page-not-acknowledged`) covers both call and text: both groups call the
  escalation Logic App.
- GitHub-side pages (route `page`) reach a phone only through the W-6 rule, so they have W-6's level;
  the overdue KEV rule (`exploited-vulnerability-overdue`) follows W-6 too. `teams-run-failed` (the
  paging path's own health) always uses the call group.
- An unknown level, or a wake-up item without a level, fails the setup plan; an unknown level also
  fails the notify step (a product repo's copy without levels still loads: it sets no Azure rule).

### Wake-up list (levels call and text, any hour)

**Acknowledge within 15 minutes or it escalates to the backup.** Acknowledge in the Azure portal
(Monitor > Alerts > the alert > Change state > Acknowledged) or in the Azure mobile app. This
only works when the escalation Logic App is deployed. **Without Azure there is no SMS, no voice
and no escalation:** a page is a Teams post marked `[PAGE]`, and someone must be watching Teams.

| Id | Level | What | Source | Owner | First step |
| --- | --- | --- | --- | --- | --- |
| W-1 | call | Privileged directory role added | Azure alert rule `alert-<stem>-w1-privileged-role-added` (Azure and Entra part) | [Entra admin] | Ask the actor in the audit log to confirm now. Unconfirmed: remove the role, revoke sessions, treat as an incident. |
| W-2 | call | Credential, secret or certificate added to a service principal or app | `alert-<stem>-w2-app-credential-added` | [Entra admin] | Confirm with the app owner. Unconfirmed: delete the credential, review sign-ins for that principal. |
| W-3 | text | App Service or Function deploy or config change by a non-pipeline identity | `alert-<stem>-w3-app-changed-outside-pipeline` | [Dev lead] | Record the deployment details before changing anything, redeploy the approved package, rotate the app's credentials. |
| W-4 | text | Diagnostic settings or monitoring changed or deleted (harness-owned; a setup run pages it once per resource type it writes, by design: the plan says so) | `alert-<stem>-w4-monitoring-changed` | [Security owner] | If nobody ran setup: restore with `setup.sh`, then find who changed it. Treat as an incident until explained. |
| W-4c | call | The subscription's Activity Log export written or deleted | `alert-<stem>-w4c-activity-export-changed` (an Activity Log alert) | [Security owner] | Check the export still sends to the workspace (`setup.sh estate-logs` restores it); find who changed it in the Activity Log. Treat as an incident until explained. |
| W-5 | text | Production down for 5 minutes or more | UptimeRobot SMS, or the App Insights availability test | [On call] | Check the last deployment. Roll back if it is recent. |
| W-6 | text | KEV match on a component we run or ship (only KEV pages; rule `alert-<stem>-w6-exploited-vulnerability`) | repo-watch and EST-01 in a product repo, estate-watch and EST-01-ESTATE in the harness repo (shared services such as the FortiGate), and app Dependabot alerts joined with KEV (source `dependabot-kev`), through the notify step (route `page`) | [Network owner] for Fortinet, else [Security owner] | Read the KEV entry, record affected or not, mitigate by the KEV due date; for FortiOS apply the vendor workaround now. |
| V-3b, V-6b | text, call | VPN: a successful sign-in right after a failure burst; a FortiGate administrator login from outside the allowed countries (optional VPN kit, `setup.sh estate-vpn`) | `alert-<stem>-v3b-vpn-success-after-failures`, `alert-<stem>-v6b-firewall-admin-login-outside-countries` | [Network owner] | Treat the account as compromised until the user confirms: disable it, revoke sessions, check what it reached. `harness/azure/estate/VPN.md` |

### Not wake-up (level notify: Teams and e-mail, working hours)

| Id | What | Owner | First step |
| --- | --- | --- | --- |
| N-1 | PR gate failure, including a secret in a PR | PR author; [Security owner] for secrets | A secret found in CI is leaked: rotate it the same day, then remove it. |
| N-2 | Nightly FAIL or ERROR | Check owner (`checks.yml`) | Read the check's response card (section 7). |
| N-3 | Exposure URL finding (Swagger, Hangfire) | [Dev lead] | Turn the feature off in app settings, then find the change that enabled it. |
| N-4 | New user or guest invite | [Entra admin] | Confirm with the inviter the same working day. |
| N-5 | Role assignment at resource group scope | [Entra admin] | Confirm with the actor; remove if not approved. |
| N-6 | Key Vault access policy or RBAC change (Sev 1, daytime) | [Security owner] | Confirm with the actor the same day; revert if not approved. |
| N-7 | Advisory match that is not in KEV | [Security owner]; [Network owner] for Fortinet | Read the advisory. Record affected or not affected. |
| N-8 | Role assignment at subscription scope, new app registration or consent grant | [Entra admin] | Confirm with the actor the same working day. |
| N-9 | Critical advisory on an internet-facing component, not in KEV (`alert-routes.yml` `advisory_watch.notify_when`) | [Security owner]; [Network owner] for Fortinet | Record affected or not the same working day. Escalated if still open after 24 hours. |
| V-0 to V-6 | VPN: source silent, sign-in from a country not allowed, impossible travel, repeated failures or password spray, out of hours (off), unmanaged device (off), a listed admin user signing in (optional VPN kit) | [Network owner] | Confirm with the user the same working day. `harness/azure/estate/VPN.md` |
| N-10 | Dependabot alert overdue (EST-07: KEV 2 days or the KEV due date, critical 7, high 30, medium 90), or a failed Dependabot security update | [Security owner] | Apply the fix or a suppression (capped by severity), or change the parent package Dependabot could not move. |

### How the GitHub side routes

The notify step (`harnesslib notify`) sends each alert to one route:

- `page`: only for `repo-watch`, `EST-01`, `EST-07`, `estate-watch` and `EST-01-ESTATE`, only for
  KEV sources (`cisa_kev`, `EST-01`, `EST-01-ESTATE`, `dependabot-kev`), only with `page=true`. In the
  harness repo only the estate workflows page (`estate-watch`, `EST-01-ESTATE`: the one place a KEV
  match on a shared service such as the FortiGate is reported); its repo workflows go to `teams`. EST-07 sends `dependabot-kev` the first night
  it sees an app Dependabot alert whose CVE is in KEV (one page per alert; later nights go to the
  summary only), not when the alert is overdue. No page when the KEV catalogue cannot be read
  (EST-07 is then ERROR `kev_join_unavailable`). A critical advisory on an internet-facing component
  that is not in KEV does not page: it goes to `teams` and is escalated when still open after 24
  hours (`advisory_watch.notify_when` in `alert-routes.yml`, the one place since 3.3.0). "Open"
  means no decision in `<settings>/advisory-decisions.yml` (see the advisory watch README).
  Teams post marked `[PAGE]` plus a `HarnessResults_CL` row; the Azure rule
  `alert-<stem>-w6-exploited-vulnerability` turns that row into a page at W-6's level (text by
  default: SMS and e-mail through `ag-<stem>-page-text`; call: voice too, `ag-<stem>-page`), with
  escalation.
- `teams`: Teams post plus a `HarnessResults_CL` row.
- `summary`: job summary, run archive and `HarnessResults_CL` only.

`page` is refused (a configuration error) in `error_route`, `pass_route`, `severity_route` and
`workflow_route` of `alert-routes.yml` (3.4.0): only `page_allowed_checks` and `page_allowed_sources`
page, because no Azure alert rule pages a row that a setting routed `page`. Those four take
`teams` or `summary`.

Pull request failures go to `summary` only: the author sees the red check. A failure on `main`
goes to Teams, because deploys are held.

Alert state: an alert is **Open** when it is first sent. It becomes **Resolved** automatically, with
a `[RESOLVED]` Teams post, when the same check passes again. An open alert is not sent again on
every run. **Acknowledged** is set by a person (in Azure today; a GitHub-side acknowledgement is a
later item).

Delivery records: every send attempt (Teams, Azure Monitor, heartbeat, escalation) is recorded
with the dedup key, channel, time, outcome (HTTP status or error) and retry count, in
`deliveries.jsonl` in the run archive and as `RecordType=delivery` rows in `HarnessResults_CL`.
"Open" is recorded per channel (3.3.0): an alert is folded to `summary` only on a channel that
took it. A failed Teams post stays pending and is retried on the next runs; from
`retry.max_attempts` (default 3) on, every run that still cannot post it is a final failure and
reports ERROR, until Teams takes it. A page whose Azure row was refused is sent with route `page`
again by the next run that sees it. A page that reached no channel at all (no Teams webhook, no
Azure) keeps notify at exit 2: the watch keeps the match unseen and its run red until a channel
exists. Since 3.4.0 the advisory watch does the same for any alert routed `teams` that reached no
channel (no Teams webhook, no Azure row, no Teams retry waiting): notify exits 2 and the watch
state is not saved. The nightly and the pr-gate keep exit 0 for it. Without Azure, `TEAMS_WEBHOOK_URL`
is therefore required for the watch to stay green when it finds a match. The escalation due times of
tracked advisory items live in their own file and cache entry (`repo-watch-tracked-`, saved after
every run), so a due never slides while delivery keeps failing. An advisory decision needs
`approved_by` (not the owner) and `expires` (at most 365 days after `date`); an expired or removed
decision opens the item again with a new due.

### Exposure monitoring (Swagger and Hangfire)

Teams only, never a page.

- **Before deploy:** a production exposure test (example `ProductionExposureTests` in `examples/security-tests/`, check PR-06-SEC) fails
  the PR gate if Swagger or Hangfire would be served in Production.
- **After deploy, UptimeRobot:** add a **Keyword** monitor per production URL
  (`https://<prod>/swagger/index.html`, `https://<prod>/hangfire`), keyword `swagger-ui` and
  `Hangfire Dashboard`, alert type **"keyword exists"**. Send its alerts to the Teams channel
  only.
- **After deploy, Azure alternative:** `harness/azure/estate/alerts.bicep` parameter `exposureUrls`
  creates App Insights standard tests that expect 404 (Swagger) or 401 (Hangfire) and fail if
  the page text appears. They route to `ag-<stem>-notify`.

<a id="response-cards"></a>

## 7. Response cards

Each check in `harness/config/checks.yml` names a card.

<a id="card-secret-found"></a>

**secret-found** (PR-04, PR-04-KEYS, and a secret scanning alert in EST-07). Treat the secret as leaked, even in a
PR that was never merged. Rotate it at the source the same day. Then remove it from the code
and move it to Key Vault or a GitHub secret. Rewriting history does not undo a leak. Key files
(PR-04-KEYS) come from one list, `key_file_extensions` in `harness/config/guard.yml`, which the
Gitleaks rule `abp-key-container-file` repeats. A `.pem` counts when it holds a private key; a
strong-name `.snk` when it holds the private key pair (`sn -k`). A public-only `.snk`
(`sn -p key.snk public.snk`, for delay signing) passes. A file you must keep goes in
`key_file_allowlist` in `.harness/guard.yml`, each line with an active PR-04-KEYS suppression for
the same path (section 3; PR-04-KEYS only, the Gitleaks rule in PR-04 cannot be excepted).

<a id="card-vulnerable-dependency"></a>

**vulnerable-dependency** (PR-01, PR-01-MED, PR-03, EST-06, EST-07). Upgrade the package to the fixed
version in the advisory, regenerate `packages.lock.json` (`dotnet restore --force-evaluate`), and
push. If no fix exists, add a suppression with a compensating control.

<a id="card-code-finding"></a>

**code-finding** (PR-01-CA, PR-02, PR-02-HX, PR-05). Read the rule message. For PR-05 (ABP guard), add
`[AbpAuthorize(...)]` to the method or class. If the method must be anonymous, add a PR-05
suppression for it (`finding: Namespace.Class.Method`, owner, reason, expiry; section 3) and the same
line to the login allowlist (`anonymous_allowlist_file` in `.harness/app.yml`; example format in
`examples/security-tests/anonymous-allowlist.txt`) with a reason; `UnauthenticatedRejectionTests` then
agrees. An allowlist line without an active PR-05 entry fails HX-SUPPRESS. That test is the authority; the Semgrep rule is the early warning.

<a id="card-test-failure"></a>

**test-failure** (PR-06, PR-06-SEC). PR-06 is the unit tests. PR-06-SEC is the security tests,
in their own job "Security tests (access, tenants, secrets)". A security test failing is a real finding,
not a flaky test: the examples cover anonymous endpoints, the tenant filter, ABP defaults and
production exposure. Skipped tests also fail: skip is not pass. To add a security test, put it
in any test project whose name ends in `.SecurityTests`, or add your pattern to
`security_test_projects` in `.harness/app.yml`. If no project matches, PR-06-SEC fails
with `no_security_tests_found`. See `harness/github/pr-gate/PR-06-SEC-security-tests/README.md`.

<a id="card-iac-finding"></a>

**iac-finding** (PR-07, PR-07-BASICAUTH). Fix the Bicep in `infra/`. For PR-07-BASICAUTH add
the two `basicPublishingCredentialsPolicies` children (`harness/github/pr-gate/PR-07-BASICAUTH-basic-auth-publishing/disable-basic-auth.bicep`).

<a id="card-runtime-behind"></a>

**runtime-behind** (PR-09, EST-02). Raise `global.json` to the newest SDK in the same feature
band that includes the latest security release, or move off an out-of-support channel. PR-09
blocks only when the pull request changes `global.json`; otherwise it warns.

<a id="card-gate-drift"></a>

**gate-drift** (WF-01, WF-02, GH-BASELINE, HX-RELEASE). Someone weakened a workflow or a repo setting. WF-01
(gate integrity: the `verdict` job, the harness source and pin, `pull_request_target`, secrets or
self-hosted runners on pull request jobs, and any job with `checks: write`, `statuses: write` or
`write-all`, which could report a check named "Final verdict" through the API) always blocks: undo
the change. WF-02 (hygiene:
permissions, SHA pins, `persist-credentials: false`, timeouts, `dependabot.yml`): fix the
workflow, or put existing findings in older workflows in the dated baseline (section 5). GH-BASELINE: from the product checkout, run
`repo-baseline --config .harness/baseline.toml plan --repo OWNER/APP`, review, then add `--apply`.
HX-RELEASE (harness repo, `estate-github`): a `v*` tag of the harness points at a commit that is not
a reviewed main commit, or at an image the release workflow did not build and attest. Product repos
pinned to that tag run code nobody reviewed: stop pinning it (do not merge its Dependabot pull
request), find who pushed the tag, and verify the release by hand (`harnesslib.releasecheck verify`,
"Verifying a harness release" below).

<a id="gh-access-access-drift"></a>

<a id="card-access-change"></a>

**access-change** (GH-ACCESS, nightly, 3.3.0; GH-ORG, harness repo, 3.4.0). Who and what can get into the repo changed since the
last run: collaborators and teams with their role, pending invitations, deploy keys (read or write),
webhooks (URL host only), GitHub Apps on the organisation, and self-hosted runners. The first run
records a baseline (BASELINE `baseline_recorded`, shown as "baseline recorded": no Teams post, the
nightly stays green, never a pass, and any FAIL or ERROR of the same run is shown instead). After that, access that was
not in the baseline is a finding every night until it is removed or accepted. High findings block the
nightly: admin, maintain or write access, a write deploy key, a webhook, an app or a runner. Read or
triage access and read-only keys only warn (GH-ACCESS is `block-new` unless rollout.yml lists it).
First ask whoever added it (the repo's audit log names them). If nobody expected it, remove it now
and treat it as an incident: remove the collaborator, delete the key or webhook (and rotate its
secret), uninstall the app, or remove the runner. If it was expected, add its key to
`.harness/accepted-access.yml` with an owner, an approver who is not the owner, and an expiry of at
most 365 days. The key is the one shown in the detail or in `access.json` in the run archive. A
key includes the permission, so a later change from read to admin is new again. A category
the token cannot read is ERROR and names the permission. Give BASELINE_TOKEN the read-only
permissions of SETUP-GUIDE 1.2 (GH-ACCESS needs Administration, Webhooks and Actions). An organisation's apps need an owner's token or the organisation
permission Administration: read. On a personal account, apps are NOT_CONFIGURED because GitHub has
no API for them, so review Settings > Applications by hand. After the first baseline, remove what is not
expected, accept every expected high entry in `accepted-access.yml`, then commit
`baseline_recorded_at: <date>` to `.harness/accepted-access.yml` (the first run's detail gives the line)
before the next night. **On an upgrade from 3.2.x, do it in the upgrade pull request** (3.4.0): the
repo already has nightly runs, so the first 3.3.0 or later nightly is not a quiet first night but
FAIL `baseline_marker_missing` (or `access_drift`, naming the marker line). Review the repo's
access by hand first (Settings: collaborators, teams, deploy keys, webhooks, apps, runners), list
every expected admin, maintain or write entry in `accepted-access.yml`, and commit
`baseline_recorded_at: <upgrade day>` with it. With the marker committed and no saved state, the
first night compares with `accepted-access.yml` only: each high entry not listed is reported as
`state_lost` until it is accepted or removed. The marker is required from the second night: without it GH-ACCESS is FAIL
`baseline_marker_missing` every night (with the line to commit) until it is committed, and that FAIL
outranks a token ERROR. "Not the first night" means a saved state exists or the nightly has an
earlier completed run in the Actions run history (Actions: read), so deleting the cache before every
night does not make each night a quiet first baseline; no state, no marker and a history the token
cannot read is ERROR `token_cannot_read`. One limit remains: someone who can delete both the Actions
caches and the workflow runs can still make a night look like the first; the committed marker is the
only full guard. With the marker, a category with no saved state (a lost or malformed state, or a category
that could not be read on the night the state was rebuilt) is never a new baseline: the run compares with
`accepted-access.yml` only, and every high entry not accepted there is FAIL `state_lost` and stays a
finding every night until it is accepted or removed (read and triage entries are taken into the new
baseline and listed; with nothing unaccepted the run is still `state_lost`, shown as ERROR). The cache
can be cleared by anyone with write access; `accepted-access.yml` changes only through a reviewed pull
request, which is why the marker lives there and not in the cache or the run archive (both can be
deleted by the same people). To re-baseline on purpose, remove the line in a reviewed pull request, let
one nightly run, and commit it again.
The saved state is an actions cache entry, `harness-access-repo-nightly-*`, under `harness-state/access`.
It holds only hashes of the keys and first-seen dates, because pull request runs can read the default
branch's caches. The nightly only runs from a schedule, a manual run or a caller workflow, and the
caller template has no pull request trigger. A run on another branch or a pull request saves to that
ref's own cache, which the default branch never restores, so only default-branch runs write the state
the nightly reads. GH-ACCESS treats the restored file as untrusted. If the file is missing or not in the
expected shape, the check records a new baseline instead of passing. A planted file in the right shape
could still make an entry look like baseline; shape checks cannot stop that. Two things protect against
it: WF-01 blocks `pull_request_target` and secrets on pull request jobs, so only default-branch code
can write that cache, and losing the state shows as `state_lost` (with the marker) or
`baseline_marker_missing` (without it, from the second night). Two-factor
authentication is checked by GH-BASELINE (`access.two_factor_required`); on a personal account it is
NOT_CONFIGURED.
GH-ORG (harness repo, `estate-github`, optional) does the same for the organisation: owners and
members, the base permission, the two-factor requirement and organisation-wide apps, with its
accepted entries and `baseline_recorded_at` in the harness repo's `.harness/estate.yml`
(`github_org`). It needs `ESTATE_GITHUB_TOKEN` with organisation Members and Administration: read,
and is NOT_CONFIGURED on a personal account. Until GH-ORG has run live, GH-ACCESS still reports the
organisation's apps from every repo.

<a id="card-advisory-match"></a>

**advisory-match** (repo-watch, EST-01, estate-watch, EST-01-ESTATE). See W-6 or N-7 above.

<a id="card-watch-missed"></a>

**watch-missed** (AW-HEARTBEAT, AW-HEARTBEAT-ESTATE). The watch has not completed in 10 hours
(AW-HEARTBEAT-ESTATE: the harness repo's `estate-watch`). Open the Actions tab,
check whether `repo-watch` (or `estate-watch`) was disabled (in a public repo, GitHub disables scheduled
workflows after 60 days without repo activity) or failed, and run it by hand.

<a id="card-fortigate-change"></a>

**fortigate-change** (EST-04, optional, harness repo `estate-azure`). A watched FortiGate section
changed without an approved change file. Confirm with the network owner; revert if not approved.
The approved-change records are in the harness repo's settings.

<a id="card-unknown-deployment"></a>

**unknown-deployment** (EST-05, optional, harness repo `estate-azure`). The deployed runtime or
package hash does not match the last approved deployment of the product repo the app comes from
(`deployed_runtime.apps[].repo`). Treat like W-3.

<a id="log-export-missing"></a>

<a id="card-log-export-missing"></a>

**log-export-missing** (EST-08, harness repo `estate-azure`). The Entra audit log or the Activity
Log export is gone, sends to another workspace, or no rows arrived (7 days for Entra, 3 days for the
Activity Log). The Azure and Entra alert rules and W-4 read those logs, so they are blind until it is
fixed. Find who removed or redirected the export: the Activity Log (subscription export, also W-4c)
or the Entra audit log (Entra setting), and treat it as a possible incident until explained. Restore
it with `harness/azure/setup.sh estate-logs`. In a quiet tenant with the export intact, check that
the tables really had no events (Azure and Entra dashboard, "Log tables: newest row"). NOT_CONFIGURED
only means the estate reader cannot read the Entra settings yet: a Global Administrator grants it
Reader at `/providers/Microsoft.aadiam` once (SETUP-GUIDE 2.12).

<a id="manifest-gap"></a>

<a id="card-manifest-gap"></a>

**manifest-gap** (EST-09, harness repo `estate-github`). A product repo lists a shared service
(`scope: estate`) that the harness repo's `.harness/stack-manifest.yml` does not, so no watch
covers its advisories (a product repo's watch skips estate components). Add the component to the
harness repo's manifest with `scope: estate`, in a reviewed pull request; or, if it is really the
repo's own, change it to `scope: repo` in that repo's manifest.

<a id="card-versions-behind"></a>

**versions-behind** (HX-VERSIONS). Read the row in the report or on the dashboard's "Versions and
updates" page. A missed update job: open Insights > Dependency graph > Dependabot, read the job
log and fix the cause (often a moved file or a bad `dependabot.yml`). A waiting security fix: merge
the Dependabot pull request, or bump the pin by hand (for a scanner image, change the one line in
`harness/images/<tool>/Dockerfile`). Inventory drift: list the new action, runner or image in
`harness/versions.yml`. A token expiring: rotate it before the date (SETUP-GUIDE 1.2).

<a id="dashboards"></a>

## 8. Dashboards

- **With Azure:** four Grafana dashboards (Azure Monitor dashboards with Grafana, free in the portal)
  show `HarnessResults_CL` and the Azure alert tables together, each named by what it shows:
  **Action needed** (`<DASHBOARD_NAME>-action-needed`), **Harness health** (`-health`) and **Pull
  requests and Actions** (`-prs-actions`), deployed by the `github-dashboards` step and redeployed by
  every upgrade, and **Azure and Entra** (`-azure-entra`), deployed once by `estate-dashboard` and
  then the team's. `DASHBOARD_NAME` defaults to `security-harness`. Three nightly collector jobs add
  the data the checks do not produce: Dependabot pull requests, Actions runs and each pull request
  gate run's archive (`harness/lib/harnesslib/collect.py`). See `harness/docs/SETUP-GUIDE.md` parts 2
  and 3.
- **Without Azure:** each nightly and watch run uploads `dashboard/dashboard.html` inside its run
  archive. The job summary links the artefact. Download it and open it in a browser: it is one
  self-contained file with no external requests, built from the run's results plus 30 days of
  history kept in the Actions cache.
- **Never** publish it with GitHub Pages: on the Team plan a Pages site from a private repo is
  public.

Both show the harness version (`harness/VERSION`) and a "Versions and updates" page (section 10).

<a id="files"></a>

## 9. Files

The `.harness/` files are the product repo's settings (start from `harness/templates/settings/`).
In the harness repo the defaults are `harness/config/<file>.yml`, and its own fixture settings are
in `.harness/`. Files marked "harness only" come with the release and cannot be overridden.

| Path | What |
| --- | --- |
| `harness/config/checks.yml` | Which checks each workflow must report, owners, response cards (harness only) |
| `.harness/rollout.yml` | Gate modes and dates |
| `.harness/suppressions.yml` | Time-limited exceptions |
| `.harness/alert-routes.yml` | Wake-up and not wake-up lists, GitHub routes |
| `.harness/estate.yml` | Nightly settings. In the harness repo also the estate jobs' settings: `repos:` (the product repos), `log_exports` (EST-08), `fortigate_diff` (EST-04), `deployed_runtime` (EST-05), `github_org` (GH-ORG); enabled in a product repo they are a configuration error |
| `.harness/app.yml` | Where the app lives: root folder, solution, `global.json`, infra folder (or `none`), test project globs and security test patterns (PR-06-SEC), `require_unit_tests` (PR-06), `projects_not_built` (deliberate projects outside the solution), login allowlist path. The scope keys are read from the base commit: a change applies from the next pull request. Defaults to the repo root |
| `.harness/guard.yml` | Allowlists only: extra anonymous methods, allowed key files. The key file types and the analyser rule pattern stay in `harness/config/guard.yml` |
| `.harness/updates.yml` | Per update job: auto-merge (off by default); Semgrep rule source |
| `.harness/stack-manifest.yml` | What the team runs, for the advisory watch and EST-01 (products, versions, `kev_canary`, `match.kev_product_patterns`). Required in a product repo: without it HX-POLICY blocks every pull request |
| `.harness/advisory-decisions.yml` | Affected or not affected, per advisory and component, for the escalating watch matches. Each entry needs an owner, `approved_by` (not the owner) and `expires` (at most 365 days after `date`) |
| `.harness/accepted-access.yml` | Expected access for GH-ACCESS, with owner, approver and expiry, and the `baseline_recorded_at` marker |
| `.harness/baseline.toml`, `.harness/owners.yml` | Repo settings for repo-baseline (GH-BASELINE) and the named owners, written by `repo-baseline init` |
| `harness/config/fix-hints.yml` | Fix text for the pull request comment, by rule id, test name, reason or check id (harness only) |
| `harness/VERSION`, `harness/CHANGELOG.md` | The harness version (semver) and what changed in each version |
| `harness/versions.yml` | Inventory of every component the harness runs, how it is pinned and what updates it |
| `harness/images/<tool>/Dockerfile` | Scanner image pins, one `FROM image:tag@sha256:...` line each (Dependabot updates them) |
| `harness/github/pr-gate/<ID>-<slug>/` | Files one check owns: Gitleaks config (PR-04), Semgrep rules (PR-02, PR-05), Checkov custom checks (PR-07), the basic-auth snippet (PR-07-BASICAUTH), the security tests guide (PR-06-SEC), and the dated baselines (`*.baseline.json`: Semgrep in PR-02, Checkov in PR-07) |
| `harness/lib/harnesslib/` | Result contract, aggregator, per-job status, parsers, notify, report, pull request comment (`prcomment.py`) |
| `harness/github/pr-gate/PR-06-SEC-security-tests/README.md`, [`examples/security-tests/`](../examples/security-tests/README.md) | How the harness runs security tests and how to add your own; the example security tests |
| `harness/report/build_dashboard.py` | Offline dashboard |
| `harness/azure/` | `setup.sh` and `setup-questions.json` (every step, setting, question and rule list, once); `lib/` (shared helpers); `steps/` (one file per setup command); `core/` (results table and DCR, the read-only estate identity); `notify/` (action groups, Teams and escalation Logic Apps, the paging-health alerts); `github/` (the harness alert rules and the three GitHub dashboards, redeployed by every upgrade); `estate/` (the Azure and Entra starter kit: rules, the W-4c export watch, the Azure and Entra dashboard, the VPN kit; the team's after install); `dashboards/` (generator and JSON of all four dashboards) |
| `harness/setup-guide/` | The **Setup and usage guide** as one local page: `index.html` (generated by `build.py` from `docs/USING.md`, `docs/SETUP-GUIDE.md`, `docs/CHECKS.md`, this README and `azure/setup-questions.json`; open it from disk), `inventory.py` (what the guide must cover) and `progress.py` (the live progress the Claude skill writes) |
| `.claude/skills/harness-setup/` | The Claude Code skill `/harness-setup`: one confirmed setup step at a time, and answers to "how do I ..." questions from the guide's sources, with the section to read |
| `team-azure-alerts/` (repo root) | The team's own Azure alert rule templates, next to the starter kit; the harness never reads it |
| `harness/github/advisory-watch/`, `harness/github/repo-baseline/` | Vendored `advisory-watch` and `repo-baseline` |
| `harness/validate/run-local.sh` | Run the PR gate's checks locally with Docker, with the gate's flags (PR-03, HX-SELFTEST, HX-ACTIONLINT and HX-SHELLCHECK have no local result) |
| `harness/validate/` (the rest) | `release-suite.sh` (all offline tiers on one commit), `docs_check.py` (links, anchors, dashes, denied names), `plants/` (planted scenarios for every security fix) and `live/` (drills and runners against test installs). How to use them: [harness/docs/TESTING.md](docs/TESTING.md) |
| `harness/tests/` | Unit tests (`pytest`) |
| `harness/docs/` | `USING.md` (the usage half of the Setup and usage guide), `SETUP-GUIDE.md`, `DECISIONS-3.4.md` (why the Azure setup and the jobs are split the way they are), `CHECKS.md`, `TESTING.md` (the test tiers and the release checklist), `SELF-IMPROVEMENT.md`, `BUILD-NOTES.md` (history), the lists (`TODO.md`, `TO-TEST.md`, `TO-CONFIGURE.md`) and the roadmaps |

Run the unit tests locally (the `selftest` job in `pr-gate` runs the same three suites on every
pull request and push in this repo as check HX-SELFTEST, so a broken harness blocks the verdict;
`gate.yml` turns the job on with `selftest: true`, and product repos skip it, since 3.2.0):

```sh
python3.12 -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r harness/requirements.txt -r harness/requirements-dev.txt
(cd harness && python -m pytest -q)
(cd harness/github/advisory-watch && python -m pytest -q)
(cd harness/github/repo-baseline && python -m pytest -q tests)
```

<a id="versions-and-updates"></a>

## 10. Versions and updates

**The harness version.** `harness/VERSION` holds one semver value (for example 3.4.0). Every job
summary, `verdict.json`, history record and dashboard shows it. When you change the harness,
raise the version and add an entry to `harness/CHANGELOG.md`: patch for a fix, minor for a new
check or option, major when a team must change something to keep the harness working. The team
owns the harness: there is no upstream copy to compare with.

**What is pinned, and what updates it.** `harness/versions.yml` lists every component the harness
runs: actions, scanner images, Python packages (the engine and the advisory watch), the .NET SDK,
the runner image, the Bicep CLI, the Semgrep rule packs and the Bicep API versions. For anything
Dependabot updates, the file names where the pin lives instead of repeating it, so it never goes
stale. A test (`harness/tests/test_versions.py`) and HX-VERSIONS fail when a workflow uses an
action, runner or image that is not listed.

**Who updates what.** Two kinds of update job (`kind` in `.harness/updates.yml`, `harness/config/updates.yml`
in the harness repo):

| Update job (`.github/dependabot.yml`) | Kind | Covers | Version updates | Security updates |
| --- | --- | --- | --- | --- |
| `nuget` | app | Every project, found from the solution at the repo root | Off by default (team setting) | On, one grouped pull request, never auto-merged |
| `npm` | app | Every `package.json` and lock file in the repo (`**/*`, no project paths). No pr-gate check reads `yarn.lock` yet | Off by default (team setting) | On, one grouped pull request, never auto-merged |
| `github-actions` | harness | Workflow actions (SHA pins; in a product repo, the harness callers' pins) | Always on | On |
| `pip-harness` | harness | `harness/requirements.txt` | Always on | On |
| `pip-tools` | harness | `harness/github/advisory-watch/requirements.txt` (repo-baseline has no dependencies) | Always on | On |
| `docker-scanners` | harness | `harness/images/*/Dockerfile`: Gitleaks, Semgrep, Checkov, actionlint, Azure CLI | Always on | On |
| `docker-harness` | harness | `harness/Dockerfile`, the harness image (FROM scratch today: nothing to update until it gains a base image) | Always on | On |

- **Harness updates** keep the harness's own pins current. That is the harness's job, so they are
  always on.
- **App updates** are the team's choice, per ecosystem, because a version update can break the
  app. In `updates.yml`, set `app_version_updates: off | weekly | monthly` (default `weekly`, up to 3
  open version update pull requests per ecosystem; `off` before 3.4.0, and the harness repo keeps its own `off`) on the
  `nuget` or `npm` job, and set `open-pull-requests-limit` and the interval in that
  `dependabot.yml` entry to match (WF-02 says what to set). `off` is
  `open-pull-requests-limit: 0`, which GitHub documents as the way to prevent version updates for
  one ecosystem. Security updates still arrive.
- `app_security_updates` is `on`: grouped pull requests as soon as a fix exists (npm: one for
  production and one for development dependencies; NuGet: one).
  These are never auto-merged, because a person checks the app. Setting it to `off` is refused:
  dependabot.yml has no per-ecosystem switch for security updates, only the repo-wide setting.
- **Vulnerability reporting does not depend on Dependabot pull requests.**
  - NuGet Audit (PR-01) blocks a pull request that brings in a package with a known High or
    Critical vulnerability.
  - EST-07 reports open Dependabot alerts every night, each with a due date from first detection
    (KEV 2 days or the KEV due date, critical 7, high 30, medium 90; `estate.yml` `deadlines`). It
    fails when an alert is overdue or when Dependabot could not make its security update (the summary
    names the parent package that holds it back, "upgrade first: <parent>"); open critical, high and
    KEV alerts not yet due are listed the first night without failing. Since 3.4.0 it also fails
    (`alert_dismissed_without_suppression`) for an alert dismissed in the last 30 days
    (`estate.yml` `github_alerts.closed_lookback_days`; Dependabot by a person or an auto-triage
    rule, code scanning) or a secret scanning alert resolved other than as revoked, unless a live
    EST-07 suppression covers it. The detail names who closed it and the reason code, never the
    comment. All pages of open code scanning alerts are read, oldest first. The
    per-alert list is in the run archive (`dependabot-alerts.json`).
  - Dependabot alerts are raised whether or not any update pull request is open.

**Installing the harness in your repo.** Check that `.github/dependabot.yml` covers your projects.
The app entries need no project paths: `nuget` reads from `/` (the solution, `Directory.Build.props`
and `Directory.Packages.props` with central package management), and `npm` uses `**/*` with
`exclude-paths` for `node_modules` and `wwwroot/lib`. The nightly tells you if anything is missed.
HX-VERSIONS looks for every manifest in the repo and FAILs on any file that no entry covers, with
the directory to add or the exclude-paths line to write. It skips `node_modules`, `bin`, `obj` and
`wwwroot/lib`. The manifests it looks for:

- `package.json`, `yarn.lock`, `package-lock.json`, `pnpm-lock.yaml`
- `*.csproj`, `Directory.Packages.props`, `packages.config`
- `requirements*.txt`
- `harness/images/*/Dockerfile`

App Dockerfiles are not checked; they have no update job yet.

**Grouped pull requests.** Groups are named after the job id. Version groups apply to app jobs
only once the team switches their version updates on.

| Group | What | When |
| --- | --- | --- |
| `<job>-security` (harness jobs, `nuget`) | Security updates, every package of the job in one pull request | As soon as an alert has a fix: no schedule, no cooldown. App jobs: never auto-merged |
| `npm-security-prod`, `npm-security-dev` | npm security updates split by `dependency-type` (production, development), so a broken dev tool does not hold back a production fix | As above |
| `<job>-minor-patch` | Version updates, minor and patch, one pull request | On the schedule |
| `<job>-major` (harness jobs) | Version updates, major, one separate pull request | On the schedule; never auto-merged |
| `nuget-abp`, `nuget-microsoft`, `nuget-test-tools` | App NuGet version updates, minor and patch: `Abp*`; `Microsoft.*` and `System.*`; `xunit*`, `coverlet*`, `Shouldly`. Listed before `nuget-minor-patch` (Dependabot uses the first group a package matches) | On the app's `app_version_updates` interval |

App jobs have no major group: a major arrives as its own pull request. `Abp*` and `Microsoft.*`
majors are ignored for NuGet (planned upgrades). GitHub applies `ignore` rules to security updates
too, so this can hold back a security fix that needs a new major; EST-07 then reports the alert.
`open-pull-requests-limit` is 5 per harness job, 0 on an app job while its version updates are off
and 3 when on (`app_open_pull_requests_limit`); GitHub caps open security update pull requests at
10 per repo, whatever the file says. Any other group fails WF-01. The 3.1.x app shape (three
groups) was accepted in 3.2.x only: from 3.3.0 WF-01 refuses it, with no baseline, and names the
groups to copy from `harness/templates/dependabot/dependabot.yml`. The 3.1.x limit (5) on an app
job with version updates on is still accepted.

**Labels.** The `labels` job in `dependabot-auto-merge.yml` adds `security-update` to a pull request
from a security group and `routine-update` to one from any other group (an ungrouped one gets no
label). It holds only `pull-requests: write` and checks out nothing. repo-baseline creates the
labels (`baseline.toml` `[labels]`).

**The schedule (one place).** `schedule` in `.harness/updates.yml` sets how often version
updates arrive: `interval` daily, weekly (default, with `day`) or monthly, plus `time`,
`timezone`, `cooldown_days` (7), `open_pull_requests_limit` (5, harness jobs) and
`app_open_pull_requests_limit` (3). Dependabot only reads
`.github/dependabot.yml`, so every entry there repeats these values. The two files are checked, not
generated: WF-02 in the pr-gate and HX-VERSIONS in the nightly FAIL when an entry differs, lacks
one of its groups or has an extra group, and the message says which value to set. To change
the schedule, edit `updates.yml` and every entry in `dependabot.yml` in the same pull request.
HX-VERSIONS takes its limits from the interval unless `estate.yml` sets them: no successful run in
4 / 8 / 32 days fails, an update pull request open 7 / 14 / 35 days warns (daily / weekly /
monthly).

In the harness repo every job runs daily at 06:00 in the schedule timezone (from 3.2.0) with a 7-day cooldown: a
release must be a week old before Dependabot opens a version update, and a harness fix is proposed
on the first day the cooldown allows. The product template stays weekly. Security updates ignore the schedule and the cooldown
(GitHub's Dependabot options reference lists both as "version updates only"). Not covered by
Dependabot, so the nightly check watches them: the .NET SDK in `global.json` (also EST-02), the
Bicep CLI, and the runner label. The Semgrep rule packs and Bicep API versions are listed with a
reason and shown as NOT_TRACKED.

**Scanner images.** Each image is one line in `harness/images/<tool>/Dockerfile`
(`FROM image:tag@sha256:digest`). `harness/bin/setup-job.sh` exports `GITLEAKS_IMAGE`, `SEMGREP_IMAGE`,
`CHECKOV_IMAGE` and the rest from those files, and stops the job if a pin has no digest. To bump an
image by hand, change that one line. No workflow pins an image itself.

<a id="scanner-mirror"></a>
**Scanner image copies (ghcr.io).** Anonymous Docker Hub pulls on shared GitHub runners hit Docker
Hub's rate limit, so the harness repo keeps a copy of each Docker Hub scanner image (gitleaks,
semgrep, checkov, actionlint, syft), with the same digest, at
`ghcr.io/<owner>/<repo>/scanners/<tool>:<tag>`. The workflow `mirror-scanners.yml` makes the copies:
on `main` when `harness/images` changes, every Monday, and by hand (Actions, "Mirror scanner images
to ghcr.io", Run workflow). Each harness job pulls the images it runs from the copy (three tries).
If the copy is missing or not readable, it pulls the Docker Hub reference with the same digest
(never a tag) and writes a warning that says which source it used. A Dependabot bump of a pin uses
Docker Hub on its own pull request until it is merged and the mirror run has copied the new digest.
`azure-cli` (mcr.microsoft.com) is not copied: Microsoft's registry has no such limit. The release
build checks that every pin has its copy with the pinned digest and stops otherwise ("Scanner
mirror" step); run `mirror-scanners.yml` on `main` and run build again. A new job that runs
`setup-job.sh` must be added to `versions.JOB_IMAGES`, or a test fails. The five packages are public
while this repo is public; when it goes private, give each product repo Actions access to them, see [TO-CONFIGURE.md](docs/TO-CONFIGURE.md).

**HX-VERSIONS (nightly).** Rollout mode `block-new`:

| Finding | Result |
| --- | --- |
| An update job with no successful Dependabot run in 8 days (weekly schedule). Not for an app job whose version updates are off: shown as NOT_TRACKED | FAIL (the nightly turns red) |
| A newer release fixes a GitHub advisory that affects the pinned version (.NET: a newer security release) | FAIL |
| A caller pins a harness commit that is not a release: the `# vX.Y.Z` tag does not exist, the commit is not that tag's commit, or the version comment is missing (`harness_pin_not_release`, 3.3.0; a release-candidate pin too) | FAIL |
| A workflow uses an action, runner or image not in `versions.yml`; `updates.yml` and `dependabot.yml` disagree (jobs, schedule, groups, app settings); a manifest in the repo that no `dependabot.yml` entry covers | FAIL |
| More than 60 days behind the first newer release; a Dependabot pull request (single or grouped) open more than 14 days; a reader token expiring within 14 days | WARN |
| A lookup failed (GitHub, PyPI, .NET metadata), a Dependabot run title could not be read, or `ESTATE_READER_TOKEN` / `BASELINE_TOKEN` rejected by GitHub | ERROR, never PASS |

The update jobs view shows, per job, how many pull requests are open and of which kind (for
example "1 minor-patch, 1 security"); a grouped pull request is tied to its job by its group name.
A component's pending pull request names its group. Dependabot closes a group pull request and opens
a new one (new branch digest) when the set of updates in it changes. The age therefore counts from
the first pull request in that chain: an unmerged closed pull request of the same group, closed
within two hours of the next one opening.

Dependabot runs are read from `GET /repos/{owner}/{repo}/actions/runs?event=dynamic`. Their titles
(`pip in /harness - Update #123`) are not a documented format: a title the check cannot read makes
that job ERROR, not PASS. Release notes are not read for "security": only GitHub advisories count.
A component with no advisory source (the Bicep CLI) shows "not detectable". The limits live in
`.harness/estate.yml` under `versions:`.

**Auto-merge (optional, off).** `.harness/updates.yml` sets `auto_merge` per update job:
`off` (default), `patch`, or `patch-and-minor`. With every job `off`, the `dependabot-auto-merge`
workflow only labels the pull request (its `labels` job, below) and merges nothing. When a job allows the update type, the workflow
runs `gh pr merge --auto --squash`: GitHub merges once "Final verdict" and the approvals the ruleset asks
for are in. Never auto-merged, enforced in `harnesslib/updates.py` and tested: semver-major
updates, unknown update types, the docker ecosystem (scanner images), pull requests not opened by
Dependabot, and any `main` where "Final verdict" is not a required check. A grouped pull request is
judged by every dependency in it (fetch-metadata's `updated-dependencies-json`), not only by the
highest update type: one major or unknown update keeps the whole group waiting, and a
`<job>-major` group is never taken. An app job's security groups (`<job>-security`,
`npm-security-prod`, `npm-security-dev`) are never taken either; a
harness job's security group of patch or minor fixes follows the job's setting like any other. Turning it on also needs the
repo setting "Allow auto-merge" and `allow_auto_merge = true` in
`.harness/baseline.toml` (SETUP-GUIDE 1.4). The ruleset's approval rule still
applies: with one required approval, someone must still approve each pull request.

**Reader tokens.** One token is enough for every reader in the nightly: a fine-grained personal
access token (or a GitHub App) on this repo with these repository permissions, all **Read**:
Administration, Metadata, Variables, Environments, Actions, Issues, Contents, Webhooks, Secrets, Code scanning alerts, Secret
scanning alerts, Dependabot alerts (SETUP-GUIDE 1.2). Store it as the secret `BASELINE_TOKEN` on
the `harness-main` environment (`gh secret set BASELINE_TOKEN --env harness-main`; a repository
secret works too); `ESTATE_READER_TOKEN` is only needed if
the team wants a separate token for the alerts. Each reader takes the first one that is set:

| Check | Token order |
| --- | --- |
| EST-07 (alerts) | `ESTATE_READER_TOKEN`, `BASELINE_TOKEN`, the job token |
| GH-BASELINE (settings) | `BASELINE_TOKEN`, `ESTATE_READER_TOKEN`, the job token |
| HX-VERSIONS | the job token; the secrets only for their expiry date |

Surrounding whitespace in a secret (a trailing newline from a paste) is removed before use. When
GitHub still rejects a secret, the check reports ERROR with "`<NAME>` is set but GitHub rejects it:
copy it again and re-run `gh secret set <NAME>`", never an exception name. With the job token only,
secret scanning alerts and some repo settings cannot be read, so EST-07 and GH-BASELINE show ERROR
for those parts (expected, never PASS).

Before CodeQL has analysed the default branch once, GitHub answers the code scanning alerts call
with 404. EST-07 then shows ERROR with the reason `no_codeql_analysis_on_default_branch` ("no CodeQL
analysis on the default branch yet"). It clears by itself on the first nightly after the `codeql`
workflow has run on the default branch (the first push or merge there, or run it by hand).

**Semgrep rule packs.** `semgrep_rules: live` (default) fetches `p/csharp` and `p/secrets` from the
Semgrep registry on every run, so rules can change without a pull request. `vendored` (a snapshot
in the repo with a monthly update pull request) is not implemented yet: choosing it stops the
Semgrep job with a configuration error, and PR-02, PR-02-HX and PR-05 report ERROR.

<a id="central-harness"></a>
## 11. Central harness: product repos call it

The harness lives in one repo (this one). A product repo keeps only short caller workflows, a
settings folder and its own security tests; the harness code runs from a released, versioned
container image. Nothing assumes the harness and the app share a repo.

| Where | What |
|---|---|
| this repo | the reusable workflows (`.github/workflows/*.yml`, `on: workflow_call`), the harness code (`harness/`), the image (`harness/Dockerfile`), the release workflow, the caller and settings templates (`harness/templates/`) |
| product repo `.github/workflows/` | the callers from `harness/templates/caller/` (repo-watch, codeql, dependabot-auto-merge, full-scan, repo-nightly, pr-gate, and self-improve when the repo uses self-improvement), each pinned to a release commit SHA with its `# vX.Y.Z` comment, and granting `packages: read` (HX-VERSIONS fails when the tag is missing, the SHA is not that release's commit, or the comment is missing: a pin to a commit that is not a release is a red nightly, 3.3.0) |
| product repo `.harness/` | `app.yml`, `rollout.yml`, `suppressions.yml`, `estate.yml`, `updates.yml`, `alert-routes.yml`, `stack-manifest.yml` (required), `advisory-decisions.yml`, `accepted-access.yml`, `guard.yml` (allowlists only), `owners.yml` and `baseline.toml` (from `repo-baseline init`), `baselines/`, optional `semgrep-rules/` and `locked-rules.yml` |
| product repo tests | its own security test projects (PR-06-SEC), found by `app.yml` `security_test_projects` |

**How a job gets the harness.** Each reusable workflow carries `HARNESS_IMAGE`, the harness image
pinned by digest. A job pulls it, copies `/harness` out of it into `$RUNNER_TEMP/harness`
(`HARNESS_HOME`) and runs from there on the runner (the scanner containers need the runner's
paths, so the jobs do not run inside the image). Settings are read from the calling repo
(`HARNESS_SETTINGS_DIR`, input `settings-dir`, default `.harness`), with the harness defaults as a
fallback. `checks.yml`, `fix-hints.yml`, the guard patterns, the scanner rules and the image pins
come from the harness only: a product repo cannot switch a check off with its own copy. On this
repo's `main` the image pin is empty and the jobs use this repo's own `harness/` folder.

**What WF-01 adds in a product repo.** Every call to the harness (this source, any workflow file
named like a harness workflow, or any call passing `settings-dir` or `harness-image`) must be
this harness (the source written into the image at release), pinned to a full commit SHA, and
one of them must be `pr-gate.yml`. A branch, a tag or another repo fails WF-01; the product's
own reusable workflows and pinned third-party ones are not affected. Exactly one job may have the
job id `verdict` or the name "Final verdict" (or the old name `verdict`), the caller's, and a job
name expression that could render as either is refused. That job must match the template's `verdict` job (needs
the harness call, `if: always()`, reads its `verdict` output, no `continue-on-error`). HX-VERSIONS
compares the pinned release with the latest release. A harness pin older than the base commit's pin
of the same harness workflow (release order) fails WF-01 (`wf-harness-downgrade`, 4.0.0-beta.5).
Because a pull request's gate runs from its own caller, an older release's gate would not know that
rule: the pin check (`pin-check.yml`, below) refuses the downgrade from the base branch. Every dashboard row carries the harness
version and source, for example `4.0.0-beta.6 (OWNER/dotnet-azure-security-harness)`; anything else (for
example `workspace`) is not the central harness.

**Required check name.** Called through a caller job, the harness's own verdict job shows as
`Security checks / Results and fix-it summary` (with the fix-it summary). The caller template adds a
small job (job id `verdict`) that passes only when that verdict passed (output `verdict` of the
reusable workflow). It shows as **"Final verdict"** on a full run and as **"Draft verdict"** on a
draft, so the required status check is "Final verdict" in every repo, as in `baseline.toml`.
GitHub matches the name exactly; "Draft verdict" never satisfies it, and an old caller that still
reports `verdict` leaves it expected (3.3: copy the caller template and switch the ruleset with
repo-baseline, SETUP-GUIDE 1.8). This repo runs
the gate the same way, from `.github/workflows/gate.yml`: `pr-gate.yml` has no triggers of its
own, so each pull request runs the gate once. The baseline ruleset binds the check to the GitHub
Actions app (`status_checks_integration_id = 15368`): a "Final verdict" check from another GitHub App
does not satisfy it. A workflow job's own token can still post one that counts (next paragraph).

<a id="required-check-trust"></a>
**What "Final verdict" proves, and what protects it (tested live in 3.3.0).** The ruleset requires
"Final verdict" from GitHub Actions (app 15368). That binding keeps out other GitHub Apps, but not a
workflow job's own token: a job with `checks: write` can post a check run named "Final verdict", and
one with `statuses: write` a commit status of that name, and GitHub counts both as the required
check. What holds:

- Fork pull requests: the job token is read-only whatever the workflow asks for, so a fork cannot post
  a check or a status at all; fork workflows also wait for approval (repo-baseline floor).
- Same-repo pull requests: WF-01 (`wf-check-write`) fails any job holding `checks: write`,
  `statuses: write` or `write-all`, so the real "Final verdict" turns red, and a red real check blocks
  the merge whether a fake was posted before or after it. A job cannot rewrite the real check run
  either: GitHub refuses (HTTP 403) a change to a check run that Actions created for a job.
- What WF-01 cannot cover: the real "Final verdict" exists only from the moment its job starts, after
  all the scan jobs. Until then a fake passing check is the only one, and the pull request reads as
  mergeable. A pull request can also switch the gate off (edit the caller's `on:`) and post its own
  check, and then no real verdict ever comes. 3.3.0 said both need a change under `/.github/`; that was wrong (3.4.0): a workflow
  on another branch of the repo can post the fake, so a pull request that changes nothing under
  `/.github/` can still carry one. Prevention is the organisation required workflow below. Code
  owner review of `/.github/` with approval of the last push (the repo-baseline floor:
  `ruleset.branch.floor.approvals`, `codeowners.floor`) covers the changes that are under it.
  Detection is **GH-GATEPROOF** (nightly, always blocks): every pull request merged to the default
  branch in the last two days must have had a green "Final verdict" **job** in a real pr-gate run
  on its head commit, and every update of the default branch (push, force push, merge) a pr-gate
  push run. It reads the Actions jobs, never the check list, so a check posted by another workflow
  proves nothing to it. FAIL `final_verdict_not_from_gate` (a fake check, a `[skip ci]` head, a
  cancelled or deleted gate run, a draft run only, or a merge past a red verdict),
  FAIL `main_commit_without_gate_run` (a `[skip ci]` merge message, a force push) or ERROR
  `github_api_error`. Updates newer than 15 minutes wait for the next night; a pull request
  merged by Dependabot auto-merge armed with the job token passes with a note when its head had a
  real green verdict. A pull request merged with a caller from before 3.3.0 (outer job `verdict`,
  not `Final verdict`) is reported for up to two nights after the upgrade. A repo with one maintainer cannot have
  that and verify reports it as NOT_CONFIGURED, never PASS. In an organisation, a ruleset that
  requires a workflow to pass from a central repo closes this fully (SETUP-GUIDE 1.8).
- Skip-CI markers (3.4.0): GitHub runs no workflow on a commit whose message holds `[skip ci]`,
  `[ci skip]`, `[no ci]`, `[skip actions]`, `[actions skip]` or a `skip-checks: true` trailer, and a
  squash merge's message is built from the pull request's title, body and commits. WF-01
  `skip_ci_marker` (locked) blocks a pull request whose title, body or any commit message holds one,
  in any case or spacing (the policy job reads the title and body from the event payload file,
  never through the shell). Remove the marker; to write about one, leave out the brackets. Editing
  the title or body does not start a new gate run (the callers run on `opened`, `synchronize`,
  `reopened` and `ready_for_review`): push a commit, or close and reopen the pull request
  (re-running the jobs reads the old title and body again). A Dependabot pull request quotes
  upstream release notes and commit lists: edit its body, then close and reopen it or comment
  `@dependabot rebase` (`@dependabot recreate` writes the body again). The commits are read as raw
  objects, so author, committer and co-author names count too. The merge dialog can still edit the
  squash message, so GH-GATEPROOF `main_commit_without_gate_run` stays the backstop.

<a id="trust-boundaries"></a>
**How the verdict trusts the results.** Each check belongs to one job (`job:` in `checks.yml`).
Each job uploads its own `harness-results-<job>` artifact and publishes a digest of it as a job
output; the verdict downloads the artifacts into one folder per job (never merged), refuses an
artifact that does not match its job's digest, and refuses a result for a check from a job that
does not own it (HX-RESULTS blocks).

Inside a job, the rule is: a check can be changed only by the app code that ran in that job
before the check was recorded, never by code that runs after. The build job runs the app's own
code three times (restore and build run its MSBuild targets, then its unit tests), so it records
in three stages and seals each one: a Record step writes its checks and publishes a seal
(`PR-01+PR-01-MED:<sha256>`) as a step output, which no later step can change, and the job's
digest output is its seals. The verdict refuses a result file that does not match its seal or is
under none. The Record steps use a fixed shell, Python and harness path from the harness step's
outputs, not from `$GITHUB_ENV`, and read the restore and build exit codes from step outputs.

Python never imports from the working folder or the user site (3.3.0). Every harness workflow sets
`PYTHONSAFEPATH=1` and `PYTHONNOUSERSITE=1` at the top, `harness/bin/setup-job.sh` writes both to
`$GITHUB_ENV`, and the harness scripts start Python with `-P`. So a `harnesslib/`, `json.py` or
`pip/` that a pull request adds anywhere in the checkout is never imported in place of the harness
or the standard library, in any job. The jobs that run none of the app's code (secrets, Semgrep,
IaC, policy, the verdict, the comment) take Python and the harness path from `$GITHUB_ENV`, which
only the harness step writes there; only the build and security test jobs need the fixed paths
above. The verdict and comment jobs also run their Python steps from `$RUNNER_TEMP`, outside the
checkout, and the comment job checks nothing out when the harness image is pinned (in the harness
repo it checks out the base commit's `harness/` only, for a pull request into the default branch).

| Check | Recorded after | Trusts (pull request code that ran before it in the same job) |
|---|---|---|
| PR-01, PR-01-MED | restore | the restore: MSBuild evaluation and any target hooked into restore |
| PR-01-CA (and a failed build) | build | the restore and the build |
| PR-06 | unit tests | the restore, the build and the unit tests themselves |
| PR-06-SEC | security tests | the security test build and run |
| HX-SELFTEST (harness repo only) | the harness's own tests | the pull request's tests |

Code from the pull request runs as the runner user, which on a GitHub-hosted runner can use
`sudo`, so before a check is recorded it can change anything in that job, including the
harness copy in `$RUNNER_TEMP`. That is inherent to running the app's code at all: those rows are
only as trustworthy as the code that ran before them, and code review is the control. What the
seals rule out is the common case: a unit test or a build target rewriting a result recorded
before it ran. The nightly's EST-06 restores the default branch (already reviewed) in a job of its
own with a read-only token and no secret, cloud identity or environment (3.3.0); the estate job takes
its one result file only when it matches that job's digest output, so the merged code's MSBuild
targets never run beside the nightly's tokens and webhooks.

The record steps that run after the app's own code (seal-restore, seal-build, seal-tests and the
security tests) export `HARNESS_BASE_REF` from the event, not from `$GITHUB_ENV`, and recompute the
base-commit reads with git. App code running as root on the runner could change `.git` before
they run: that is the trust boundary above, documented and not closed.

The harness writes its reports, results and state under `harness-out/` and `harness-state/`, and the
scanner reports (Semgrep, Checkov, Gitleaks) go to `$RUNNER_TEMP`, outside the checkout. A checkout
that already has `harness-out/` or `harness-state/` (committed to the repo) fails every job at the
harness step, before any scanner runs; the folder is removed first, so no Record step can read a
report this run did not write. The comment and notify jobs use the run archive only when it matches
the digest the verdict job published, and the nightly takes EST-06 the same way. Semgrep runs with
no size limit and lists the files it left out: a C# file it could not scan (timeout, out of memory,
a parse failure) makes PR-02, PR-02-HX and PR-05 ERROR, never a pass. A file it parsed in part
(`public partial class Program;` is a common case) is scanned except that span, and the result says
so.

What code owner review covers. The block `repo-baseline init` writes in `.github/CODEOWNERS` needs
a review from the dev lead or the security owner for:

- `/.github/` (workflows, callers, Dependabot);
- the files MSBuild, NuGet and the dotnet CLI pick up on their own, in any folder:
  `Directory.Build.props`, `Directory.Build.targets`, `Directory.Build.rsp`,
  `Directory.Packages.props`, `global.json` and `NuGet.Config` (three casings, `NuGet.Config`,
  `NuGet.config` and `nuget.config`, because CODEOWNERS is case-sensitive);
- every `*.props` and `*.targets` file (`**/*.props`, `**/*.targets`);
- the solution files (`*.sln` and `*.slnx`) and the security test projects (the folder and the
  `.csproj` of each `security_test_projects` pattern; the security owner alone), because adding or
  swapping them changes what the gate builds and runs (3.4.0);
- the solution files (`*.sln` and `*.slnx`) and the security test projects (the folder and the
  `.csproj` of each `security_test_projects` pattern; the security owner alone), because adding or
  swapping them changes what the gate builds and runs (3.4.0);
- the settings folder (`.harness/`), with the security owner on rollout, suppressions, alert
  routes, owners, baseline and baselines.

Project files (`*.csproj`) are not owned by default, because most pull requests touch one; the
block carries a commented-out `**/*.csproj` line to switch that on. Without it, a csproj change gets
the ordinary required approval, and the harness checks part of it: a new or changed
`PackageReference` is restored and audited by PR-01 itself, and turning NuGet Audit down in a
project (`NuGetAudit`, `NoWarn`, `TreatAsLocalProperty` and the like) fails HX-SUPPRESS, as does a
`NuGetAuditSuppress` that is not an active suppressions.yml entry. A target, an
`<Exec>` or an `<Import>` added in a csproj is not checked by the harness: it runs at restore or
build like any other MSBuild code, so uncomment the csproj line if that matters to you.

**Workspace mode and the test image.** The harness step uses the repo's own `harness/` folder
only when the reusable workflow's repo (`job.workflow_repository`) is the calling repo, that is
in the harness repo itself; a product repo calling a commit without a pinned image fails. The
`harness-image` input is refused outside the harness repo, and a release pins the image on the
`# harness-image` line itself, so the input has no effect in a release. Central mode (self-tests,
semgrep excluding `harness/`) is decided the same way, never by files in the checkout.

**Private harness repo.** A caller's `GITHUB_TOKEN` cannot read another private repo, which is why
the code comes as an image. For private use: in this repo, Settings, Actions, General, Access,
allow access from repositories in the organisation (so callers can use the reusable workflows);
in the harness package settings on GitHub Packages, Manage Actions access, add each product repo
with Read (the callers grant `packages: read`); and in the organisation settings, Code security,
Dependabot, "Grant Dependabot access to private repositories": add this repo. The product repos'
harness-bump pull requests come from their `github-actions` Dependabot job, which must read this
repo's tags; Actions access and package access do not cover it, and without it no bump pull request
arrives. Each product repo also needs the secret `HARNESS_RELEASE_TOKEN` (Contents: read on this
repo only), as an Actions secret and as a Dependabot secret, set before this repo goes private: WF-01
reads this repo's releases with it and is ERROR on every pull request without it (USING, "Private
harness checklist"). While this repo is public the package can be public and none of these steps is needed.

<a id="ghcr-housekeeping"></a>
**Package roles and housekeeping.** In the harness package settings, Manage Actions access, give
this repo the **Write** role: the gate pushes `ci-<commit>` images and the release pushes
`:X.Y.Z`. Do not give it Admin. With Admin, the job token of any workflow on any branch of this
repo can delete package versions, a released image included, and every product repo on that
release then fails at the image pull.

The weekly `ghcr-cleanup` workflow only lists the `ci-<commit>` versions that may go. It stops
(exit 2) when the release digests it protects are not complete: a `v*` tag missing from the
checkout, a tag that pins no image digest, or a tag list it cannot read. The package admin deletes
the listed versions from a laptop, with their own token, from a clone with every tag fetched:

```sh
git fetch origin --tags
gh auth refresh -s read:packages,delete:packages
GH_TOKEN=$(gh auth token) PYTHONPATH=harness/lib python3.12 -P -m harnesslib.ghcr --owner OWNER \
  --package dotnet-azure-security-harness --repo OWNER/dotnet-azure-security-harness --git . --apply
```

### Installing in a product repo

The full walk-through, with checks after each step, is part 1 of `harness/docs/SETUP-GUIDE.md`.
The examples use release v4.0.0-beta.6, the harness at `OWNER/dotnet-azure-security-harness` and the product
repo `OWNER/APP`, cloned side by side.

1. Pick a release and clone the harness at its tag:
   ```sh
   gh release view v4.0.0-beta.6 -R OWNER/dotnet-azure-security-harness        # the image digest is in the notes
   git -c advice.detachedHead=false clone --branch v4.0.0-beta.6 https://github.com/OWNER/dotnet-azure-security-harness
   git -C dotnet-azure-security-harness rev-parse HEAD                    # the commit SHA to pin
   ```
2. Copy `harness/templates/caller/*.yml` to the product repo's `.github/workflows/`. In each file
   replace the placeholder `OWNER/HARNESS` with the harness repo's owner/repo (your clone's `origin`
   remote; `install-callers` in [SETUP-GUIDE 1.1](docs/SETUP-GUIDE.md#11-copy-the-callers-and-settings-in)
   does it), `CHANGE-ME-40-char-commit-sha` with that SHA, and set the comment to the
   tag, for example `@<40-char sha> # v4.0.0-beta.6`. Dependabot then bumps both. Keep the
   `packages: read` grant of each template: the jobs pull the harness image with it.
   The callers trigger on `branches: [main]` (marked `# your default branch`). If the default
   branch is not `main`, those lines must name it, or the gate never runs: `repo-baseline init`
   (step 5) sets them from the repo, and HX-VERSIONS warns when a caller leaves the default
   branch out.
   `harness/bin/install-callers` does this step, and an upgrade: it re-pins the callers a repo
   has, keeps the team's edits, and says when one differs from the new template. From the product
   checkout, with the harness clone at the release tag beside it:
   `python3.12 ../dotnet-azure-security-harness/harness/bin/install-callers --repo-dir . --apply` (a dry
   run without `--apply`; `--self-improve` adds that caller; `--help` lists the rest). It refuses a
   checkout with uncommitted changes and a version without a release tag, and prints the
   `repo-baseline` command of step 5.
3. Copy `harness/templates/settings/` to `.harness/` and `harness/templates/dependabot/dependabot.yml`
   to `.github/dependabot.yml`. Set `.harness/app.yml` (where the solution, `global.json`, infra
   and test projects are; `infra_dir: none` when the repo has no Bicep), the dates in
   `.harness/rollout.yml`, and the team's stack in `.harness/stack-manifest.yml` (required: without
   it HX-POLICY blocks every pull request).
4. Add your security test projects (see `examples/security-tests/` for models).
5. From the product checkout, run `repo-baseline init` from the release tree you cloned. It reads
   the harness source from the clone's `origin` remote (or `--harness-source OWNER/REPO`), writes
   `.harness/baseline.toml`, `.harness/owners.yml` and the CODEOWNERS block, and adds
   `OWNER/dotnet-azure-security-harness/.github/workflows/*@*` to the allowed actions:
   ```sh
   cd APP
   python3.12 ../dotnet-azure-security-harness/harness/github/repo-baseline/repo-baseline init --repo OWNER/APP
   ```
   `init` asks for the code owners (at least one person with write access, never a bot or an agent).
   With a single owner it asks whether that owner may bypass the review through a pull request (each
   use is listed by GH-BASELINE) or names a second reviewer. The plan keeps the required checks in the
   ruleset `baseline-default-branch`, which never has a bypass, and the reviews in
   `baseline-code-owner-review`.
   Commit everything in a pull request. Then review and apply the repo settings (`--config` goes
   before the subcommand):
   ```sh
   RB=../dotnet-azure-security-harness/harness/github/repo-baseline/repo-baseline
   python3.12 $RB --config .harness/baseline.toml plan --repo OWNER/APP
   python3.12 $RB --config .harness/baseline.toml plan --repo OWNER/APP --apply
   python3.12 $RB --config .harness/baseline.toml verify --repo OWNER/APP
   ```
   Once the callers are merged to the default branch, run `plan` and `plan --apply` again: repo-baseline
   then adds the pin check, `"Harness pin check / Pin not older than the base"`, to the required checks
   on its own. Do not list it in `branch_ruleset.required_status_checks`: a listed name is required
   at once, before the caller is there to report it. Its caller `pin-check.yml` runs on
   `pull_request_target`, so GitHub takes the caller and its pin from the default branch: a pull request
   cannot move the harness back to an older release (whose gate would judge it) by editing its own
   callers. It reads the workflow files of the pull request's merge commit through the API and never
   checks out its code. An intentional rollback: a pull request opened by a person, with the label
   `harness-pin-rollback`, whose latest commit someone else with write access approved. Required before the caller is on the default branch, the
   check never reports and holds every pull request. In a public repo GitHub blocks
   `pull_request_target` by default: allow it for `pin-check.yml` only (Settings > Actions > Policies).
   The strongest form is an organisation ruleset that requires the workflow from the harness repo.
   With the Integrity add-on, `install-callers` also adds the `integrity` and `integrity-verdict` jobs
   to `pr-gate.yml`. Once that caller is on the default branch, `repo-baseline plan --apply` adds the
   second required check, "Integrity verdict (base checked)" ([INTEGRITY.md](docs/INTEGRITY.md)). Not before: a
   required check that never reports holds every pull request.
6. Secrets and variables in the product repo as in the setup guide (`BASELINE_TOKEN`, the Azure
   variables, the `harness-main` environment). The Azure federated credential is the product
   repo's own: `harness/azure/setup.sh` names it `github-<owner>-<repo>-<env>-<8-character hash>` (3.3.0; a credential made earlier keeps its name), and
   `python3.12 $RB --config .harness/baseline.toml oidc --repo OWNER/APP` prints its subject.
7. Optional: the local secret hook (next section), so a secret is caught on the developer's machine
   before it is ever pushed.

<a id="local-secret-hook"></a>
### Local secret hook

A Git pre-commit hook that runs Gitleaks on the staged changes, with the same rules as PR-04. A
secret caught there never leaves the machine, so it never needs rotating. Since 3.4.0 it is part of
every repo's onboarding: `repo-baseline init` writes it (SETUP-GUIDE 1.12; `--no-hooks` leaves it
out), and `repo-baseline verify` shows whether `.githooks/pre-commit` is on the default branch
(`local.githooks`, information only, never a failure). It blocks a commit only when Gitleaks finds a
staged secret ("COMMIT BLOCKED"), and never for any other reason: it lets the commit through when
Gitleaks is missing, too old or fails (it prints how to install it), `--no-verify` skips it (the pull
request gate then fails instead), and a clone with its own hook or `core.hooksPath` is left alone. The
pull request gate stays the enforcement.

- **Install**: `repo-baseline init` runs this for you; on its own, from the release tree:
  ```sh
  ../dotnet-azure-security-harness/harness/bin/install-hooks.sh --target . --msbuild
  ```
  It writes `.githooks/` in the product repo: `pre-commit` (POSIX sh, runs under Git for Windows),
  `gitleaks.toml` (the harness's `harness/github/pr-gate/PR-04-gitleaks/gitleaks.toml` merged with the
  default rules it extends, `default/gitleaks.toml`, one self-contained file with the version in its header), `githooks.targets` and a `.gitattributes` that keeps LF line
  endings. It turns the hook on in that clone (`git config core.hooksPath .githooks`), and with
  `--msbuild` adds the import below to `Directory.Build.targets` (or prints it when the file exists).
  Commit `.githooks/` in a pull request. Re-run the script after each harness upgrade, so the copied
  rules follow the gate.
- **Every other clone** turns it on with its first local build, through the import in the root
  `Directory.Build.targets`:
  ```xml
  <Import Project="$(MSBuildThisFileDirectory).githooks/githooks.targets" Condition="Exists('$(MSBuildThisFileDirectory).githooks/githooks.targets')" />
  ```
  The target sets `core.hooksPath` only on a developer build (not when `CI`, `GITHUB_ACTIONS` or
  `TF_BUILD` is set, not in a design-time build), only when `core.hooksPath` is not set already and
  the clone has no `.git/hooks/pre-commit` of its own. It never fails a build and says nothing unless
  it changed the setting. Without the import: `git config core.hooksPath .githooks` once per clone.
- **What it shows:** file, line and rule for each finding; the value is always redacted. Like the
  gate it ignores `gitleaks:allow` comments. A staged file git shows as binary (UTF-16, UTF-32, NUL
  bytes, or a `-diff` attribute) is copied with its NUL bytes removed and scanned too (4.0.0-beta.5). Gitleaks 8 still reads a `.gitleaksignore` at the top of
  the repo, so the hook warns about one (the gate fails HX-SUPPRESS on it).
- **Each developer** needs Gitleaks 8.25 or later: `brew install gitleaks`, `winget install --id
  Gitleaks.Gitleaks`, or a release binary. The hook prints a Docker one-liner as well.
- **Skipping:** `git commit --no-verify` skips it for one commit, and `-p:HarnessGitHooks=false` keeps a
  build from turning it on. To keep it off in one clone: `git config core.hooksPath .git/hooks`. The
  push is still checked by PR-04.
- **Ownership:** the hook runs on every developer's machine, so `/.githooks/` is in the CODEOWNERS
  block `repo-baseline init` writes (from 3.2.0; re-run init or add the line by hand).

<a id="changing-the-harness"></a>
### Changing the harness

A change to the harness is a pull request to this repo, reviewed by the security owner, then a
release. Product repos get it through their Dependabot `github-actions` job, which bumps the
pinned SHA and the version comment in the callers; that bump is an ordinary pull request in the
product repo, gated by its own "Final verdict".

<a id="releasing-the-harness"></a>
### Releasing the harness

Before step 1 is released, the offline suite must pass on the release commit: T1, full T2 and T7
(with the names file), `harness/validate/release-suite.sh --jobs 3`, then the live tiers; the order
and the pass rules are in [harness/docs/TESTING.md](docs/TESTING.md), "Release checklist".
`release.sh` R0 checks the suite's `summary.txt`.

A release has four steps. The `release` workflow does steps 2 and 4 from `main`, in the
`harness-release` environment: each run waits until a reviewer of that environment approves it.
Step 3 is done by hand, and only the repo admin can do it. Two tag rulesets cover `v*` tags: one
lets only the Repository admin role create a `v*` tag (creation, with the admin bypass); the other
stops everyone, the admin included, from moving or deleting one (update, deletion and force push,
no bypass). A pushed `v*` tag is therefore permanent. The workflow never creates or pushes a tag.
Since 3.4.0 the creation ruleset is the product-repo default too (`[tag_ruleset] restrict_creation =
true`, with `admin_bypass` following it): only a repo admin creates a `v*` tag. A repo whose release
automation pushes `v*` tags with a token sets `restrict_creation = false` in `.harness/baseline.toml`.
An environment with required reviewers (`harness-release`, `prod`) is applied with
`can_admins_bypass: false`, so a repo admin cannot deploy or release past the reviewers; `verify`
FAILs `env.<name>.admin_bypass` while the live value is true (GitHub's default).
The example releases version X.Y.Z (tag `vX.Y.Z`); for a beta read X.Y.Z-beta.N. Put the version
you release in every place it says X.Y.Z.

1. Merge the change through a pull request, with `harness/VERSION` (`X.Y.Z`) and a
   `harness/CHANGELOG.md` entry. Call that merge commit on `main` X.
2. **Build.** Run the `release` workflow on `main` with version `X.Y.Z` and step `build`, and
   approve the run. Before it builds, `harnesslib.releasecheck preflight` checks that:
   - X is on `main` and was merged there through a pull request whose "Final verdict" passed;
   - `harness/VERSION` and the CHANGELOG say X.Y.Z;
   - no tag `vX.Y.Z` exists (read through the API with the job token, so a private repo works),
     and no image `ghcr.io/OWNER/dotnet-azure-security-harness:X.Y.Z` exists;
   - `harness/config/release.yml` can work on this repo: `attestation: required` on a private repo
     stops here, before anything is built ([Attestation and the repo's plan](#release-attestation)).

   It then builds `harness/Dockerfile` (the harness tree, with `SOURCE` = this repo) and pushes it
   under the staging tag `:rc-<commit>` only. It writes a CycloneDX SBOM of the image, attests the
   build provenance and the SBOM for the image digest (GitHub artifact attestations; skipped with
   `attestation: unavailable`), pulls the image by digest and checks it (and verifies the
   attestations), and uploads the artifact `release-image-X.Y.Z` (the image reference and the
   SBOM). Only the job's last step adds the `:X.Y.Z` tag to that digest. A failure before that step
   leaves only `rc-<commit>`: fix the cause and run build again. Once `:X.Y.Z` exists the version is
   used: a failure after it means releasing the next patch version. The run summary prints the
   command for step 3.
3. **Tag (repo admin, by hand).** Paste the command from the build run's summary. It is one chain
   that stops at the first failure: it cuts the release commit on X from a clean checkout, sets the
   image pin in every workflow that carries the `# harness-image` line, commits `.github/workflows`
   only, tags the commit, runs `releasecheck verify` on the local tag, and pushes the tag only when
   verify prints OK:

   ```sh
   git fetch origin && git switch --detach X \
     && test -z "$(git status --porcelain)" \
     && harness/bin/pin-image.sh ghcr.io/OWNER/dotnet-azure-security-harness:X.Y.Z@sha256:<digest from step 2> \
     && git add .github/workflows && git commit -m "Release vX.Y.Z: pin the harness image" \
     && test -z "$(git status --porcelain)" && git tag -a vX.Y.Z -m vX.Y.Z \
     && GH_TOKEN=$(gh auth token) PYTHONPATH=harness/lib python3.12 -P -m harnesslib.releasecheck verify vX.Y.Z --repo OWNER/dotnet-azure-security-harness \
     && git push origin vX.Y.Z     # the tag only: no release/* branch on GitHub
   git switch main
   ```

   If it stopped, nothing was pushed: remove a local tag with `git tag -d vX.Y.Z`, fix the cause
   and run it again. A workflow's own `GITHUB_TOKEN` cannot change workflow files, so a person
   makes this commit. The commit never reaches `main`, because `main` keeps an empty pin: the
   harness repo's own gate runs the harness from its checkout.
4. **Publish.** Run the `release` workflow on `main` again with version `X.Y.Z` and step
   `publish`, and approve it. It runs the checks in [Verifying a harness release](#verifying-a-harness-release)
   on the tag. It creates the GitHub release only when every check passes, with the image
   reference in the notes and two assets: the SBOM (`harness-X.Y.Z.sbom.cdx.json`) and the image
   reference (`harness-X.Y.Z.ref.txt`, which `verify` reads once the run artifact has expired). If
   a check fails, no release is made. The tag cannot be moved or deleted (ruleset), so tell the
   product repos not to take it, fix the cause and release the next patch version.

**Beta releases** (4.0.0). A beta has version `X.Y.Z-beta.N` (in `harness/VERSION` and a CHANGELOG
heading of the same name), tag `vX.Y.Z-beta.N`, and is published as a GitHub pre-release. It goes
through the same four steps, with the same build, SBOM, attestation and verify. A stable release is
cut from `main` only; a beta may also be cut from a branch in `HARNESS_GATE_BRANCHES` whose merge
passed "Branch verdict": run the `release` workflow on that branch (the `harness-release`
environment allows `main` and `feature/**`), and the tag command and verify name the branch
(`releasecheck verify vX.Y.Z-beta.N --repo OWNER/dotnet-azure-security-harness --branch <branch>`). A
product repo takes a beta only when its `.harness/updates.yml` says `harness_channel: beta`
(`PYTHONPATH=. python3.12 -P -m harnesslib.channel set --repo-dir /path/to/APP --channel beta`, from
`harness/lib` of a harness clone); WF-01, WF-02 and HX-VERSIONS refuse a beta
pin on the stable channel, and Dependabot never offers a pre-release to a repo pinned to a stable
tag. 4.0.0 ships first as a beta to the test app.

<a id="release-attestation"></a>
#### Attestation and the repo's plan

GitHub offers artifact attestations on public repos on every current plan. On private or internal
repos it offers them only on GitHub Enterprise Cloud. The harness repo is public while it is
tested, so its releases are attested.

When the repo goes private on a plan without Enterprise Cloud (the hand-over step), set
`harness/config/release.yml` to `attestation: unavailable` with a one-line
`attestation_unavailable_reason`, in the same pull request that goes with the visibility change.
Preflight stops a private repo that still says `attestation: required`, before anything is built.
With `unavailable` the release skips the attest steps and both `gh attestation verify` calls, still
builds, keeps and attaches the SBOM, and runs every other check. The attestation row reads
NOT_CONFIGURED (never PASS), and the release notes and the build summary say
"Not attested: <reason>".

Other parts that depend on the plan, not built or tested in 3.3.0: required reviewers on the
`harness-release` environment of a private repo (the release approval) need GitHub Enterprise;
`repo-baseline verify` then reports them as NOT_CONFIGURED with the reason, never PASS. What still
controls a release then: only the repo admin can create a `v*` tag, nobody can move or delete one,
and `releasecheck` ties the tag to a reviewed main commit and the image the build recorded.
GitHub's immutable releases are not switched on by the harness. Cosign keyless signing is not used:
it writes the repo and workflow names to the public Sigstore transparency log, which a private
harness repo should not publish.

<a id="verifying-a-harness-release"></a>
#### Verifying a harness release

Anyone with read access to the harness repo can check a release, for example before approving the
Dependabot pull request that moves a product repo to it. Run this from a clone of the harness, with
`gh` signed in:

```sh
git fetch origin --tags
python3 -m venv .venv && .venv/bin/pip install --require-hashes --no-deps -r harness/requirements.txt
PYTHONPATH=harness/lib .venv/bin/python -P -m harnesslib.releasecheck verify v4.0.0-beta.6 --repo OWNER/dotnet-azure-security-harness
```

It prints one row per check. It exits 0 only when no row is FAIL or ERROR (ERROR means the check
could not run):

| Check | What it means |
|---|---|
| lineage | The tagged commit has exactly one parent, X |
| version | `harness/VERSION` and the CHANGELOG at the tag are the tag's version |
| on main | X is on `main` |
| reviewed | X was merged into `main` through a pull request, and "Final verdict" from GitHub Actions passed on its head. Approvals are the branch ruleset's job |
| pins | The tag changes nothing but the `HARNESS_IMAGE ... # harness-image` line, in every workflow that has one (at least five), all set to `ghcr.io/<repo>:<version>@sha256:<digest>` |
| built | A successful `release` run on `main` for X recorded that same image reference. The run artifact is kept 90 days; after that the `harness-<version>.ref.txt` asset of the GitHub release is read instead (PASS, and the row says so) |
| attested | The build provenance and the SBOM of that digest verify with `gh attestation verify`, signed by this repo's `.github/workflows/release.yml` on `refs/heads/main`, source commit X. NOT_CONFIGURED when `release.yml` says `attestation: unavailable` |

To check only the attestation of the image digest a product repo runs:

```sh
gh attestation verify oci://ghcr.io/OWNER/dotnet-azure-security-harness:4.0.0-beta.6@sha256:<digest> \
  --repo OWNER/dotnet-azure-security-harness \
  --signer-workflow OWNER/dotnet-azure-security-harness/.github/workflows/release.yml \
  --source-ref refs/heads/main --deny-self-hosted-runners
# the SBOM: add --predicate-type https://cyclonedx.org/bom (--format json prints it)
```

**A release that is not attested** (`attestation: unavailable`, the release notes say "Not
attested: <reason>"). There is no signed statement to check, so a product repo relies on the rest:
the release commit the callers pin carries the image by digest (its `# harness-image` lines), the
`releasecheck verify` rows other than `attested` still tie the tag to a reviewed `main` commit and
to the image reference the build run recorded (or the release's `ref.txt` asset), and the SBOM is
still attached to the release. Compare the digest in the release notes with the one in the pinned
commit's workflows before you approve the bump.
