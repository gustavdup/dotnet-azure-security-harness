# Security harness: setup guide

The setup half of the **Setup and usage guide**; how to use the harness day to day is in
[USING.md](USING.md). Both, with every check, are on one local page, `harness/setup-guide/index.html`
(open it from disk), and in Claude Code as `/harness-setup` ([section 9 of USING.md](USING.md#9-recommended-setups)
helps you choose how much to set up).

**The order for a first install:** part 0 (people, plans, tools), part 1 (GitHub, per product repo),
part 2 (Azure), part 5 (fire drill), then the [hand-over checklist](USING.md#28-hand-over-checklist).

For a .NET developer who is not a security specialist. Follow the parts in order. Each step says
**where** you do it, **who** can do it, **what** to type or set, and **how to check** it worked.

Anything marked **VERIFY** has not been proven end to end. It was built and checked locally
(lint, unit tests, scanners on copies of the sample app), but not run against a real GitHub
repository, Azure tenant, Teams channel or phone. Run the fire drill in part 5 to prove it.

Examples use the harness repository `OWNER/dotnet-azure-security-harness` and a product repository
`OWNER/APP`. Replace them with yours.

---

## 0. Before you start

### 0.1 What you get

- **Part 1 (GitHub only)** gives you the full PR gate, the repo advisory watch every 4 hours, the
  repo nightly check, Teams posts, job summaries, run archives and an offline HTML dashboard.
  This works with no Azure at all. The harness repo also runs three estate jobs once for every repo
  (shared services, the GitHub organisation, the Azure log exports).
- **Part 2 (Azure)** adds near-real-time alerts on Entra and Azure changes, SMS and voice paging,
  escalation to a backup person, the dashboards in the Azure portal, and the link that sends GitHub
  results to them (so KEV pages from GitHub reach SMS). It is split into named steps; run them with
  `harness/azure/setup.sh`, with the local guide `harness/setup-guide/index.html`, or with the Claude
  Code skill `/harness-setup`.
- **Part 3** is the dashboards: four Azure Monitor dashboards with Grafana (free, built into the
  portal), team access, and the offline HTML version.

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

### 0.2 People and roles

| Role | Needed for | Typical person |
| --- | --- | --- |
| GitHub repo **admin** | Part 1 (variables, secrets, environment, rulesets) | Dev lead |
| GitHub **organisation owner** | Buying Code Security or Secret Protection; org-level tokens policy | Owner |
| Teams channel **owner** | Creating the Workflows webhook | Whoever owns the alert channel |
| Azure **Owner** on the resource group, and on the subscription for some steps | Part 2 (2.1 lists the rights per step; the steps can be split between people and days) | Azure admin |
| Entra **Global Administrator** or **Security Administrator** | Entra diagnostic setting (2.5); a Global Administrator once for the estate reader's Entra read (2.12) | Entra admin |

### 0.3 Licences and plans

| Item | Needed for | Notes |
| --- | --- | --- |
| GitHub **Team** plan (or higher) | Rulesets and environments on a private repo | Public repos get them on Free |
| GitHub **Code Security** (optional) | CodeQL and dependency review (`HARNESS_CODE_SECURITY`) | Per active committer |
| GitHub **Secret Protection** (optional) | Push protection, secret scanning alerts (`HARNESS_SECRET_PROTECTION`) | Per active committer. Gitleaks runs either way. |
| Entra ID (Free is enough) | Exporting Entra audit logs (W-1, W-2, N-4, N-8) | AuditLogs export works on Entra ID Free (tested). SignInLogs need P1 or P2; only the optional VPN kit's `entra-signin` source reads them. |
| Azure subscription | Part 2 | Pay as you go is fine. About USD 9 a month at 15-minute alert rules, about USD 20 at 5 minutes, plus ingestion (2.1). |
| UptimeRobot (optional) | Heartbeats, production-down SMS, exposure keyword monitors | Heartbeat monitors need a paid plan (VERIFY) |
| An AI provider (optional, 4.0.0) | Self-improvement only (off by default, 1.15) | One of: a GitHub Copilot plan (the Copilot CLI, or the Copilot cloud agent), an Anthropic API workspace with a spend limit, a Claude plan (Pro, Max, Ultra, Team or Enterprise; one person's token, provider `claude-subscription`), or Claude in a Microsoft Foundry resource (pay as you go through the Azure Marketplace). Not needed for anything else |

### 0.4 Tools on your machine

- `git`, `gh` (GitHub CLI, signed in as a repo admin)
- Python 3.12 as `python3.12` (the harness commands use `-P`, which needs 3.11 or later; a plain
  `python3` may be older), with the packages of `harness/requirements.txt` (PyYAML) for
  `install-callers` and the channel command. A Homebrew or Debian Python refuses `pip` outside a
  virtual environment, so make one once: `python3.12 -m venv ~/.venvs/harness &&
  ~/.venvs/harness/bin/pip install --require-hashes -r harness/requirements.txt`, then run those
  commands with `~/.venvs/harness/bin/python` (or activate it, which also serves `setup.sh
  self-improve`: it runs the `python3` first on PATH, and `setup.sh doctor` shows which one and its
  version). `repo-baseline` needs no package.
- Docker (for the local run and for Bicep builds)
- Azure CLI 2.60 or later, with the Bicep CLI at the version in `harness/versions.yml`:
  `az bicep install --version v0.49.2` (Part 2; every deploy needs it). The nightly check HX-VERSIONS tells you
  when a newer Bicep CLI is out; raise the value in `versions.yml` when you move to it.
- The az extensions `scheduled-query` (alert rules, drift, status) and `monitor-control-service` (data
  collection rules: estate-vpn, teardown). `setup.sh` installs a missing one on first use without asking
  (it sets `AZURE_EXTENSION_USE_DYNAMIC_INSTALL=yes_without_prompt`; the machine needs to reach the
  extension index); `setup.sh doctor` lists both. To install them ahead:
  `az extension add -n scheduled-query` and `az extension add -n monitor-control-service`.

**Harness repo owner, once per release.** Check that "Mirror scanner images to ghcr.io" ran green on
`main` (the merge starts it; if it did not run, Actions, Run workflow). The five `scanners/<tool>`
packages are public while the harness repo is public. When it goes private, give each product repo
read access to them under "Manage Actions access", as for the harness image, and set the secret
`HARNESS_RELEASE_TOKEN` in each product repo first (Appendix B; USING, "Private harness checklist"),
or WF-01 is ERROR on every pull request. See [README, scanner mirror](../README.md#scanner-mirror).

### 0.5 Time

| Part | Time |
| --- | --- |
| 1. GitHub | 2 to 3 hours |
| 2. Azure (all steps) | 2 hours, plus Entra licence checks; the steps can be spread over people and days |
| 3. Dashboards and team access | 30 minutes |
| 5. Fire drill | Half a day |

---

## 1. GitHub

A product repo does not copy the harness code. It keeps the short caller workflows (one per harness
workflow it uses), a settings folder `.harness/` and its own security tests; the harness runs from a released, versioned image
(`harness/README.md#central-harness`). The examples below use release `v4.0.0-beta.5`, the harness repo
`OWNER/dotnet-azure-security-harness` and the product repo `OWNER/APP`, cloned side by side. Replace
them with yours.

### 1.1 Copy the callers and settings in

**Where:** your machine. **Who:** any developer, reviewed by the dev lead.

1. Clone the harness at the release tag, and the app repo on a new branch:
   ```sh
   gh release view v4.0.0-beta.5 -R OWNER/dotnet-azure-security-harness     # the release notes carry the image digest
   git -c advice.detachedHead=false clone --branch v4.0.0-beta.5 https://github.com/OWNER/dotnet-azure-security-harness
   git clone https://github.com/OWNER/APP && git -C APP switch -c harness/setup
   SHA=$(git -C dotnet-azure-security-harness rev-parse HEAD)         # the release commit to pin
   ```
   Pin the release's commit SHA, never a branch or a tag name: WF-01 fails a call to a branch, a
   tag or any other source, and a harness commit without a pinned image refuses to run.
   The release tags are annotated, so some Git versions print `warning: refs/tags/v4.0.0-beta.5 ... is
   not a commit!` or a "detached HEAD" note while cloning. Both are harmless: the clone is at the
   release commit, and `rev-parse HEAD` above prints that commit's SHA.
2. Copy the caller workflows into `.github/workflows/` and pin them with `install-callers`. From
   the app checkout (clean: commit or stash first), with the harness cloned at the release tag beside
   it, see what it will write, then write it:
   ```sh
   cd APP
   python3.12 ../dotnet-azure-security-harness/harness/bin/install-callers --repo-dir .
   python3.12 ../dotnet-azure-security-harness/harness/bin/install-callers --repo-dir . --apply
   cd .. && T=dotnet-azure-security-harness/harness/templates
   ```
   It writes every caller of `harness/templates/caller/` to `.github/workflows/`, each `uses:` pinned
   as `OWNER/HARNESS/.github/workflows/<name>.yml@<release commit> # vX.Y.Z`: the templates name the
   harness as the placeholder `OWNER/HARNESS`, and the command fills in the harness owner/repo from the
   release's `SOURCE` file, or the clone's `origin` remote, or `--source OWNER/REPO` (so a renamed
   harness or another organisation's copy needs no edit). That includes `pin-check.yml` (the harness
   pin check, 1.8). With the Integrity add-on (its files ship in this release's tree) it also adds the
   `integrity` and `integrity-verdict` jobs to `pr-gate.yml`: the `integrity-verdict` job reports the
   required check "Integrity verdict (base checked)" ([INTEGRITY.md](INTEGRITY.md)). It leaves out the
   two self-improvement callers, `self-improve.yml` and `self-improve-pr.yml`: self-improvement is off by
   default, and 1.15 step 3 adds them with `--self-improve` when the team switches it on. For a beta release it also writes `harness_channel: beta` to
   `.harness/updates.yml` when that file exists (on a first install it does not yet: see step 3). It commits nothing: review and commit the files. It ends with the
   `repo-baseline init` command of 1.3 (allowed actions).
   Each `uses:` line now reads `<owner>/<harness repo>/.github/workflows/<name>.yml@<40-char sha> # v4.0.0-beta.5`,
   for example `OWNER/dotnet-azure-security-harness/.github/workflows/pr-gate.yml@<sha> # v4.0.0-beta.5`.
   Keep each caller's `packages: read` grant: the jobs pull the harness image with it. Keep the
   4.0.0 grants too: `issues: read` in `pr-gate.yml` (HX-BOTPR reads an agent pull request's task
   issue) and `issues: write` in `repo-nightly.yml` (finding issues and the backlog report). A caller
   that asks for less than the harness workflow needs makes GitHub refuse the whole run.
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
   copy in `.harness/` is ignored. Installing a beta (a release `vX.Y.Z-beta.N`, such as the one in
   these examples): set `harness_channel: beta` in `.harness/updates.yml` now, or WF-01, WF-02 and
   HX-VERSIONS refuse the beta pin. A final release keeps the template's `stable`.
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
   error). Two optional keys per component (3.4.0): `managed_by: vendor` marks a service the vendor
   runs and patches (Entra ID, the App Service platform, Azure SQL, Key Vault): its advisories are
   listed as informational, with no due date and no alert, unless the advisory is in CISA KEV (it
   pages as before) or MSRC says customer action is required. `scope: estate` marks a shared cloud
   or network component: a product repo's watch skips it (one line in the run summary), and the
   harness repo's `estate-watch.yml` and `EST-01-ESTATE` track and page it once for the whole
   estate (3.4.0), so it must be listed in the harness repo's `.harness/stack-manifest.yml` (EST-09
   fails otherwise). Leave both out for the app's own code (.NET runtime, ABP): the defaults are
   `team` and `repo`.
5. Commit on the branch. Do not merge yet: finish 1.2 to 1.6 first, then open the pull request (1.9).

**Check:** `.github/workflows/` holds `pr-gate.yml`, `repo-nightly.yml`, `repo-watch.yml`,
`codeql.yml`, `dependabot-auto-merge.yml`, `full-scan.yml` and `pin-check.yml`, each with the
40-character SHA and `# v4.0.0-beta.5`; `pr-gate.yml` has the `integrity` and `integrity-verdict`
jobs (Integrity add-on); no `self-improve.yml` or `self-improve-pr.yml` (they come with 1.15);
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
| `.github/workflows/codeql.yml` | `branches: [main]` under `push` (since 4.0.0 `pull_request` has no branch filter) |
| `.github/workflows/dependabot-auto-merge.yml` | `branches: [main]` under `pull_request` |
| `repo-nightly.yml`, `repo-watch.yml` | Nothing: scheduled runs always use the default branch |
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
| `HARNESS_GATE_BRANCHES` | Variable | Set by repo-baseline from `gate_branches` (init asks) | Branch names or globs, comma separated; not set means `main` | Where the full gate runs; every pull request gets the light check |
| `TEAMS_WEBHOOK_URL` | Secret | Environments > harness-main > Environment secrets | Teams Workflows URL (1.10) | Teams posts |
| `HEARTBEAT_URL` | Secret | same | UptimeRobot heartbeat URL for the nightly | Nightly heartbeat (1.11) |
| `ADVISORY_WATCH_HEARTBEAT_URL` | Secret | same | UptimeRobot heartbeat URL for the watch | Watch heartbeat (1.11) |
| `BASELINE_TOKEN` | Secret | same | Fine-grained token, read-only (below) | GH-BASELINE reads every setting; EST-07 reads the alerts |
| `ESTATE_READER_TOKEN` | Secret | same | Optional: a separate token for the alerts | EST-07 uses it first when set |
| `HARNESS_AZURE_CLIENT_ID`, `HARNESS_AZURE_TENANT_ID`, `HARNESS_AZURE_SUBSCRIPTION_ID` | Variables | Variables | Set by part 2 (2.3). The harness's own names (4.0.0): a repo's own `AZURE_CLIENT_ID`, `AZURE_TENANT_ID` or `AZURE_SUBSCRIPTION_ID` (its deploys) is never read or changed | Azure Monitor sink |
| `AZURE_MONITOR_DCR_ENDPOINT`, `AZURE_MONITOR_DCR_ID` | Variables | Variables | Set by part 2 (2.3) | Azure Monitor sink |
| `HARNESS_AZURE_SCHEMA` | Variable | Variables | Set by part 2 (2.3) after the results template is deployed | Must be 4 since 4.0.0: below 3 nothing is sent to Azure and notify fails (the rules and dashboards of an older template read other words); below 4 the self-improvement rows are refused |
| `HARNESS_AGENT_LOGINS`, `HARNESS_FULL_DRAFT_AUTHORS` | Variables | Set by repo-baseline from `[harness_variables] self_improve` | Logins, comma separated | Agent pull requests always get the full gate and HX-BOTPR (USING, "Agent pull requests and HX-BOTPR") |
| `HARNESS_FINDING_ISSUES` | Variable | Variables (or repo-baseline) | `on` or not set (off) | One issue per nightly finding and the weekly backlog report (USING, "Finding issues") |
| `HARNESS_SELF_IMPROVE` and the `HARNESS_SI_*` variables and secrets | Variables; secrets in environment `harness-self-improve` only | 1.15 | Off by default | Self-improvement (optional, 1.15) |

One token serves every reader (optional but recommended; full table in
`harness/README.md#versions-and-updates`, "Reader tokens"): GitHub > your avatar > Settings > Developer settings > Fine-grained
tokens > Generate. Resource owner: the org. Repository access: only this repo. Expiry: 90 days.

- `BASELINE_TOKEN` (GH-BASELINE, repo-baseline `verify`, EST-07 and GH-ACCESS): Repository permissions, all
  **Read**: Administration, Metadata (collaborators with write access, for the single-maintainer
  check), Variables, Environments, Actions (OIDC subject template; GH-ACCESS reads the nightly's
  run history), Issues (labels), Contents (CODEOWNERS and its errors, `codeowners.floor`), Webhooks (GH-ACCESS), Secrets (names only: repo-baseline `secrets.self_improve` checks no self-improvement secret is a repo secret), Code scanning alerts, Secret scanning alerts, Dependabot alerts. This is the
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
RB=../dotnet-azure-security-harness/harness/github/repo-baseline/repo-baseline
```

1. Set up the owners and reviewers (asks for the dev lead, security owner, approvals, prod
   reviewers and the code owners, and checks each user or team has write access):
   ```sh
   python3.12 $RB init --repo OWNER/APP
   ```
   It writes `.harness/baseline.toml`, `.harness/owners.yml` and a marked block in
   `.github/CODEOWNERS` (owners for `.github/`, the build files such as `Directory.Build.props`,
   `global.json`, `NuGet.Config`, `*.props` and `*.targets`, and `.harness/`;
   `harness/README.md#trust-boundaries` lists them), fills the role placeholders in `.harness/rollout.yml` and
   `.harness/alert-routes.yml`, and adds the harness workflows
   (`OWNER/dotnet-azure-security-harness/.github/workflows/*@*`) to the allowed actions. It also reads
   the repo's default branch and sets the callers' marked `branches:` lines to it (or says which
   callers to set when they are not copied yet). It also writes the local secret hook
   (`.githooks/` and the `Directory.Build.targets` import, 1.12; on by default, blocks a commit
   only for a staged secret; `--no-hooks` leaves it out). It reads the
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
   | `code_owners` | list of GitHub user logins (required, at least 1): they own the integrity and settings paths in `.github/CODEOWNERS`. Never a team, a bot or an agent | |
   | `single_owner_fallback` | with exactly one code owner only: `owner_bypass_review_ruleset` (that owner may bypass the code owner review ruleset, never the required checks; each use is listed) or `second_reviewer:<login>` (a second person named on the integrity paths, no bypass). Refused with two or more code owners | `owner_bypass_review_ruleset` with one code owner |
   | `gate_branches` | "The light check (secrets etc.) runs on every pull request. Which branches also get the full gate?" Comma separated branch names or GitHub globs (`*` within one path segment, `**` across them, `?` one character; no `!` patterns). The default branch always gets the full gate. Written to `[harness_variables] gate_branches`; `plan --apply` sets the repo variable `HARNESS_GATE_BRANCHES`; `verify` shows it | `main` |

   With one person as both code owners and `require_code_owner_review = true`, that person cannot
   get their own change to the code-owned paths approved (nobody approves their own pull request).
   `init` warns about this outside a test repo; in a test repo with 0 approvals nothing blocks.
2. Dry run, changes nothing (`--config` goes before the subcommand):
   ```sh
   python3.12 $RB --config .harness/baseline.toml plan --repo OWNER/APP --resolve
   ```
3. Read the plan. It lists every API call: two rulesets on the default branch (`~DEFAULT_BRANCH`):
   `baseline-default-branch` with "Final verdict" as the required check, bound to the GitHub Actions
   app (`integration_id` 15368), and `baseline-code-owner-review` with the approvals and code-owner
   review. Two more required checks, "Harness pin check / Pin not older than the base" and
   "Integrity verdict (base checked)" (Integrity add-on), show as a note "Integrity required checks not added yet": they
   are added only once `pin-check.yml` and the `integrity-verdict` job are on the default branch
   (after the pull request of 1.9; see 1.8 step 3), because a required check that never reports holds
   every pull request. Dependabot alerts and security updates; Actions permissions (read-only
   token, SHA pinning, allowed actions including the harness workflows); environments `dev`,
   `prod` and `harness-main`; the tier variables `HARNESS_SECRET_PROTECTION` and
   `HARNESS_CODE_SECURITY` (1.5) and `HARNESS_GATE_BRANCHES` (where the full gate runs); the labels Dependabot puts on its pull requests (every label
   used in `.github/dependabot.yml`, plus `[labels]` in `baseline.toml`; without them Dependabot
   says "labels could not be found"); and Tier 1 settings when `tier = "ghas"` (or `--tier ghas`).
   Since 4.0.0 the plan also creates the self-improvement labels (`harness-si`, `si:<category>`,
   `harness-waiting`, `harness-go-ahead`, `harness-working`, `harness-needs-human`, the raise,
   `si-reject:*`, `si-rollback`, `si:snooze`, `si:wontfix` and `harness-improve` labels, and
   `harness-finding`), the environment `harness-self-improve` (default branch only, no secrets; planned
   even when `baseline.toml` has no `[environments.harness-self-improve]` block, as one written before
   4.0.0 does, and an explicit block wins), and the
   variables in `[harness_variables] self_improve` that have a value. It never sets
   `HARNESS_SELF_IMPROVE`: self-improvement stays off (1.15). An environment can deploy from more
   branches with `deploy_branch_patterns` (never `harness-main` or `harness-self-improve`).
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
2. Set each gate's date: 2 to 4 weeks from switch-on for gates with a backlog. Set the two
   `baselines:` entries' `expires` too (Checkov and Semgrep, at the end of the file), at most 90 days
   ahead: every date in the template is an example from the harness's own install, and a baseline
   whose `expires` has passed is a configuration error that blocks every pull request (HX-POLICY).
3. Gates with no backlog: `block`. PR-04, PR-04-KEYS and HX-SUPPRESS always block, whatever the
   file says.
4. Dated baselines (Checkov, WF-02): on a pull request they are read from the base commit, so the
   setup pull request (1.9) shows existing Checkov and WF-02 findings as new, blocking ones. Write
   the baseline files in a pull request of their own after the setup pull request merges, changing
   nothing but the baseline files and the `baselines:` key of rollout.yml: with no baseline on the
   base commit such a pull request is judged against its own baseline and passes with a warning
   (`harness/README.md#rollout-dates`). The setup pull request itself is red on those findings:
   merge it before the ruleset that requires "Final verdict" is applied (1.3), or fix or suppress them.
5. The 4.0.0 checks ship in warn mode: PR-01-JS (npm audit), PR-10 (the app starts) and PR-11
   (licences) are `warn-until:2027-01-21` in the template. Before that date change PR-01-JS and
   PR-11 to `block-new` (a `warn-until` past its date is `block`, which would also block their
   backlog: build-only packages and unknown licences). PR-10 is meant to block from its date: set
   up the startup smoke test first (1.14), or switch PR-10 off (below). HX-COVERAGE and HX-FLAKY
   always warn.
6. A check the team does not want in this repo can be switched off, visibly, with
   `PR-06: { enabled: false, owner: "[Dev lead]", note: "why" }`. It then shows under "Not running
   in this repo". The secrets checks, the workflow hardening checks, the build, every check that
   always blocks and every `HX-*` check refuse it (USING, "Switching one check off").

**Check:** the verdict summary shows "Gates in warn mode" with the dates and days left.

### 1.7 The advisory watch's first run (finish it after the Teams webhook)

**Where:** GitHub > Actions. **Who:** repo admin. **When:** after the callers are on the default
branch (1.9) **and** Teams is connected (1.10), or Azure (part 2). Do the step at the end of 1.10.

There is nothing to seed by hand. The watch always runs with `--baseline-if-missing`: a run that
finds no saved state (the first run ever, or a lost cache) records today's advisories as the
baseline instead of sending each one. That run is ERROR (`state_reset`, red, once, by design): it
sends one Teams post naming what it absorbed ("Advisory watch state was missing and has been
re-seeded"), and it still alerts every KEV match and every paging match, because a baseline never
absorbs those. A FortiGate, like the other shared services, is an estate component (`scope:
estate`): it belongs in the harness repo's manifest, where the estate watch pages each FortiOS KEV
match once for every repo (every FortiOS KEV entry while its version is `unknown`,
2.20); a product repo's watch skips it. Remove every component you do not run before the first run.

Why after 1.10: a page that reaches no channel (no Teams webhook, no Azure) keeps notify at exit 2,
so the watch does not save its state and the run stays red. Between merging the callers (1.9) and
connecting Teams, the scheduled runs (every 4 hours) are therefore red: expected, nothing is lost.
Since 3.4.0 this holds for every alert, not only pages: with no Teams webhook and no Azure, any run
that finds a new match is red and its state is not saved until a channel exists, so
`TEAMS_WEBHOOK_URL` is required in Part 1 (Azure is the other channel).

1. After 1.10: Actions > repo-watch > **Run workflow** > the default branch > Run. Leave the
   "Baseline: ..." box unticked: with no state the run is a baseline anyway. (Ticked, it starts a
   manual baseline: also ERROR, with the same post.)
2. Wait for it to finish (a few minutes).
3. Read the absorbed list in the Teams post, or in `repo-watch-summary.json`
   (`baseline_absorbed`) inside the run archive `harness-run-repo-watch-<run id>-<attempt>`.
4. For each KEV page, check whether you are affected and act by the KEV due date (W-6 in
   `harness/README.md#alert-routes`). A critical advisory on an internet-facing component that is
   not in KEV goes to Teams and escalates after 24 hours (with Azure) until it has a decision in
   `.harness/advisory-decisions.yml`; a decision for a KEV page changes nothing (pages are not
   tracked). Since 3.4.0 a decision needs an owner, `approved_by` (not the owner) and `expires`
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
   `/.github/` in the pull request (3.4.0): the nightly GH-GATEPROOF finds every merge that had no
   real gate run, and the organisation required workflow below prevents it. See [What "Final verdict" proves](../README.md#required-check-trust).
2. Tick "Require branches to be up to date before merging".
3. After the pull request of 1.9 is merged (not before), also add
   `Harness pin check / Pin not older than the base` and, with the Integrity add-on (it ships in this
   release's tree), `Integrity verdict (base checked)`, both with source **GitHub Actions** (without
   the add-on the plan never adds it; added by hand it never reports and holds every pull request). In a public repository first allow `pull_request_target` for
   `pin-check.yml` (below). With repo-baseline: run `plan --apply` again; it adds both on its own once
   `pin-check.yml` and the `integrity-verdict` job of `pr-gate.yml` are on the default branch
   ([INTEGRITY.md](INTEGRITY.md) explains the Integrity verdict). Do not list either in `branch_ruleset.required_status_checks` of `.harness/baseline.toml`: a
   listed name is required at once, before the caller is there to report it. It is the caller `pin-check.yml` (4.0.0-beta.5): it runs on
   `pull_request_target`, so GitHub takes the caller and its harness pin from the default branch, and
   a pull request cannot move the harness back to an older release, whose gate would then judge it.
   The ruleset matches the check by name and app only, so the pin check and WF-01 refuse any other job
   with that name.
   Required before `pin-check.yml` is on the default branch, the check never reports and holds every
   pull request. In a public repository allow `pull_request_target` for `pin-check.yml` only first:
   **Settings > Actions > Policies**, a policy whose "restrict events" rule allows
   `pull_request_target`, with its target set to the workflow `.github/workflows/pin-check.yml` only,
   never the whole repository (the rule is an allowlist: on the repository it would block every other
   event, the gate too). An intentional rollback of the
   harness: open the pull request yourself, add the label `harness-pin-rollback` (repo-baseline creates
   it) and have someone else with write access (a person, not a bot or agent) approve its latest
   commit. An approval does not start the check: a person must then re-run the failed check.

"Final verdict" is the small job in your `pr-gate.yml` caller (job id `verdict`). It passes only when the harness verdict
passed; the full fix-it summary is on the `Security checks / Results and fix-it summary` check. Each scan job also shows its
own result in the pull request's checks list. A job is red when one of its checks would block the
verdict, or could not finish. It stays green, with a warning, when the check's gate is still in
warn mode. Findings show as annotations on the files. These job results help the author see what
failed. Do not make them required: "Final verdict" applies the same rules and also fails on missing
results, skipped tests and ERROR.

**Check:** open any pull request. The merge box lists "Final verdict" as required, and after step 3
also "Harness pin check / Pin not older than the base" and "Integrity verdict (base checked)" (Integrity add-on).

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

1. **+ New monitor** > type **Heartbeat** > name `harness repo-watch` > interval **10 hours**
   (or the nearest above). Copy the URL into `ADVISORY_WATCH_HEARTBEAT_URL`.
2. Same again: `harness repo-nightly`, interval **26 hours**, into `HEARTBEAT_URL`.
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

### 1.12 Local secret hook (on by default, blocks only a staged secret)

**Where:** your machine, in the app repo. **Who:** written by `repo-baseline init` (1.3) into the
onboarding pull request; reviewed by the dev lead and security owner (CODEOWNERS owns
`/.githooks/`); each developer installs Gitleaks.

A pre-commit hook that runs Gitleaks with the PR-04 rules on staged changes, so a secret is
caught before it is pushed (`harness/README.md#local-secret-hook`). It is part of every repo's
onboarding. It refuses a commit only when Gitleaks finds a staged secret, and never for any other
reason: without Gitleaks (or with one that is too old or fails) it says so and lets the commit through, `git commit --no-verify` skips it, and a clone that already has its own
`pre-commit` hook or `core.hooksPath` (Husky, pre-commit and similar) is left alone with a hint.
The pull request gate stays the enforcement: the light check runs Gitleaks on every pull request.

1. `repo-baseline init` (1.3) writes it: `.githooks/` (the hook, a copy of the PR-04 Gitleaks
   config, the MSBuild snippet), the import in `Directory.Build.targets` (or it prints the line to
   add when the file exists), and turns the hook on in that clone. `--no-hooks` leaves it out. To
   write it on its own, from the app checkout with the harness release tree next to it (1.1):
   ```sh
   ../dotnet-azure-security-harness/harness/bin/install-hooks.sh --target . --msbuild
   ```
2. Commit `.githooks/` (on Windows also `git add --chmod=+x .githooks/pre-commit`) and
   `Directory.Build.targets` with the other onboarding files.
3. Tell the team to install Gitleaks 8.25 or later (`brew install gitleaks`, `winget install --id
   Gitleaks.Gitleaks`). Their next local build turns the hook on.
4. After each harness upgrade, run step 1 again (init, or `install-hooks.sh`) so the copied rules
   match the gate.

`repo-baseline verify` shows a `local.githooks` row: PASS when `.githooks/pre-commit` is on the
default branch, NOT_CONFIGURED otherwise. It is information only and never fails the baseline.

**Check:** stage a file with `"SecurityKey": "<any 8+ characters>"` and run `git commit`. The commit
is refused with the file, line and rule `abp-jwt-security-key`, and the value shows as `REDACTED`.
Unstage it afterwards.

### 1.13 Work in drafts, mark ready to merge

**Where:** every pull request. **Who:** every developer and every coding agent.

A draft pull request runs the **quick checks** only: secrets and key files (PR-04, PR-04-KEYS),
Semgrep (PR-02, PR-02-HX, PR-05), and the workflow and policy guards (PR-09, WF-01, WF-02,
HX-SUPPRESS, HX-BOTPR, HX-POLICY, HX-RESULTS). The build, NuGet Audit, analysers, unit and security tests,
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
2. Agents: from the harness clone, write the harness's agent instructions into the app's
   `AGENTS.md` (and `CLAUDE.md` or the Copilot instructions file, .github/copilot-instructions.md, when
   they exist), then commit
   them in a pull request:
   ```sh
   cd dotnet-azure-security-harness/harness/lib
   HARNESS_REPO_ROOT=../../../APP ~/.venvs/harness/bin/python -m harnesslib agents-md --write   # the Python of 0.4
   ```
   The block sits between two marker lines; text outside them is never changed. It holds these
   draft rules, how the repo builds and tests, what the gate checks and the paths an agent may not
   change. Run it again after each harness upgrade (`--check` says when it is stale). Without it,
   paste `harness/templates/agents/draft-pull-requests.md` into those files by hand.
   A pull request by an agent or a bot (an author of type Bot, or a login in `HARNESS_AGENT_LOGINS`
   or `HARNESS_FULL_DRAFT_AUTHORS`) always gets the full gate, as a draft too.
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

### 1.14 The 4.0.0 checks: npm audit, the app starts, licences

**Where:** the app checkout. **Who:** dev lead.

Three optional pull request checks arrive in 4.0.0, in warn mode until 2027-01-21 (1.6):

- **PR-01-JS (npm and yarn audit).** Nothing to set up when the repo has no `package.json`. With one,
  commit its lock file (`package-lock.json`, `npm-shrinkwrap.json` or `yarn.lock`); a `package.json`
  with runtime dependencies and no lock file is a finding. Nothing is installed.
- **PR-11 (licences and the SBOM).** Nothing to set up: it reads the restored NuGet packages and
  the npm lock files against the central `licences.yml`. Every full gate run keeps a CycloneDX SBOM
  (artefact `harness-sbom-build-test`, 90 days).
- **PR-10 and EST-10 (the app starts).** Copy the startup smoke template and tell the harness which
  host to start:
  1. Copy `dotnet-azure-security-harness/harness/templates/tests/StartupSmokeTests/` into the solution as
     `<App>.StartupSmokeTests` and add it to the solution; reference the host project in
     `App.StartupSmokeTests.csproj`.
  2. Keep `HarnessStartupSmoke.cs` exactly as shipped (a changed copy fails with
     `smoke_template_changed`). Put the app's own setup in `SmokeSetup.cs`: the entry point, plain
     test configuration values (never a real secret) and the database swap.
  3. In `.harness/app.yml` add:
     ```yaml
     startup_smoke:
       run_on: dependency-and-agent   # or all, or 'off' (quoted)
       hosts:
         - project: src/App.Web.Host/App.Web.Host.csproj
           health_path: /health
     ```
  4. Run it locally: `dotnet test` on the smoke test project.

  PR-10 runs on bot and agent pull requests, and on a person's pull request that changes a startup
  file; EST-10 runs every night on the default branch. Details:
  `harness/github/pr-gate/PR-10-startup-smoke/README.md` and USING, "The app starts".

Optional, for better tests: copy what fits from `examples/integration-tests/` (critical paths, with
`critical_paths` in `app.yml`, which HX-COVERAGE then checks) and `examples/security-tests/` (account
lockout, a low-privilege user, a guard that refuses a database that is not a test database).

**Check:** the next pull request's report lists PR-01-JS, PR-10 and PR-11 (each PASS, a warning, or
"not configured" or "not run" with the reason, never missing).

### 1.15 Self-improvement (optional, off by default)

**Where:** GitHub and your machine. **Who:** repo admin, with the dev lead and the security owner.
**When:** after the harness runs green for a while; never as part of the first install.

Self-improvement lets the harness find its own gaps and breakages in this repo, open one issue per
gap, and have an AI write the fix as a draft pull request that a person reviews and merges. What it
does, the settings and daily use: [USING, section 31](USING.md#31-self-improvement-the-harness-finds-and-fixes-its-own-gaps);
the deep reference: [SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md). It stays off until **both** the repo
variable `HARNESS_SELF_IMPROVE` is `on` and `.harness/self-improve.yml` says `enabled: true`. Do the
steps in this order; each is safe on its own. Not yet proven end to end on a live repo (VERIFY).

1. **Decide with the team** which provider may receive this repo's code (`copilot`, `claude`,
   `claude-subscription` or `foundry`) and record it: `data.approved_by` and `data.approved_on` in `self-improve.yml`. Without
   it no AI call is made.
2. **Write the settings.** From the harness clone, `harness/azure/setup.sh self-improve settings`
   asks the answers (provider, engine, start policy, models and effort; `--advanced` for each role
   and the limits) and stages `.harness/self-improve.yml` for each repo in `SI_REPOS` under
   `self-improve-staged/OWNER/REPO/` next to `setup.env`. Or copy
   `harness/templates/settings/self-improve.yml` and edit it. Keep `start: never` for the first week.
   With engine `cloud-agent` it also stages the two Copilot files from `harness/templates/copilot/`:
   `copilot-setup-steps.yml` (into .github/workflows) and `harness-self-improve.agent.md` (into
   .github/agents).
3. **Merge them by pull request**, with the two self-improvement callers, which the default install
   (1.1) leaves out. From the harness clone checked out at the release the repo pins (install-callers
   re-pins every caller to the clone's release and refuses a clone not at a release tag), with the app
   checkout beside it on the branch of this pull request and clean (install-callers refuses uncommitted
   changes: commit the staged files first):
   ```sh
   python3.12 harness/bin/install-callers --repo-dir ../APP --self-improve
   python3.12 harness/bin/install-callers --repo-dir ../APP --self-improve --apply
   ```
   It adds `self-improve.yml` and `self-improve-pr.yml`; both are skipped (no job runs) until the switch
   is on (step 8). These paths are agent-locked: a person's pull request.
   `self-improve-pr.yml` holds the one `pull_request_target` trigger (agent pull requests). In a
   public repository GitHub blocks that event by default and its runs show `startup_failure`; the
   other self-improvement routes still run. To allow it: **Settings > Actions > Policies**, add a
   policy whose "restrict events" rule allows `pull_request_target`, with its target set to
   the workflow `.github/workflows/self-improve-pr.yml` only, never the whole repository (the rule is
   an allowlist: on the repository it would block every other event, the gate too). Not yet tested
   live (TO-TEST); see SELF-IMPROVEMENT.md. `self-improve doctor` reports a blocked run.
4. **Create the credentials** (only the ones the settings need; the harness never handles them):
   - engine `runner` (default): a **GitHub App** owned by the organisation (or you), with repository
     permissions Contents, Pull requests and Issues: Read and write, Actions, Metadata and Secret
     scanning alerts: Read (Workflows: Read and write for the harness repo only, whose push token
     always asks for it; never Administration), installed on this repo. Secret scanning alerts: Read
     is for the missed-secret detector only; without it that detector does not run and the weekly
     scan says so. Adding it to an existing App: change it in the App's settings, then accept the
     changed permissions on each installation. Its id goes in the variable
     `HARNESS_SI_APP_ID`, its private key in the secret `HARNESS_SI_APP_PRIVATE_KEY` (make the key in the
     App's settings, left sidebar **Credentials > Key pairs > New key**; GitHub moved it there from the
     General page), and its bot login
     `<app-slug>[bot]` in `HARNESS_SI_WRITER_LOGINS` and in `HARNESS_AGENT_LOGINS`;
   - engine `cloud-agent`: `HARNESS_SI_AGENT_TOKEN`, a person's fine-grained token (a machine user
     with a Copilot seat is best): this repo only, Metadata: Read, Actions, Contents, Issues and Pull
     requests: Read and write. Add that user's login to `HARNESS_AGENT_LOGINS`;
   - provider `copilot`: on an organisation's repo nothing (the job token has `copilot-requests:
     write`); otherwise `HARNESS_SI_COPILOT_TOKEN`, a fine-grained token with Copilot Requests;
   - provider `claude`: `HARNESS_SI_ANTHROPIC_API_KEY` from a Console workspace of its own with a spend
     limit. Key-less federation is not built in 4.0.0: leave `HARNESS_SI_ANTHROPIC_FEDERATION_RULE_ID`
     and `HARNESS_SI_ANTHROPIC_ORGANIZATION_ID` unset (the doctor reports them as a problem);
   - provider `claude-subscription`: the person whose Claude plan pays runs `claude setup-token`; the
     token goes in the secret `HARNESS_SI_CLAUDE_OAUTH_TOKEN` and the day it was made in the variable
     `HARNESS_SI_CLAUDE_OAUTH_TOKEN_CREATED` (YYYY-MM-DD). The token is tied to that person and their
     plan's usage limits and lasts one year; Anthropic recommends an API key for a secret shared across
     repos ([SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md#provider-claude-subscription));
   - provider `foundry`: `harness/azure/setup.sh plan self-improve-foundry` shows the what-if of the
     Microsoft Foundry account and model deployment (4.0.0 never deploys it; approve the cost and
     deploy it yourself), then the variables `HARNESS_SI_AZURE_CLIENT_ID`, `HARNESS_SI_AZURE_TENANT_ID`,
     `HARNESS_SI_AZURE_SUBSCRIPTION_ID`, `HARNESS_SI_FOUNDRY_RESOURCE`.
5. **Variables and the environment through repo-baseline**, before any secret. Put the non-secret
   values in `.harness/baseline.toml` (`[harness_variables] self_improve = { HARNESS_AGENT_LOGINS = "...",
   HARNESS_SI_APP_ID = "...", HARNESS_SI_WRITER_LOGINS = "..." }`), then
   `plan --apply` (1.3): the labels, the environment `harness-self-improve` (default branch only, made
   even when an older `baseline.toml` does not list it) and the variables. Give
   `BASELINE_TOKEN` Secrets: Read so the nightly can check no secret sits at repo level. Do not make the
   environment in Settings yourself: a new environment there has no branch limit.
6. **Put every secret in the environment** `harness-self-improve` only (made in step 5; Settings >
   Environments > harness-self-improve > Environment secrets), never as a repo or organisation secret:
   `gh secret set HARNESS_SI_APP_PRIVATE_KEY --env harness-self-improve -R OWNER/APP` (it reads the
   value from your terminal). A repo-level one fails repo-baseline's `secrets.self_improve` row.
7. **Agent instructions**: from `harness/lib` of the harness clone, `HARNESS_REPO_ROOT=../../../APP
   ~/.venvs/harness/bin/python -m harnesslib agents-md --write` (1.13 step 2; the Python of 0.4) and merge.
8. **Switch on**: `harness/azure/setup.sh self-improve on --repo OWNER/APP`. It shows the plan and asks;
   it is refused unless the default-branch `self-improve.yml` is valid, enabled and data-approved.
9. **Prove it**: `harness/azure/setup.sh self-improve doctor --repo OWNER/APP` (add `--live` for one
   tiny AI call per role with your own shell's credentials). Then run the workflow by hand: Actions >
   the self-improvement workflow > Run workflow, `task: health`.

To switch off at any time (the kill switch): `harness/azure/setup.sh self-improve off --repo OWNER/APP`.
It is never refused. Stop a Copilot cloud agent session already running in the repo's Agents tab.

**Check:** `setup.sh self-improve status` shows the switch on, the provider, engine, roles and every
credential present (names only); `doctor` shows no problem; the nightly's HX-SELFIMPROVE row passes.

### 1.16 Optional: finding issues and beta releases

**Finding issues** (off by default): set the repo variable `HARNESS_FINDING_ISSUES` to `on` (or put
it in `[harness_variables] self_improve` and `plan --apply`). The nightly then opens one issue per
finding with an owner and a due date, and keeps one weekly backlog report issue current. It needs no
AI and does not need self-improvement. The `repo-nightly.yml` caller must grant `issues: write` (1.1).

**Beta releases** (stable by default): to let this repo try harness betas, from the harness clone:
```sh
cd dotnet-azure-security-harness/harness/lib
PYTHONPATH=. python3.12 -P -m harnesslib.channel set --repo-dir ../../../APP --channel beta
```
`-P` keeps the current folder off Python's import path, so `PYTHONPATH=.` is what finds `harnesslib`.
The harness repo (`--source OWNER/REPO`) is read from the clone's `origin` remote; pass `--source` when
the clone has no github.com `origin`.
It writes `harness_channel: beta` in `.harness/updates.yml` and pins the callers at the newest release;
commit the change in a pull request. Betas never reach a repo on the stable channel.
`set --channel stable` goes back (USING, "Beta releases").

Day to day from here: [USING.md, section 2](USING.md#2-day-to-day-developer-workflow) (pull requests,
verdicts, fixing a finding, suppressions).

---

## 2. Azure

Everything in this part is deployed from your machine; GitHub Actions never deploys it. It is split
into **steps**, each named by what it sets up, and each step belongs to one of three **parts**:

| # | Step | Part | What it sets up | Deployment | Pages W-4 | Run again by `upgrade` |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `core` (2.3) | core | Resource group, workspace, the identity GitHub signs in with, table `HarnessResults_CL`, data collection rule, the six GitHub variables | `harness-core` | yes | only when the release raised its revision |
| 2 | `notify` (2.4) | core | Action groups (page, page-text, backup, notify), the Teams and escalation Logic Apps, the alerts on the paging path | `harness-notify` | yes | only when the release raised its revision |
| 3 | `estate-logs` (2.5) | Azure and Entra | Activity Log and Entra audit log exported to the workspace (one time) | subscription deployment named after the export | yes | never |
| 4 | `github-alerts` (2.6) | github | The 11 harness alert rules, W-4 included | `harness-github-alerts` | yes | always |
| 5 | `github-dashboards` (2.7) | github | Dashboards "Action needed", "Harness health", "Pull requests and Actions" | `harness-github-dashboards` | no | always |
| 6 | `estate-alerts` (2.8) | Azure and Entra | Starter alert rules on Entra and Azure activity, and the W-4c export watch | `harness-estate-alerts` | yes | never |
| 7 | `estate-dashboard` (2.9) | Azure and Entra | Dashboard "Azure and Entra" and the `HarnessSignin()` function | `harness-estate-dashboard` | no | never |
| optional | `estate-vpn` (2.10) | Azure and Entra | VPN sign-in alerts from the source in `VPN_LOG_SOURCE` | `harness-estate-vpn` | yes | never |
| optional | `core-reader` (2.12) | core | The read-only identity of the estate jobs in the harness repo | `harness-core-reader` | yes | never |

- **core** and **github** are the harness: setup owns them and every release can change them.
  `harness/azure/setup.sh upgrade` redeploys the github part every time, and core and notify only
  when the release changed them (2.15).
- **Azure and Entra** (`estate` in tags and commands) is a starter kit: installed once, then the
  team's. Upgrades never touch it; the team tunes the rules and adds its own next to them
  (`harness/azure/estate/README.md`, `team-azure-alerts/`). See
  [DECISIONS-3.4.md](DECISIONS-3.4.md) for why the line is drawn there.

**Three ways to set it up.** All three run the same steps, read the same answers file
(`harness/azure/setup.env`, gitignored) and are driven by one definition of every step, setting
and question, `harness/azure/setup-questions.json`. Use one, or mix them.

1. **The commands** (2.2): `harness/azure/setup.sh`, one command per step, or `all` for a first
   install. Every command shows its plan first.
2. **The local guide**: open `harness/setup-guide/index.html` in a browser (double-click it; it
   works offline, with no server and no network). Per step it says what the step does and why,
   who can run it, and what it changes; it checks each answer with setup's own patterns, and gives
   two paths: "I'll do it myself" (the portal clicks or the exact commands to copy) and "Let Claude
   do it" (the line to type in Claude Code). It builds the `setup.env` text to download, and keeps a
   progress checklist. It never has a field for a secret, and it remembers contacts only when you
   tick the box. The page is the whole Setup and usage guide and is generated: change its sources
   (`USING.md`, this file, `setup-questions.json`, and `harness/setup-guide/journey.json` for the
   order of the stages, the GitHub steps and the proof steps), then run `python3 harness/setup-guide/build.py`.
3. **The Claude Code skill**: in Claude Code, in a clone of this repo, type
   `/harness-setup` (or `/harness-setup STEP`, `resume`, `finish`, `upgrade`, `add-repo OWNER/REPO`,
   or a question such as `/harness-setup how do I rotate the on-call person?`). It runs `setup.sh doctor` first
   (tools, sign-in, subscription, providers, rights), takes an access snapshot, explains each step in
   plain words, shows its plan and applies it only after you say yes in the chat for that step. It
   stops on any REFUSED line, warns before every step that pages, and ends with the access check,
   the commands an admin runs to remove temporary rights, the dashboard links and `az logout`. You
   sign in yourself; it never asks for, types or reads a password, token or the Teams webhook URL,
   never tears down unless you type the group name, and never removes a role. While it works, the
   local guide shows each step's state live (`harness/setup-guide/progress.py` writes only step
   states, never a contact or a value from `setup.env`).

**FortiGate.** If the team runs a FortiGate, the guide and the skill ask it once and wire the
advisory watch, the configuration diff and the VPN alerts: 2.20.

### 2.1 Before you start

**Tools:** Azure CLI 2.60 or later **with the Bicep CLI** (`az bicep install`, see 0.4; without it
every deploy fails) and the az extensions `scheduled-query` and `monitor-control-service` (setup
installs them on first use, see 0.4), `gh` signed in as a repo admin, Python 3.12, bash.
`harness/azure/setup.sh doctor` checks them, your sign-in, the providers and which steps your
account can run, and changes nothing.

**Rights per step.** One person no longer needs every right in one sitting: the steps can be run by
different people on different days.

| Step | Rights |
| --- | --- |
| `core` | Owner on the resource group (Contributor on the subscription if the group is new); GitHub repo admin |
| `notify` | Owner on the resource group; Owner on the subscription only with `ESCALATION='yes'` (the escalation Logic App reads alerts subscription-wide) |
| `estate-logs` | Monitoring Contributor or Owner on the subscription; Entra Security Administrator (or Global Administrator) |
| `github-alerts` | Contributor on the resource group |
| `github-dashboards` | Contributor on the resource group; `Microsoft.Dashboard` registered in the subscription (setup registers it only when it is not, which needs Contributor on the subscription) |
| `estate-alerts` | Contributor on the resource group; Reader on the subscription (W-4c is an Activity Log alert at subscription scope) |
| `estate-dashboard`, `estate-vpn` | Contributor on the resource group |
| `core-reader` | Owner on the subscription (role assignments); a Global Administrator once, by hand, for the Entra read (2.12) |

With the resource group made in advance, `Microsoft.Dashboard` registered and escalation off, Owner
on the group and repo admin are enough for `core`, `notify`, `github-alerts` and
`github-dashboards`. Only `estate-logs` and `core-reader` need a subscription role or an Entra
role. `harness/azure/setup.sh access snapshot` before and `access check` after lists every role
assignment the setup person holds, so an admin can remove what was granted only for the setup.

**Licence:** the AuditLogs export works on **Entra ID Free** (tested). SignInLogs need **Entra ID
P1 or P2** (on a Free tenant, reading sign-in logs is refused as "non-premium tenant"). The starter
rules (W-1, W-2, N-4, N-8) use AuditLogs only; only the VPN kit's `entra-signin` source needs
SignInLogs. To check: Entra admin center, Overview, shows the licence.

**Cost** (Azure Monitor list prices, VERIFY for your region). Each plan prints the cost of exactly
the rules it is about to create.

| Item | Cost a month |
| --- | --- |
| Harness rules (`github-alerts`): 4 at the chosen frequency (W-6, verdict failed on main, finding opened, W-4) and 7 hourly (missed runs, collector, verdict missing, overdue items, estate jobs) | about USD 5.50 at 15 minutes (USD 0.50 per rule), about USD 9.50 at 5 minutes (USD 1.50 per rule at 5 minutes, hourly rules stay USD 0.50) |
| Starter rules (`estate-alerts`): W-1, W-2, W-3, N-4, N-5, N-6, N-8 | about USD 3.50 at 15 minutes. The W-4c Activity Log alert is free |
| Paging path (`notify`) | page-not-acknowledged (one rule, only with escalation) and a `RunsFailed` metric alert for each Logic App (about USD 0.10 each) |
| VPN kit (`estate-vpn`, optional) | about USD 3.50 for the rules; a Linux forwarder for the FortiGate sources (about USD 8 to 10 for a new small VM) plus cents of ingestion |
| Without the Activity Log in the workspace | W-3, W-4, N-5, N-6 and W-4c are not created |
| Without the Entra export | W-1, W-2, N-4 and N-8 are not created |
| Log Analytics retention | 31 days included in the ingestion price. Harness rows are kept 365 days by default (`HARNESS_TABLE_RETENTION_DAYS`): about USD 0.10 per GB a month beyond 31 days, cents for the harness. The workspace default (`RETENTION_DAYS`) stays 30 unless you change it; `HARNESS_ACTIVITY_RETENTION_DAYS` sets AzureActivity on its own |
| Log Analytics ingestion | small for the harness rows; AuditLogs and AzureActivity depend on the tenant |
| SMS and voice | a few cents per message; Logic App runs a few cents a month |

**Side effects to expect:**
- **Setup pages the on-call person.** Rule W-4 (sev 0) pages on any write to the resources it
  guards: action groups, alert rules, data collection rules, tables, Logic Apps, diagnostic
  settings, federated credentials. So every run of `core`, `notify`, `estate-logs`,
  `github-alerts`, `estate-alerts`, `estate-vpn`, `core-reader`, `add-repo` and `upgrade`
  pages once after W-4 exists. The plan says so before the "yes", and names the writes that page.
  Tell the on-call person first. Tag writes alone never page: setup sets its tags inside the
  deployments, and W-4 ignores `Microsoft.Resources/tags/write`.
- **New e-mail receivers must confirm within 30 minutes.** Each new e-mail address on an action
  group gets a message from Azure with a one-time code; it must be entered within 30 minutes, or
  that address gets no alerts. The `notify` plan lists the new receivers, and says it again after
  the apply. Phone receivers get a "you were added" SMS.
- The missed-run rules fire once on a new install, because no workflow has sent a row yet, and
  resolve when the first rows arrive. To avoid it, answer no to "Turn on the missed-run rules now"
  (`MISSED_RUN_RULES='no'`) and set it to `yes` with `harness/azure/setup.sh github-alerts` once 2.11
  passes.
- **A second install in the same subscription or tenant** (for example a test install next to
  production): each install has its own exports, named from its resource group
  (`diag-<stem>-activity-log`, `diag-<stem>-entra-audit-<4 characters of the subscription id>`).
  Setup refuses to change an export that sends to another workspace, and refuses when it cannot read
  the existing settings. The first install's W-4 watches the whole subscription, so deploying the
  second pages the **first** install's on-call person: the plan warns when it finds another
  install's W-4. With `ACTIVITY_LOG_EXPORT='no'` and no other export into the workspace, W-3, W-4,
  N-5, N-6 and W-4c are not created.
- A change to the **Entra** diagnostic setting is a tenant-level operation and is not in any
  subscription's Activity Log, so W-4 cannot see it. The nightly EST-08 (in the harness repo's
  `estate-azure.yml`) checks that both exports still exist and send rows.
- Azure sends an SMS at most once every 5 minutes per number, and a voice call at most once every
  5 minutes per number. If the primary and the backup are the same number, the backup page can be
  swallowed.

**Never edit the committed parameter files.** The real answers live in `harness/azure/setup.env`
(copy `setup.env.example`), and the parameter files setup writes are gitignored, because they hold
phone numbers and e-mail addresses.

### 2.2 Run the commands

**Who:** the person with the rights of the steps you run (2.1). **Where:** a clone of the repo.

```sh
az login                                   # the account with the rights above
gh auth login                              # a repo admin
harness/azure/setup.sh doctor              # tools, sign-in, providers, which steps you can run
harness/azure/setup.sh plan                # answer the questions, see the plan of every step, change nothing
harness/azure/setup.sh                     # the same questions (your answers are the defaults), one plan, one yes, then apply
```

`setup.sh` with no command means `all`: every step in run order (core, notify, estate-logs,
github-alerts, github-dashboards, estate-alerts, estate-dashboard), one plan, one "yes". Any step
can run alone, by name; a step run alone checks what it needs and stops with the command to run
first.

| Command | What it does |
| --- | --- |
| `all` (or nothing) | First install: every step in run order |
| `plan [COMMAND [TARGET]]` | The plan only, nothing changed (the same as `COMMAND --dry-run`); exit 3 when something is REFUSED |
| `core`, `notify`, `estate-logs`, `github-alerts`, `github-dashboards`, `estate-alerts`, `estate-dashboard`, `estate-vpn`, `core-reader` | One step (2.3 to 2.12) |
| `upgrade` | The github part, and core or notify when its revision rose (2.15) |
| `add-repo OWNER/REPO` | Connect one more product repo (2.17) |
| `teardown github`, `teardown harness`, `teardown all` | Remove a part (2.19). A bare `teardown` names the three targets and deletes nothing |
| `status`, `doctor` | Read only: what is installed, versions, drift; tools, sign-in, rights (2.18) |
| `access snapshot`, `access check` | Read only: role assignments before and after setup (2.18) |

| Flag | Meaning |
| --- | --- |
| `--config F` | The answers file (default `harness/azure/setup.env`) |
| `--yes` | No questions (answers from the file), no confirmation |
| `--dry-run` | Show the plan, change nothing |
| `--advanced` | Ask every setting, not only the required ones |
| `--rule NAME[,NAME]` | `estate-alerts`: deploy exactly these starter rules (add a new one, or reset one); `web-tests`: the W-5 web tests and their alerts |
| `--replace` | `estate-dashboard`: overwrite the team's dashboard with the shipped one |
| `--overwrite-drift` | Allow overwriting a harness rule, dashboard or action group that was changed outside setup, or one whose drift record is missing (2.16); on `all` or `upgrade` it covers every step of the run |
| `--lower-retention` | Allow a retention below the current one (deletes older rows) |
| `--remove-stale-rules` | Allow deleting alert rules whose log source no longer reaches the workspace |
| `--keep-github`, `--confirm-group NAME` | `teardown`: keep the GitHub variables and environment; the group name typed, with `--yes` |
| `--snapshot FILE` | `status`: write a snapshot of the install (ids, creation times, hashes; mode 600) |

Removed in 3.4.0, each refused with its replacement named: `--only dashboard` (use
`github-dashboards`), `--only missed-run-rules` (set `MISSED_RUN_RULES='yes'`, run `github-alerts`),
`--teardown` (use `teardown github|harness|all`), `--add-repo` (use `add-repo`), `--adopt` (installs
from before 3.2.0 are no longer supported).

**Questions.** A first install asks six things: the subscription (the current `az` one unless
`setup.env` names one), the resource group, the region (only when the group is new), the alert
e-mail addresses, the on-call SMS number (phone numbers as `countrycode:number`, without `+` and the
leading 0; voice defaults to the same number), and the GitHub repository (detected with `gh`). Plus
"Does the team run a FortiGate?" (2.20). Everything else has a recommended default: rules every 15
minutes, both log exports, missed-run and security rules on, harness rows kept 365 days, no Teams,
no escalation, the Azure and Entra part installed. `--advanced` asks each of them. Every question,
its help text and its check come from `setup-questions.json`; `setup.env.example` is generated from
it.

**Paging levels (3.4.0).** Each wake-up item in `harness/config/alert-routes.yml` pages at level
`call` (voice, SMS and e-mail, `ag-<stem>-page`) or `text` (SMS and e-mail, `ag-<stem>-page-text`);
everything else is `notify` (README "Paging levels" has the defaults). `PAGE_SMS` is the on-call SMS
number of every level; the voice number (`PAGE_VOICE`) is asked only when some item is at level
call. A team whose levels reach different people sets `CALL_VOICE`, `CALL_SMS` or `TEXT_SMS`
(`--advanced`); each is empty by default and then uses `PAGE_VOICE` or `PAGE_SMS`. With no text SMS
number the text group is not created and text items page as call; the plan says so.

Setup refuses an install that would alert nobody: the page group needs a number (`CALL_SMS`,
`CALL_VOICE`, or `PAGE_SMS`, `PAGE_VOICE`; an e-mail wakes nobody), the notify group needs `EMAILS` unless `USE_TEAMS='yes'`, and a
placeholder address (`example.com`, `*.invalid`, `*.test`) is refused. With answers in a file, a
plan asks nothing; the same happens whenever stdin is not a terminal. A required answer that is
missing stops the run with the key to set.

```sh
harness/azure/setup.sh plan --config harness/azure/setup.env          # no questions, change nothing
harness/azure/setup.sh --config harness/azure/setup.env --yes         # no questions, apply
```

**Names.** Every name is derived from the resource group. The stem is the group name in lower
case without a leading `rg-`, other characters turned into `-`, with `harness-` in front when it
does not contain `harness` (`rg-harness` gives `harness`). Names follow `<type>-<stem>-<purpose>`
with the Cloud Adoption Framework abbreviations: workspace `log-<stem>`, data collection rule
`dcr-<stem>-results`, identities `id-<stem>-github` and `id-<stem>-estate-reader`, action groups
`ag-<stem>-page`, `ag-<stem>-page-text`, `ag-<stem>-page-backup`, `ag-<stem>-notify` (short names
`HarnessPage`, `HarnessText`, `HarnessBkup`, `HarnessInfo`), Logic Apps `logic-<stem>-teams` and `logic-<stem>-escalation`,
rules `alert-<stem>-<rule>` (for example `alert-<stem>-w1-privileged-role-added`), exports
`diag-<stem>-activity-log` and `diag-<stem>-entra-audit-<4 characters of the subscription id>`,
dashboards `<DASHBOARD_NAME>-action-needed`, `-health`, `-prs-actions`, `-azure-entra`
(`DASHBOARD_NAME` 2 to 16 characters, default `security-harness`). A stem longer than 26
characters is cut and gets 4 characters of a hash. Every rule's display name starts with "Security
harness:" and ends with its code, for example "Security harness: privileged directory role added
(W-1, page)". A name in `setup.env` is always used; if the group holds more than one workspace or
identity and `setup.env` names none, setup refuses and asks you to set it. The plan prints the full
name table before anything is created.

**Tags.** Every resource gets `workload=security-harness`, `harness-install=<stem>`,
`harness-part` (`core`, `github` or `estate`) and `managed-by` (`harness-setup`, or `team` for the
Azure and Entra part), set inside the deployment that creates it. Core and github resources carry
`harness-version`; Azure and Entra resources carry `harness-starter` (the release that created
them). A rule the team adds with `harness-part=estate` shows in `status` and on the Azure and Entra
dashboard; with no tag nothing ever touches it.

**Rules that can never fire are not created**, and a rule whose source has gone is not silently
deleted: with no Activity Log reaching the workspace, W-3, W-4, N-5, N-6 and W-4c are not deployed;
without AuditLogs, W-1, W-2, N-4 and N-8. If such a rule already exists, the plan stops, names the
fix (restore the export) and the override `--remove-stale-rules` (one run only, never saved). When
the diagnostic settings cannot be read, existing rules are kept.

**Retention is never lowered** unless you pass `--lower-retention` (shrinking deletes older rows).
Every name and id in `setup.env` is checked against a strict pattern when it is loaded. A secret
found in `setup.env` stops the run: the Teams webhook URL is read from `TEAMS_WEBHOOK_URL` in your
shell or asked hidden, and never saved.

### 2.3 Step core: results pipeline and GitHub connection

**What:** the resource group, the Log Analytics workspace, the identity GitHub signs in with
(`id-<stem>-github`) and its federated credential, the table `HarnessResults_CL` and the data
collection rule (`harness/azure/core/results.bicep`, deployment `harness-core`), the role that lets
the identity write to that rule only, and the six GitHub variables. Every harness job writes its
results through this. **Who:** Owner on the resource group (Contributor on the subscription if the
group is new), and a repo admin. **Pages W-4:** yes (the DCR and the table).

```sh
harness/azure/setup.sh plan core
harness/azure/setup.sh core
```

The plan refuses, before anything is created, when the `harness-main` environment is not limited to
the default branch, or when a harness variable on the repo cannot be read. It creates the
environment, limited to the default branch, when it is missing. The harness's variables are
`HARNESS_AZURE_CLIENT_ID`, `HARNESS_AZURE_TENANT_ID` and `HARNESS_AZURE_SUBSCRIPTION_ID` (4.0.0), so a
repo's own `AZURE_*` variables for its deploys are never touched.

**By hand** (or open the local guide, which fills in your values):

```sh
SUB=<subscription id>; RG=rg-harness; LOC=eastus; STEM=harness; REPO=<owner>/<repo>
az group create --subscription $SUB -n $RG -l $LOC
az monitor log-analytics workspace create --subscription $SUB -g $RG -n log-$STEM -l $LOC --retention-time 30
az identity create --subscription $SUB -g $RG -n id-$STEM-github -l $LOC
CLIENT_ID=$(az identity show --subscription $SUB -g $RG -n id-$STEM-github --query clientId -o tsv)
PRINCIPAL_ID=$(az identity show --subscription $SUB -g $RG -n id-$STEM-github --query principalId -o tsv)
SUBJECT=$(harness/github/repo-baseline/repo-baseline oidc --repo $REPO --environment harness-main --subject-only)
az identity federated-credential create --subscription $SUB -g $RG --identity-name id-$STEM-github \
  --name "<name printed by repo-baseline oidc>" --issuer https://token.actions.githubusercontent.com \
  --subject "$SUBJECT" --audiences api://AzureADTokenExchange
cp harness/azure/core/results.parameters.example.json harness/azure/core/results.parameters.json   # fill in workspaceName, dcrName=dcr-<stem>-results
az deployment group create --subscription $SUB -g $RG -n harness-core -f harness/azure/core/results.bicep \
  -p @harness/azure/core/results.parameters.json
DCR_ID=$(az deployment group show --subscription $SUB -g $RG -n harness-core --query properties.outputs.dcrResourceId.value -o tsv)
az role assignment create --subscription $SUB --assignee-object-id $PRINCIPAL_ID \
  --assignee-principal-type ServicePrincipal --role "Monitoring Metrics Publisher" --scope $DCR_ID
```

Then set the six variables (Settings > Secrets and variables > Actions > Variables):

```sh
gh variable set HARNESS_AZURE_CLIENT_ID --repo $REPO --body "$CLIENT_ID"
gh variable set HARNESS_AZURE_TENANT_ID --repo $REPO --body "$(az account show --subscription $SUB --query tenantId -o tsv)"
gh variable set HARNESS_AZURE_SUBSCRIPTION_ID --repo $REPO --body "$SUB"
gh variable set AZURE_MONITOR_DCR_ENDPOINT --repo $REPO --body "$(az deployment group show --subscription $SUB -g $RG -n harness-core --query properties.outputs.dcrEndpoint.value -o tsv)"
gh variable set AZURE_MONITOR_DCR_ID --repo $REPO --body "$(az deployment group show --subscription $SUB -g $RG -n harness-core --query properties.outputs.dcrImmutableId.value -o tsv)"   # dcr-..., not the resource id
gh variable set HARNESS_AZURE_SCHEMA --repo $REPO --body 4
```

**The federated credential subject must be exactly what GitHub puts in the token.** GitHub issues
**immutable subjects** for many repos: `repo:<owner>@<owner id>/<repo>@<repo id>:environment:harness-main`,
not the classic `repo:<owner>/<repo>:environment:harness-main`. `repo-baseline oidc` reads the
prefix GitHub uses from `GET /repos/{owner}/{repo}/actions/oidc/customization/sub`
(`sub_claim_prefix`), falls back to the classic form only when it cannot read it (it then says so),
and prints the ready `az identity federated-credential create` line with the name setup uses
(`github-<owner>-<repo>-<environment>-<8-character hash>`). To check by hand:

```sh
gh api repos/$REPO/actions/oidc/customization/sub
# {"use_default":true,"use_immutable_subject":true,"sub_claim_prefix":"repo:acme@123/app@456"}
# subject = <sub_claim_prefix>:environment:harness-main
```

The subject names the `harness-main` environment, which only allows the default branch. A pull
request job has a different subject (`...:pull_request`), so Azure refuses its token; the PR jobs in
`pr-gate.yml` never request one.

`HARNESS_AZURE_SCHEMA` tells the workflows which results template the workspace runs (the ingestion
API drops columns the DCR does not declare). Below 3 the notify step and the collectors send nothing
to Azure and fail, naming the variable. Since 4.0.0 the template is schema 4 (the self-improvement
columns): below 4 the self-improvement audit rows are refused, so after upgrading run `core` first, then
`github-alerts` and `github-dashboards` (`upgrade` does this). Setup sets it on every repo with a federated credential on
the identity. These are identifiers, not secrets. If you ever delete and recreate the DCR, its
immutable id changes: run `core` again (or set `AZURE_MONITOR_DCR_ID` and grant the role again).

**Check:** `harness/azure/setup.sh status` shows core installed; `az identity federated-credential
list --subscription $SUB -g $RG --identity-name id-$STEM-github -o table` shows one credential per
connected repo with the subject above; `az role assignment list --subscription $SUB --assignee
$PRINCIPAL_ID --all -o table` shows one row, Monitoring Metrics Publisher on the DCR. Then 2.11.

### 2.4 Step notify: who gets alerts

**What:** the action groups of the paging levels (`ag-<stem>-page`, level call: voice, SMS and
e-mail; `ag-<stem>-page-text`, level text: SMS and e-mail, created only with a text SMS number;
`ag-<stem>-notify`, level notify: e-mail and Teams) and `ag-<stem>-page-backup`, the optional Teams Logic App
(2.13), the optional escalation Logic App, and the alerts on the paging path itself:
page-not-acknowledged, teams-run-failed and escalation-run-failed
(`harness/azure/notify/notify.bicep`, deployment `harness-notify`). Every other rule finds the action
groups by name. **Who:** Owner on the resource group; Owner on the subscription only with
`ESCALATION='yes'`. **Pages W-4:** yes. **Run again** whenever the contacts change (6.4).

```sh
harness/azure/setup.sh plan notify
harness/azure/setup.sh notify
```

The plan lists new e-mail receivers: **each must enter Azure's one-time confirmation code within
30 minutes**, or that address gets no alerts. Phone numbers and addresses are never printed in
full. With `USE_TEAMS='yes'` the Teams webhook URL is read from `TEAMS_WEBHOOK_URL` in your shell
(or asked, hidden) and never saved; a real run without it is refused. With `ESCALATION='yes'` the
escalation is deployed in one pass, after core.

**Escalation** (optional, `ESCALATION='yes'`, `--advanced`). The escalation Logic App
`logic-<stem>-escalation` has a system-assigned identity with **Monitoring Reader on the
subscription** (to read whether the alert was acknowledged) and **Monitoring Metrics Publisher on
the DCR** (to write its steps to `HarnessResults_CL`). The first run after a deploy can fail for a
few minutes while the role assignments propagate. When a wake-up alert fires:
- The primary gets SMS and a voice call; the Logic App writes a `pending` row.
- **Acknowledge within the wait (`ESCALATION_WAIT_MINUTES`, default 15) or it escalates to the
  backup.** Acknowledge in the Azure portal (Monitor > Alerts > the alert > **Change state** >
  Acknowledged) or the Azure mobile app.
- Not acknowledged: the Logic App writes a `sent` row, and page-not-acknowledged pages the backup at
  its next run.

**By hand:** fill a parameters file from the template's parameters (workspace, the three action
group names, receivers as lists; **no phone numbers: set the lists to `[]`**, not an entry with an
empty number) and pass the Teams URL in a second parameters file only you can read, never on the
command line:

```sh
az deployment group create --subscription $SUB -g $RG -n harness-notify -f harness/azure/notify/notify.bicep \
  -p @$HOME/harness-notify.parameters.json
```

**Check:** portal > Monitor > Alerts > **Action groups**: `ag-<stem>-page`, `ag-<stem>-page-text` (with
a text SMS number), `ag-<stem>-page-backup`, `ag-<stem>-notify`; every e-mail receiver confirmed. With escalation: Logic apps >
`logic-<stem>-escalation` > Identity shows a system-assigned identity with Monitoring Reader on the
subscription.

What each page means and what to do: [USING.md, section 4](USING.md#4-alerts-and-pages).

### 2.5 Step estate-logs: Azure and Entra logs into the workspace

**What:** exports the subscription Activity Log (`harness/azure/estate/activity-log.bicep`) and the
Entra audit log to the workspace, sets the AzureActivity retention when
`HARNESS_ACTIVITY_RETENTION_DAYS` is set, and records in `setup.env` whether the Activity Log
reaches the workspace (`ACTIVITY_LOG_IN_WORKSPACE`, which `github-alerts` reads for W-4). One time.
**Who:** Monitoring Contributor or Owner on the subscription, and Entra Security Administrator or
Global Administrator. Often another person on another day. **Pages W-4:** yes.

```sh
harness/azure/setup.sh plan estate-logs
harness/azure/setup.sh estate-logs
```

Setup names each export after this install, refuses to redirect one that sends to another
workspace, and refuses when it cannot read the existing settings. A subscription holds at most 5
diagnostic settings. Repeat for every subscription that hosts your apps.

**By hand, Activity Log** (portal: Monitor > Activity log > Export Activity Logs > Add diagnostic
setting > all categories > Send to the workspace):

```sh
WS_ID=$(az monitor log-analytics workspace show --subscription $SUB -g $RG -n log-$STEM --query id -o tsv)
az monitor diagnostic-settings subscription list --subscription $SUB -o table    # a name that sends elsewhere belongs to another install
az deployment sub create --subscription $SUB -n diag-$STEM-activity-log -l $LOC \
  -f harness/azure/estate/activity-log.bicep -p workspaceId=$WS_ID settingName=diag-$STEM-activity-log
```

**By hand, Entra audit log.** Portal (simplest): Entra admin centre > Identity > Monitoring and
health > **Diagnostic settings** > **Add diagnostic setting** > a name no other install uses > tick
**AuditLogs** > **Send to Log Analytics workspace** > your workspace > Save. CLI: a direct PUT, which
needs only the Entra role above (`az rest` has no `--subscription`: this setting belongs to the
tenant):

```sh
cat > /tmp/harness-entra.json <<EOF
{"properties": {"workspaceId": "$WS_ID", "logs": [
  {"category": "AuditLogs", "enabled": true}, {"category": "SignInLogs", "enabled": false}]}}
EOF
az rest --method put --body @/tmp/harness-entra.json \
  --url "https://management.azure.com/providers/microsoft.aadiam/diagnosticSettings/diag-$STEM-entra-audit?api-version=2017-04-01"
```

`harness/azure/estate/entra-diagnostics.bicep` (`az deployment tenant create`) does the same, but a
tenant-scope deployment also needs rights at the tenant root ("/"), which normally means elevating
a Global Administrator. Prefer the PUT. A by-hand run also sets `ACTIVITY_LOG_IN_WORKSPACE='yes'`
in `setup.env` (or `no`), so `github-alerts` knows whether to create W-4.

**Check:** after 15 minutes, in the workspace > Logs: `AzureActivity | where TimeGenerated > ago(1h)
| take 10` and `AuditLogs | where TimeGenerated > ago(1h) | take 10`. A quiet tenant can go a day
without a directory event: the nightly EST-08 (harness repo) waits 7 days for Entra and 3 days for
the Activity Log before it reports an export that stopped.

### 2.6 Step github-alerts: harness alert rules

**What:** the rules on the harness's own rows and W-4 (`harness/azure/github/alerts.bicep`,
deployment `harness-github-alerts`). Redeployed by every upgrade. **Who:** Contributor on the
resource group. **Needs:** core and notify. **Pages W-4:** yes.

```sh
harness/azure/setup.sh plan github-alerts
harness/azure/setup.sh github-alerts
```

| Rule | Fires when | Route | Frequency |
| --- | --- | --- | --- |
| `w6-exploited-vulnerability` (W-6) | A KEV page row from the watch, the nightly or the estate jobs | page | chosen |
| `repo-watch-missed` | A repo's `repo-watch` has no completed run in 10 hours (30 for the harness repo and a repo in `DAILY_WATCH_REPOS`) | notify | hourly |
| `repo-nightly-missed` | A repo's `repo-nightly` has no completed run in 26 hours (a run that ends in ERROR every time counts as late) | notify | hourly |
| `collector-missed` | A nightly collector (Dependabot pull requests, Actions runs, gate runs) has no PASS or WARN marker for 26 hours, or an ERROR marker | notify | hourly |
| `main-verdict-missing` | A push to main whose gate sent no check row | notify | hourly |
| `main-verdict-failed` | The gate failed on main | notify | chosen |
| `finding-opened` | A critical or high finding opened by the nightly or a watch (`SECURITY_ALERT_RULES`) | notify | chosen |
| `item-overdue`, `exploited-vulnerability-overdue` | An item past its due date; a KEV item past its due date (page) | notify, page | hourly |
| `w4-monitoring-changed` (W-4) | Diagnostic settings, alert rules, action groups, DCRs, tables, Logic Apps, web tests, alert processing rules or federated credentials written or deleted (tag writes ignored) | page | chosen |
| `estate-jobs-missed` | One of the harness repo's `estate-github`, `estate-azure` (26 hours) or `estate-watch` (10 hours) has no completed run; in `ESTATE_REPO` (empty: no such rule) | notify | hourly |
| `si1-guard-violation` (SI-1) | 4.0.0: a self-improvement guard refused an agent change (protected path, weakened check, patch refused) | notify | chosen |
| `si2-misuse` (SI-2) | A go-ahead, raise, snooze or dismissal by someone not allowed, a merge by a harness identity, activity while off | notify | chosen |
| `si3-cap-reached`, `si3-stops-this-week` (SI-3) | A task stopped on a limit or waits on a global limit; three or more stops in 7 days | notify | chosen, hourly |
| `si4-weekly-run-missed` (SI-4) | Self-improvement is on and its weekly run has not completed for 8 days | notify | hourly |
| `si5-drill-not-blocked` (SI-5) | A scheduled drill the gate let through | notify | chosen |

The SI rules match no row while self-improvement is off, so they cost the query only. They are e-mail
and Teams (not wake-up); to page one, move it to `wake_up` in `alert-routes.yml` and redeploy.

The missed-run rules are per repo: a repo that has never sent a row is reported only when it is on
the expected list, which setup fills from `GITHUB_REPO` and every repo with a credential on the
identity. W-4 is created only when `ACTIVITY_LOG_IN_WORKSPACE='yes'` (recorded by `estate-logs`), so
this step never reads the subscription's diagnostic settings and Contributor on the group is enough.
`--rule` is refused here: the harness rules are deployed together.

**By hand:** `az deployment group create --subscription $SUB -g $RG -n harness-github-alerts -f harness/azure/github/alerts.bicep -p workspaceName=log-$STEM ...`
(the action groups by name, the expected repos; the local guide lists them).

**Check:** portal > Monitor > Alerts > **Alert rules**: the `alert-<stem>-*` rules of this step are
Enabled.

### 2.7 Step github-dashboards: the GitHub dashboards

**What:** the dashboards "Action needed", "Harness health" and "Pull requests and Actions"
(`harness/azure/github/dashboards.bicep`, deployment `harness-github-dashboards`; part 3).
Redeployed by every upgrade. **Who:** Contributor on the resource group; `Microsoft.Dashboard`
registered (setup registers it only when it is not, which needs Contributor on the subscription).
**Pages W-4:** no.

```sh
harness/azure/setup.sh plan github-dashboards
harness/azure/setup.sh github-dashboards
```

**By hand:**

```sh
az provider show --subscription $SUB -n Microsoft.Dashboard --query registrationState -o tsv   # Registered? else: az provider register ... --wait
```

There is no one-line deployment by hand: `github/dashboards.bicep` takes the three dashboard
definitions as parameters (`actionNeededJson`, `healthJson`, `prsActionsJson`), which the step builds
with `harness/azure/lib/dashboard_definition.py` (Azure refuses a string longer than 131072 characters
that a template function makes, so the markers are replaced before the deployment). Run the step, or
import the dashboard JSON files by hand (3.1, "Import by hand instead").

**Check:** the step prints the three portal links; portal > Monitor > **Dashboards with Grafana**
lists `<DASHBOARD_NAME>-action-needed`, `-health` and `-prs-actions`.

### 2.8 Step estate-alerts: Azure and Entra alert rules (starter kit)

**What:** starter rules on Entra and Azure activity (`harness/azure/estate/alerts.bicep`,
deployment `harness-estate-alerts`), on the action groups by name. Installed once; the team owns
them after that. **Who:** Contributor on the resource group, and Reader on the subscription (for
W-4c). **Needs:** notify and estate-logs. **Pages W-4:** yes.

```sh
harness/azure/setup.sh plan estate-alerts
harness/azure/setup.sh estate-alerts
```

| Rule | What | Route |
| --- | --- | --- |
| `w1-privileged-role-added` (W-1) | Privileged directory role added | page |
| `w2-app-credential-added` (W-2) | Credential, secret or certificate added to a service principal or app | page |
| `w3-app-changed-outside-pipeline` (W-3) | App Service or Function deploy or configuration change by an identity that is not the pipeline (`PIPELINE_CALLER_IDS`) | page |
| `w4c-activity-export-changed` (W-4c) | The subscription's Activity Log export written or deleted: a free Activity Log alert, fires within minutes, never in a quiet subscription | page |
| `n4-user-or-guest-added` (N-4) | New user or guest invite | notify |
| `n5-role-assigned` (N-5) | Role assignment at resource group scope | notify |
| `n6-key-vault-access-changed` (N-6) | Key Vault access policy or RBAC change | notify |
| `n8-app-or-consent-added` (N-8) | Role assignment at subscription scope, new app registration or consent grant | notify |

On request only: `w4b-entra-audit-log-silent` and `w4c-activity-log-silent` (no AuditLogs, or no
Activity Log, for 48 hours). The nightly EST-08 and the new W-4c replace them; a team that runs no
estate jobs can still deploy them with
`harness/azure/setup.sh estate-alerts --rule w4b-entra-audit-log-silent,w4c-activity-log-silent`.
In a quiet tenant they fire with the export intact (a log alert reads at most 2 days).

Run again by name once installed, the step is refused: the rules are the team's now, and setup
never overwrites a rule the team tuned. Use `--rule NAME[,NAME]` to add a new starter rule or reset
one. Inside `all`, an installed kit is kept and skipped. The team's own tuning goes in
`harness/azure/estate/alerts.parameters.json` (copy the example; setup passes it first). W-4c pages
once whenever a later run rewrites the subscription export. How to change a rule, add your own on
the same action groups, and what each release adds to the kit: `harness/azure/estate/README.md`.

**By hand:** `az deployment group create --subscription $SUB -g $RG -n harness-estate-alerts -f harness/azure/estate/alerts.bicep -p workspaceName=log-$STEM pageActionGroupName=ag-$STEM-page notifyActionGroupName=ag-$STEM-notify ...`

**Check:** portal > Monitor > Alerts > **Alert rules**: the starter rules are Enabled, and W-4c is
listed as an Activity Log alert.

### 2.9 Step estate-dashboard: the Azure and Entra dashboard

**What:** the dashboard "Azure and Entra" (`harness/azure/estate/dashboard.bicep`, deployment
`harness-estate-dashboard`; 3.1) and the workspace function `HarnessSignin()` that its VPN panels
read (a stub that returns no rows until `estate-vpn` sets a source). Installed once; the team owns
it. **Who:** Contributor on the resource group. **Pages W-4:** no.

```sh
harness/azure/setup.sh plan estate-dashboard
harness/azure/setup.sh estate-dashboard
```

Run again by name once installed, the step is refused; `--replace` overwrites the team's dashboard
with the shipped one (it keeps the recorded VPN source). With `ESTATE_PARTS='none'` the `all`
command skips this step and `estate-alerts` (`estate-logs` still runs, so W-4 has its Activity Log).

**Check:** portal > Monitor > **Dashboards with Grafana** > `<DASHBOARD_NAME>-azure-entra` opens,
and its header links open the other three.

### 2.10 Step estate-vpn (optional): VPN sign-in alerts

**What:** nine alert rules on VPN sign-ins, V-0 to V-6b (`harness/azure/estate/vpn.bicep`,
deployment `harness-estate-vpn`), all reading the one function `HarnessSignin()`, so the log source
can change later without touching a rule. With a FortiGate source it also creates the data
collection rule for a Linux forwarder. **Who:** Contributor on the resource group. **Needs:** notify
and estate-dashboard. **Pages W-4:** yes. The team owns it.

```sh
harness/azure/setup.sh plan estate-vpn
harness/azure/setup.sh estate-vpn            # again after changing VPN_LOG_SOURCE: it switches cleanly
```

| `VPN_LOG_SOURCE` | When | What it takes |
| --- | --- | --- |
| `none` (default) | You do not know yet | Nothing; the rules exist and stay off |
| `entra-signin` | VPN users sign in through Entra (SAML) **and** the tenant has Entra ID P1 or P2 | SignInLogs exported (`ENTRA_SIGNIN_LOGS='yes'`); `VPN_ENTRA_APP` = the enterprise app's display name (empty: every Entra sign-in) |
| `fortigate-syslog` | Local, LDAP or RADIUS users on the FortiGate, or no P1 | A Linux machine with the Azure Monitor Agent (`VPN_FORWARDER_MACHINE`), the FortiGate sending VPN, user and admin events to it; rows land in `Syslog` |
| `fortigate-cef` | As above, in CEF, **only when Microsoft Sentinel is on the workspace** | Rows land in `CommonSecurityLog`, which exists only with Sentinel; refused otherwise |

How to find out: Entra admin center > Enterprise applications: a FortiGate SSL VPN app with
sign-ins means Entra SAML; Entra admin center > Overview shows the licence. V-3b (a success right
after a failure burst) and V-6b (FortiGate administrator login from outside the allowed countries)
page; the rest e-mail; V-4 (out of hours) and V-5 (unmanaged device, Entra only) are off unless
named in `VPN_OPTIONAL_RULES`. `VPN_ALLOWED_COUNTRIES` takes country names as Azure writes them.
Everything else, the forwarder, costs and the team's acceptance checklist:
`harness/azure/estate/VPN.md`.

**Check:** the Azure and Entra dashboard's "VPN sign-ins" row shows rows (or "VPN kit not installed,
or no VPN log rows in 30 days" while the source is `none`).

### 2.11 Confirm rows arrive

1. Actions > repo-nightly > Run workflow (on the default branch; the environment refuses other branches).
2. Wait 5 to 10 minutes after it finishes (the first rows into a new table can take longer).
3. Workspace > Logs:
   ```kusto
   HarnessResults_CL
   | where TimeGenerated > ago(1h)
   | summarize count() by RecordType, workflow
   ```

**Check:** rows with `RecordType` `check` and `result` for `repo-nightly`. `delivery` rows appear
only when the run tried to send an alert (Teams, e-mail): a quiet first run has none. The
`azure_monitor` send itself is not a row (it is the batch the rows came in): the notify step's
log says `azure_monitor sent N rows (HTTP 204)`, and the run archive's `deliveries.jsonl` has its
record. The first rows into a new table can take 10 minutes or more; wait and run the query
again before you troubleshoot. If nothing arrives after 30 minutes, see 7.1 and 7.2.

Then check that the dashboard has what it reads: the latest outcome per check, the same data as
its "Latest status per check" panel:
```kusto
HarnessResults_CL
| where TimeGenerated > ago(1d) and RecordType in ("check", "result")
| summarize arg_max(TimeGenerated, status, reason) by repo, workflow, check_id
| order by check_id asc
```
One row per check of the nightly, with `repo` your repo. Open Harness health (3.1) and pick that
repository: "Latest status per check" shows the same checks. In the harness repo, after its first
estate runs, the same query lists `estate-github`, `estate-azure` and `estate-watch`.

### 2.12 Step core-reader (optional): read-only identity for the estate jobs

Run once, for the harness repo, best in the same sitting as `estate-logs`. **What:** a second
identity, `id-<stem>-estate-reader` (`harness/azure/core/estate-reader.bicep`, deployment
`harness-core-reader`), trusted only by the harness repo's `harness-estate` environment, which the
step creates limited to the default branch. Its roles are all read only: Monitoring Reader on the
subscription and Log Analytics Reader on the workspace (EST-08), and Storage Blob Data Reader on
the FortiGate backup container (EST-04, only with `USES_FORTIGATE='yes'` and a backup storage
account). It sets `AZURE_ESTATE_CLIENT_ID`, `HARNESS_AZURE_TENANT_ID` and `HARNESS_AZURE_SUBSCRIPTION_ID` as
variables of that environment (never repo variables). Only the checks job of `estate-azure.yml`
uses it; the GitHub identity stays write-only on the DCR in every repo. **Who:** Owner on the
subscription (role assignments). **Pages W-4:** yes (its federated credential).

```sh
harness/azure/setup.sh plan core-reader
harness/azure/setup.sh core-reader
```

`ESTATE_REPO` is the repo that runs the estate jobs: the harness repo, never a product repo. Empty:
no `estate-jobs-missed` rule, and `core-reader` refuses. `github-alerts` creates the
`estate-jobs-missed` rule for that repo.

**By hand afterwards:**
- A Global Administrator elevates access once, runs the printed
  `az role assignment create --assignee-object-id <principal> --assignee-principal-type ServicePrincipal --role Reader --scope /providers/Microsoft.aadiam`
  (or a custom role with `microsoft.aadiam/diagnosticSettings/read`), and removes the elevation.
  Setup never assigns it under `--yes`. Until it exists, EST-08 reports its Entra half as
  NOT_CONFIGURED with this fix, never FAIL.
- Set the secret `ESTATE_DEPLOYMENTS_TOKEN` on environment `harness-estate` (EST-05) and the secret
  `ESTATE_GITHUB_TOKEN` on environment `harness-main` (GH-ORG, EST-09): Appendix B. First check that
  both environments are limited to the default branch
  (`gh api repos/OWNER/HARNESS/environments/harness-estate --jq .deployment_branch_policy` shows
  `custom_branch_policies` true; `null` means any branch). GitHub creates an environment that a
  scheduled job names before setup does, with no branch limit; `repo-baseline plan --apply` on the
  harness repo creates both limited (they are in its `.harness/baseline.toml`), and `core` and
  `core-reader` refuse an unlimited one.
- Then run the estate jobs once, in this order: `estate-watch` twice (its first run has no state and
  ends ERROR `state_reset`, red by design, one post; the second is green once a channel exists), then
  `estate-github` (it counts only successful watch runs: before the watch's second run,
  AW-HEARTBEAT-ESTATE is FAIL `watch_never_succeeded`), then `estate-azure`.

**Check:** the step ends with an access check: every role it added with its scope (OK or MISSING),
roles it did not add (EXTRA), the Entra role (OK or WARN), and the temporary rights to remove.

### 2.13 Teams Logic App

Deployed by `notify` when `USE_TEAMS='yes'` and a webhook URL is given. It turns Azure's alert
format into a Teams card with an "Open the alert" button.

**Check:** portal > Logic apps > `logic-<stem>-teams` > Overview shows Enabled. Run the action group
test in 5.6 and look at "Runs history": the run should be green and the card in Teams. A Teams flow
that is turned off pages through teams-run-failed (its `RunsFailed` metric alert).

### 2.14 Turn off basic-auth publishing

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

### 2.15 Upgrade the harness in Azure

**Who:** Contributor on the resource group (Owner when the release changed core or notify).

```sh
harness/azure/setup.sh plan upgrade
harness/azure/setup.sh upgrade
```

The plan lists every step with its state and what this run does, and says up front which writes
page the on-call owner through W-4 (the harness alert rules always do). Tell the on-call person,
then run `upgrade`. Nothing is asked: the answers come from `setup.env`, so run it from a clone that has
the install's `harness/azure/setup.env` ([keep this file](USING.md#keep-setup-env)). It always redeploys
`github-alerts` and `github-dashboards`; `core` and `notify` only when the release raised their
step revision (shown in the plan). The Azure and Entra part is never touched: new starter rules are
listed as "available", to add one by one with `estate-alerts --rule NAME`.

The order of Azure and the product repos, and what else a release needs, is in
[USING.md, section 11](USING.md#11-how-the-harness-updates). A product repo's own upgrade is the
Dependabot pull request that bumps the pin. 3.4.0 also renames
the two scheduled callers in `.github/workflows/`: copy `repo-nightly.yml` and `repo-watch.yml` from
`harness/templates/caller/` and delete the old nightly and watch callers they replace (the names are in
`harness/CHANGELOG.md`, 3.4.0); the Azure rows carry the workflow keys `repo-nightly` and `repo-watch`.

**An install from before 3.4.0** is not upgraded in place: 3.4.0 has no `migrate` command. Install 3.4.0 fresh into a new resource group
(`harness/azure/setup.sh plan all`, then `all`), and remove the old group when you no longer need it.

### 2.16 Drift: a harness rule or dashboard changed in the portal

If someone changed a harness rule, dashboard or action group (core or github part) outside setup, the plan stops
with a DRIFT table (what changed, field by field: for example `enabled: true -> false`, `query
changed`, `panels removed: Late workflows`) and writes `drift-report-<stem>-<step>.html` next to
`setup.env`: open it in a browser (a local file, no script, no network; action group receivers are
never shown). To keep a change, copy the rule into your own template (`harness/azure/estate/README.md`,
`team-azure-alerts/`), then run again with `--overwrite-drift`, which sets the harness's version
back. A harness resource deleted outside setup is listed and created again. The baseline is a
deployment record per step (`harness-github-alerts-drift`, `harness-github-dashboards-drift`,
`harness-notify-drift`), written after each apply; writing it never pages. A deployed step without
its record is refused until `--overwrite-drift`: check Harness health, "Harness resources: last change";
if nobody changed them, run once with `--overwrite-drift`. An action group changed in the portal: put the
receivers you want in `setup.env` (EMAILS, PAGE_SMS, ...) before that run, or the change is reverted. Azure's e-mail confirmation status is not drift. Harness health shows who last changed each
harness resource ("Harness resources: last change"). The Azure and Entra part is the team's: a
change there is never drift, and `status` lists the edited starter rules.

### 2.17 Connect one more repo

Several product repos can send their rows to one workspace. For each extra repo, from a clone
holding the first install's `setup.env`:

```sh
harness/azure/setup.sh plan add-repo your-org/second-repo
harness/azure/setup.sh add-repo your-org/second-repo
```

It adds a federated credential for that repo's `harness-main` environment on the existing identity,
creates the environment limited to the default branch if it is missing, sets the six variables to
the same values as the first repo, and then reruns `github-alerts`, so the missed-run rules list the
new repo at once. It never redeploys core or notify. The credential and the rule writes page W-4
once. Like `core`, it never touches the repo's own `AZURE_*` variables (the harness writes
`HARNESS_AZURE_*`). The harness repo itself runs its repo watch once a day:
setup gives it the 30-hour limit by itself (it is `ESTATE_REPO`, or `GITHUB_REPO` holds
`harness/VERSION`), so `github-alerts` runs once. List any other repo whose watch runs once a day in
`DAILY_WATCH_REPOS`.
Run 2.11 for the new repo with `| where repo == "your-org/second-repo"`.

### 2.18 Status, doctor and the access check

All read only.

| Command | Shows |
| --- | --- |
| `harness/azure/setup.sh status` | Each step installed or not, its version and revision, drift on harness resources, which resources are the team's (and which starter rules they edited), resources with no harness tag, the dashboard links and the estate reader's object id |
| `harness/azure/setup.sh doctor` | Tools, sign-in, subscription, providers registered, and which steps the signed-in account can run |
| `harness/azure/setup.sh access snapshot`, then `access check` | The role assignments of the signed-in account before and after setup: each role added, with its scope, and the commands an admin runs to remove the temporary ones. Setup never removes a role itself |

### 2.19 Remove a part

Every teardown prints its plan and needs the resource group name typed (`--confirm-group NAME`
with `--yes`). A bare `harness/azure/setup.sh teardown` names the three targets and deletes nothing.

| Command | Deletes | Keeps |
| --- | --- | --- |
| `teardown github` | The harness rules, the three GitHub dashboards, their drift records | core, the Azure and Entra part |
| `teardown harness` | The github part; the GitHub variables (only values this install wrote; `--keep-github` keeps them), the federated credentials, the identities (with their role assignments), the DCR and the table (the rows are lost: asked) | The workspace, the action groups, the Logic Apps and the group while any Azure and Entra or untagged resource exists |
| `teardown all` | As `teardown harness`, plus the Azure and Entra part, and the exports only when this install created them | Resources without a harness tag, and then the group too |

A Global Administrator removes the estate reader's Reader at `/providers/Microsoft.aadiam` by hand
(the plan prints the command).

Rights: Contributor on the resource group (Owner for the role assignments). `teardown harness` and
`teardown all` read the subscription and Entra diagnostic settings first, because an export that
still sends to the workspace keeps the workspace and the group. Reading them needs Reader on the
subscription, and Security Administrator in Entra (or Reader at `/providers/Microsoft.aadiam`).
Without them the workspace and the group are kept and the run ends "not complete" (exit 3): run it
again as someone who has them. Deleting this install's exports (`teardown all`) needs Monitoring
Contributor on the subscription and Security Administrator in Entra; an export that cannot be
deleted stops the run before anything else is deleted (exit 3), and the plan prints the command.

### 2.20 FortiGate onboarding

The guide and the skill ask "Does the team run a FortiGate?" once (`USES_FORTIGATE`, default no).
A yes asks a few more settings and wires three places, each on its own side of the placement rule
([DECISIONS-3.4.md](DECISIONS-3.4.md)):

| Setting | Where it goes | Used by |
| --- | --- | --- |
| `FORTIOS_VERSION` (optional): FortiGate web interface, Dashboard > Status, System Information widget, Firmware (for example v7.4.4: enter `7.4.4`, without the v), or `get system status` on the CLI | the harness repo's `.harness/stack-manifest.yml`, component `fortigate-vpn`, `version` (empty is written as `unknown`, which matches every FortiOS advisory) | the estate watch and EST-01-ESTATE |
| `FORTIGATE_OWNER` | the same component's owner | the advisory items |
| `FORTIGATE_BACKUP_STORAGE_ACCOUNT`, `FORTIGATE_BACKUP_CONTAINER` (default `fortigate-backups`), `FORTIGATE_BACKUP_PREFIX` | the harness repo's `.harness/estate.yml` `fortigate_diff`: `storage_account`, `container`, `prefix`; `enabled: true` only with a storage account | EST-04, nightly in `estate-azure.yml`; `core-reader` grants the read on that container |
| `VPN_LOG_SOURCE` and the VPN settings | `setup.env` | `estate-vpn` (2.10) |

The two repo files change by pull request: the guide prints the lines to paste, and the skill
edits them on a branch, shows the diff and opens the pull request only after a yes. `setup.sh`
reads only `setup.env`; `all` ends with "Next (FortiGate): harness/azure/setup.sh estate-vpn" when
the answer is yes. Schedule the FortiGate's configuration backups into the container (one file per
backup); a storage account closed to public networks cannot be read from a GitHub-hosted runner.

---

## 3. The dashboard

### 3.1 The Grafana dashboards

The dashboards are **Azure Monitor dashboards with Grafana**: the Grafana dashboards built into the
Azure portal, at no cost and with nothing to set up. They are not Azure Managed Grafana (a paid
service you do not need). Each dashboard is an Azure resource (`Microsoft.Dashboard/dashboards`)
in your resource group, named by what it shows (3.4.0):

| Dashboard (title) | Resource (default) | Source file | Step and part | For |
| --- | --- | --- | --- | --- |
| **Action needed** | `security-harness-action-needed` | `harness/azure/dashboards/action-needed.json` | `github-dashboards`, github | What a person must act on now |
| **Harness health** | `security-harness-health` | `harness/azure/dashboards/health.json` | `github-dashboards`, github | Whether the harness itself runs and delivers, its own Azure alerts, and who last changed a harness resource |
| **Pull requests and Actions** | `security-harness-prs-actions` | `harness/azure/dashboards/prs-actions.json` | `github-dashboards`, github | Trends: gate outcomes, blocking checks, durations and minutes |
| **Azure and Entra** | `security-harness-azure-entra` | `harness/azure/dashboards/azure-entra.json` | `estate-dashboard`, Azure and Entra (the team's after install) | Azure alerts of the starter and team rules, Entra and control-plane changes, the log exports (EST-08, newest row per log table, the W-4c watch), VPN sign-ins |

The resource names start with `DASHBOARD_NAME` (default `security-harness`, 2 to 16 characters).
The titles have no prefix; the Grafana tag `security-harness` groups them in the portal list.
Azure and Entra shows "VPN kit not installed, or no VPN log rows in 30 days" in its VPN panels until
`setup.sh estate-vpn` sets a source; its "Log tables: newest row" panel works before EST-08 runs.

Open them: portal > Monitor > **Dashboards with Grafana** (or the links that `setup.sh` and
`setup.sh status` print). Each has links to the other three in its top bar and in a line of text at
the top (the Azure and Entra link opens a not-found page when that part is not installed). Checks
are shown by their plain title (`title` in `harness/config/checks.yml`) with the id in its own
**Id** column. The harness's own health checks (`internal: true`) are on Harness health, not on
Action needed.

| Dashboard | Where | Shows |
| --- | --- | --- |
| All | Top bar | Time range (default last 30 days), Data source, Subscription, Workspace, Repository, and the Workflow, Status, State (default Open) and Show filters where a panel uses them |
| All | Row: What the words mean | Folded glossary: PASS, FAIL, ERROR, WARN, NOT_CONFIGURED, alert states, Sev0 to Sev4, page and notify, KEV, GHSA, due dates, draft and full gate runs, estimated minutes, the check id prefixes |
| Action needed | Tiles | Open page alerts, main blocked, overdue Dependabot alerts, critical and high alerts, security pull requests waiting, suppressions expiring |
| Action needed | Tables | Open alerts (pages first), what blocks the latest gate run on main, open critical and high Dependabot alerts (severity, KEV, due date, overdue), failed security updates, Dependabot security pull requests waiting for approval (verdict on the head commit, review decision), suppressions expiring in 14 days |
| Action needed | Rows | Advisories (matches by severity and component, pages sent); Azure and Entra: a link to that dashboard and the tile "Azure alerts still new" (every harness rule, so open Azure pages stay visible even without the Azure and Entra part) |
| Harness health | Tiles | Checks in ERROR, late workflows, collectors failing, delivery failures, tokens expiring, components behind |
| Harness health | Tables | Heartbeat per workflow and repo (the five scheduled workflows; the three estate jobs only for the repo that runs them), nightly collectors, checks in ERROR, latest status per check, delivery failures, harness version per repo, settings drift (GH-BASELINE), reader tokens, gates in warn mode, the harness's own Azure alerts (W-4, missed runs, paging health: rules tagged core or github), "Harness resources: last change" (Azure Resource Graph: who last changed each core and github resource; blank for action groups, metric alerts, Logic Apps, the identity and the workspace, for which Azure does not return it) |
| Harness health | Row: Versions and updates | Harness version and update health, Dependabot update jobs, pinned components |
| Harness health | Row: Issues (4.0.0-beta.4) | The harness's own issues (label `harness-si`) as of each repo's nightly listing: open issues by state (new, waiting for go-ahead, working, ready for review, stopped, needs a person) and category; per repo the open count, the oldest and how many need a person; the issues that need a person with the wait or stop reason in plain words and a link to each issue; issues opened and closed per week; agent pull request outcomes per week and per pull request (merged, rejected with the `si-reject` reason, rolled back, changes requested); attempts, AI review rounds and spend per task; issue-only items routed to a person by detector (coverage gaps, flaky tests, security updates, and a reserved line for missed secrets); every open issue, oldest first |
| Pull requests and Actions | Tiles | Pull request gate runs, blocked runs %, gate minutes in the last 30 days (compare with the gate restructure note in `harness/docs/TODO.md`), draft share of gate minutes, runs without archive, Dependabot pull requests merged |
| Pull requests and Actions | Charts and tables | Gate outcomes per day (PASS, PASS with warnings, BLOCKED, ERROR, DRAFT), checks that block most, warnings per check over time, minutes by gate mode (draft or full), run durations and estimated minutes per workflow, minutes per day, Dependabot pull requests opened and merged, recent gate runs, check results over time and main branch gate runs |
| Azure and Entra | Tiles | Azure alerts still new, log exports not OK (EST-08), log tables silent, VPN sign-in failures |
| Azure and Entra | Rows | Azure alerts (alerts per rule of the Azure and Entra part, escalation steps); Entra and control plane (the changes the starter rules watch); Log exports (EST-08 per export, newest row per log table, the W-4c alert's state); VPN sign-ins (per day by result, by country, top failing users and addresses, firewall admin logins, source freshness, all from `HarnessSignin()`) |

The pull request, Actions run and Dependabot pull request panels read rows from the nightly
collectors (three jobs of `repo-nightly`, 3.3.0; `harness/lib/harnesslib/collect.py`). They fill
after the first nightly with the 3.3.0 schema deployed; until then those panels say "No data" (or a
query error, on a table without the new columns): run `setup.sh core` (or `upgrade`) before or
together with the caller bump. The Harness health tile "Results
schema: 3.3.0 columns missing" shows 0 once the table has the new columns.
Estimated minutes round each job up to a whole minute, as GitHub bills private repositories.

Click a row title to fold or unfold it. **Subscription** and **Workspace** open on the ones the
deploy used; pick another workspace to look at another install. **All** in Repository, Workflow
and Status means no filter (rows with an empty value are kept).

**Tabs.** The dashboards use collapsible rows. Azure has temporarily disabled Grafana dynamic
dashboards (the portal says "The Dynamic Dashboard feature is temporarily disabled" and shows tabs
as rows). The generator can already write the same panels as tabs (Overview, one tab per row,
glossary): when Azure turns the feature back on, run
`python3 harness/azure/dashboards/build_dashboard.py --layout tabs` (or set `LAYOUT = "tabs"` in the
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
| Azure alerts: Rule, Last fired, State, Alert | The alert rule, or the newest alert itself in the portal (acknowledge or close it there) |
| Entra and control plane: Operation | The Activity log of the resource that changed |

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

In the Azure alerts tables (Azure and Entra; the harness's own on Harness health), **State** is the current state of the newest alert
of the rule (Azure Resource Graph, so a close in the portal shows at the next refresh) and **Still
new** counts the rule's alerts nobody acknowledged or closed. Long text wraps; the
cell menu (Inspect) shows the full value. **Sent to** shows the latest attempt per channel in plain
words ("Teams: not set up" when `TEAMS_WEBHOOK_URL` is empty, "Teams: sent 17:32", "Teams: failed
(HTTP 400)"). A row routed to page goes through Azure Monitor: it says "Azure alert: see Alert
history", and its **Azure alert** cell links to the portal's Alert history, which a Log Analytics
query cannot join.

**Changing them.** The dashboards are generated by `harness/azure/dashboards/build_dashboard.py` into
`action-needed.json`, `health.json`, `prs-actions.json` and `azure-entra.json`; never edit them by
hand. Edits saved in the portal to the three GitHub dashboards are drift: the next `upgrade` refuses
until you keep them elsewhere or pass `--overwrite-drift` (2.16). Azure and Entra is the team's: a
redeploy happens only with `setup.sh estate-dashboard --replace`. Change the script, run it with the
harness's Python packages installed (`pip install --require-hashes -r harness/requirements.txt`: it
reads the check titles through the harness's own checks.yml reader), check every query offline with
`--queries`, and redeploy:
```sh
python3 harness/azure/dashboards/build_dashboard.py
python3 harness/azure/dashboards/build_dashboard.py --queries > /dev/null
harness/azure/setup.sh github-dashboards --config harness/azure/setup.env --yes
```
`github-dashboards` deploys the three GitHub dashboards and nothing else (no rule, action group or
GitHub change). There is no one-line deployment by hand (the template takes the three definitions that
`harness/azure/lib/dashboard_definition.py` builds, 2.7): use the step, or import by hand as below.

**Import by hand instead** (another organisation, or no script), once per file:

1. Portal > Monitor > **Dashboards with Grafana** > **New** > **Import**.
2. Select `harness/azure/dashboards/action-needed.json` (then `health.json`, `prs-actions.json` and
   `azure-entra.json`), then **Load**.
3. Name: `security-harness-action-needed` (then `security-harness-health`,
   `security-harness-prs-actions`, `security-harness-azure-entra`). Choose the subscription, the
   resource group that holds the workspace, and its region. Import.
4. Open the dashboard. In the top bar pick the **Subscription** and the **Workspace** that holds
   `HarnessResults_CL` (a hand import opens on the first one in each list). **Save** so it opens
   there next time. The links between the dashboards only work after a deploy with the Bicep
   templates (a hand import keeps placeholder links to the portal home page). Azure and Entra's VPN
   panels need the `HarnessSignin()` function, which only the Bicep deploy creates.

### 3.2 Team access

**Who:** Owner on the resource group.

To view the dashboard a person needs **Reader** on the dashboard (or its resource group) and read
access to the data it queries: **Monitoring Reader** (or Log Analytics Reader) on the workspace,
and Monitoring Reader on the subscription for the Azure alert tables and the "last change" table
(they read Azure Resource Graph). One assignment per group:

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

1. Actions > repo-nightly (or repo-watch) > the latest run.
2. The summary has a line "Dashboard and run archive". Click it, download the zip.
3. Open `dashboard/dashboard.html` in a browser.

It is one file with no external requests. It shows 30 days of history, kept in the Actions cache.
Never publish it with GitHub Pages: on the Team plan, Pages from a private repo is public.

**Check:** the "Latest status per check" tile lists the nightly checks with today's date.

---

## 4. Azure alerts and GitHub results together

The Azure and Entra rules (`harness/azure/estate/`) read `AuditLogs` and `AzureActivity` in the same
workspace, the harness rules (`harness/azure/github/alerts.bicep`) read `HarnessResults_CL`, and the
escalation writes its rows into `HarnessResults_CL`. The dashboards show both. Once 2.11 passes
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
| Test secret | Add a SQL connection string (`Server={server};User Id={user};Password={password};`) with a made-up password of 12 or more characters to an `appsettings*.json` file | PR-04 (Gitleaks) |
| Key file | Commit any file named `drill.pfx` | PR-04-KEYS |
| Vulnerable package | Add a package version with a known High advisory, for example `System.Data.SqlClient` 4.8.5 (GHSA-98g6-xh36-x2p7), then `dotnet restore --force-evaluate` so the lock file follows | PR-01 (NU1903) |
| SQL by string concatenation | `new SqlCommand("SELECT * FROM Users WHERE Id = " + id)` in app code | PR-02 (Semgrep) |
| Failing unit test | `Assert.True(false);` in a unit test | PR-06 |
| Skipped test | `[Fact(Skip = "drill")]` on a unit test | PR-06 (skip is not pass) |
| Failing security test | Break what one of your security tests checks, for example make an endpoint it covers anonymous | PR-06-SEC |
| Insecure Bicep (only with `infra_dir`) | A storage account with `minimumTlsVersion: 'TLS1_0'` and `allowBlobPublicAccess: true` | PR-07 (CKV_AZURE_44, HX_AZURE_1) |
| Old SDK pin | Lower the `sdk.version` in `global.json` to an old patch, for example `8.0.100` | PR-09 (blocks because the pull request changes `global.json`) |
| Harness pin moved | Change the `uses:` ref in `.github/workflows/pr-gate.yml` from the SHA to the tag, `@v4.0.0-beta.5` | WF-01 (a tag is not a commit SHA) |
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

Actions > repo-nightly > **Run workflow** (the default branch). Then the same for repo-watch.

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

Portal > Monitor > Alerts > Action groups > `ag-<stem>-page` > **Test** > sample type
"Log search alert" > tick every receiver > Test.

**Expected:** the primary phone gets an SMS and a call within 5 minutes; the Teams card arrives;
the e-mail arrives. Ask the person to confirm: Azure does not confirm handset delivery (VERIFY).
Repeat for `ag-<stem>-page-backup`.

### 5.7 Escalation by not acknowledging

1. Trigger a real wake-up alert in a test subscription. Simplest: change a diagnostic setting
   (W-4) on a test resource.
2. The primary receives the page. **Do not acknowledge.**
3. Wait `ESCALATION_WAIT_MINUTES` plus up to `FREQUENCY_MINUTES` (15 plus 15 with the
   defaults).

**Expected:** the backup receives SMS and a call. `HarnessResults_CL` shows, for that alert id,
an escalation `pending` row and then a `sent` row (the escalation steps table on Azure and Entra lists them).
Repeat, acknowledging within the wait: expect a `cancelled` row and no backup page. If the
primary and the backup share a number, the backup SMS can be dropped by Azure's limit of one SMS
per number every 5 minutes.

### 5.8 Heartbeat by disabling the watch

1. Actions > repo-watch > **...** > Disable workflow.
2. Wait 10 hours (or set the UptimeRobot heartbeat to a shorter interval for the drill).

**Expected:** UptimeRobot alerts that the watch heartbeat is down. The next nightly shows
AW-HEARTBEAT FAIL. With Azure, the rule "Advisory watch: no completed run in 10 hours" fires.
Enable the workflow again.

### 5.9 Scheduled drills (harness repo only)

**Where:** the harness repo and one or more disposable test repos. **Who:** the harness owner.

Since 4.0.0 the harness repo runs the live gate drills and the estate drills once a month
(`drills.yml`, the 3rd at 04:41 UTC), so the gate is proven to still block between releases. The drills
push throwaway secrets and keys into test pull requests: **never point them at a real product repo.**

1. Pick one or more test repos that have the harness installed and can be thrown away. In each, the
   owner adds, by a pull request merged to the default branch, `.harness/drill-target.yml`:
   ```yaml
   disposable_test_repo: true
   repo: OWNER/TEST-REPO
   ```
   A repo without it (or naming another repo) is refused before anything is pushed.
2. Create a fine-grained token on those test repos only: Contents, Pull requests and Workflows:
   Read and write; Actions and Metadata: Read.
3. In the harness repo: Settings > Environments > New environment `harness-drills`, deployment
   branch the default branch only; add the token as the environment secret `HARNESS_DRILL_TOKEN`.
4. Set the repo variable `HARNESS_DRILL_REPOS` to the test repos (`OWNER/REPO`, space separated).
5. Run it once by hand: Actions > **Scheduled drills (monthly, harness repo)** > Run workflow (the
   input `only` limits it to some drill ids). It takes about 1.5 hours.

**Expected:** every drill row PASS; one Azure row per scenario (`source: drill`). A drill the gate let
through fails the run and fires the e-mail rule SI-5 (USING, "Alert routes reference"). A run that
judged nothing (no token, no marker, no variable) is red with an ERROR row, never quiet.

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
   non-KEV history instead, run repo-watch by hand straight after merging with the
   "Baseline: ..." box ticked: that run is ERROR `baseline_run`, names what it absorbed in one
   Teams post, and still alerts KEV and paging matches.

### 6.4 Rotate the on-call person

1. Change `PAGE_SMS`, `PAGE_VOICE`, `CALL_VOICE`, `CALL_SMS`, `TEXT_SMS`, `BACKUP_SMS`, `BACKUP_VOICE` or `EMAILS` in
   `harness/azure/setup.env` (or answer the questions again), then run
   `harness/azure/setup.sh plan notify` and `harness/azure/setup.sh notify` (2.4). Only the notify
   step runs: no rule is rewritten. It pages through W-4, once per resource type it writes (action groups and Logic Apps): tell the
   outgoing on-call person.
2. A new e-mail address must enter Azure's one-time confirmation code within 30 minutes, or it gets
   no alerts. The plan lists the new receivers.
3. Test with the action group **Test** button (5.6).
4. Update the owner names in `.harness/alert-routes.yml` if the role holder changed.

What each page means and what to do: [USING.md, section 4](USING.md#4-alerts-and-pages).

Without Azure: change the UptimeRobot SMS contact.


### 6.4b Change the paging level of an alert

1. Edit `level:` (call or text) of the item in `harness/config/alert-routes.yml`, or move the item
   between `wake_up` and `not_wake_up` (notify), in a pull request; CODEOWNERS reviews it.
2. After the merge rerun the step that deploys the item's rule: `setup.sh github-alerts` (W-4, W-6
   and the overdue KEV rule), `setup.sh estate-alerts --rule NAME` (W-1, W-2, W-3, W-4c),
   `setup.sh estate-vpn` (V-3b, V-6b). A rule step refuses while the text group does not exist:
   run `setup.sh notify` first. Each run pages through W-4, once per resource type it writes. The W-5 web tests take a new level with
   `setup.sh estate-alerts --rule web-tests` (needs the team's `harness/azure/estate/alerts.parameters.json`).
3. `setup.sh status` lists each paging rule with its level in the file and as deployed, and flags a
   difference.
### 6.5 Where results live

| What | Where | Kept |
| --- | --- | --- |
| PR verdict | The pull request's checks and the run summary | GitHub default (90 days) |
| Run archive (results, verdict, report, payloads, deliveries, dashboard) | Run artefact `harness-run-pr-gate-<run id>` (one per run), `harness-run-repo-nightly-<run id>-<attempt>`, `harness-run-repo-watch-<run id>-<attempt>` | 90 days (nightly, PR gate), 30 days (watch) |
| History for the dashboard | Actions cache `harness-history-<workflow>-*` (one entry per workflow; each offline dashboard reads the workflows of its repo) | 30 days of records; the cache itself is evicted after 7 days unused |
| Alert state and pending retries | Actions cache `harness-notify-<workflow>-*` | Same |
| Watch state | Actions cache `repo-watch-state-*` (the harness repo's estate watch: `estate-watch-state-*`) | Same |
| Everything, long term | `HarnessResults_CL` in Log Analytics | 365 days (`HARNESS_TABLE_RETENTION_DAYS`, the `retentionDays` parameter; 31 are included in the price) |
| Azure alert history | Monitor > Alerts | 30 days (Azure default, VERIFY) |

---

## 7. Troubleshooting

### 7.1 `AADSTS700213` or "No matching federated identity record found"

The OIDC subject does not match. The job must run in the `harness-main` environment on `main`.
Check the federated credential's subject (2.3) is exactly what GitHub sends. GitHub may use the
immutable form `repo:<owner>@<owner id>/<repo>@<repo id>:environment:harness-main`; print it with
`harness/github/repo-baseline/repo-baseline oidc --repo <owner>/<repo> --environment harness-main --subject-only`
(case matters).
Pull request jobs are refused on purpose.

### 7.2 Rows do not arrive in `HarnessResults_CL`

- The notify delivery record for `azure_monitor` says `403`: the role on the DCR from `core` (2.3) is missing or not
  yet active (role assignments can take up to 10 minutes).
- It says `404`: `AZURE_MONITOR_DCR_ID` must be the immutable id (`dcr-...`), not the resource id.
- It says `not_configured`: one of the six variables from `core` (2.3) is empty. In a product repo that was
  never connected all six are: run `setup.sh add-repo OWNER/APP` for it (2.17).
- It says `400` with "invalid or reserved" columns: a custom table refuses the names `title` and
  `latest`. The harness sends `alert_title` and `latest_version`; redeploy `harness/azure/core/results.bicep`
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
paging match (a FortiGate is an estate component: its KEV matches page once from the harness repo's estate watch, every FortiOS KEV entry while the FortiOS version is unknown), because a baseline never
absorbs those. That is by design: read each one (W-6 in `harness/README.md#alert-routes`). If a
component in `.harness/stack-manifest.yml` is not something you run, remove it; the matches stop
with it. Its open items are sent once as Resolved on the next run.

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

The `estate-logs` step (2.5) was not done, or the Entra export was removed. Check `AuditLogs | take 1`
returns a row (Entra ID Free is enough). In the harness repo, the nightly EST-08 names the export
that is missing or silent.

### 7.12 Rule W-3 fires for every pipeline deploy

`PIPELINE_CALLER_IDS` in `setup.env` does not match what the Activity Log records. Run the KQL in
`harness/azure/estate/README.md` ("Pipeline identities") after one pipeline deploy, set that value
and run `harness/azure/setup.sh estate-alerts --rule w3-app-changed-outside-pipeline` (the starter
rules are the team's: a plain re-run is refused).

---

## Appendix A. Checklist

Part 1, GitHub
- [ ] Callers (with `pin-check.yml`, without the self-improvement callers) copied and pinned to a release SHA with its `# vX.Y.Z` comment; `.harness/` and `dependabot.yml` copied; `app.yml` set
- [ ] `repo-baseline init` run; `baseline.toml`, `owners.yml` and the CODEOWNERS block committed
- [ ] Environment `harness-main` created, deployment branch the default branch only
- [ ] Teams Workflows webhook created by the channel owner
- [ ] Secrets set on `harness-main` (Teams, heartbeats, optional tokens)
- [ ] repo-baseline `plan` reviewed; after the harness pull request is merged, `--apply` run and `verify` all PASS
- [ ] Dependabot alerts and updates on; `dependabot.yml` merged; the update jobs ran
- [ ] Auto-merge left off in `updates.yml` (or, if chosen: "Allow auto-merge" on and in baseline.toml)
- [ ] Reader token expiry dates noted; GitHub App considered for the team
- [ ] Tier variables set to match what was bought
- [ ] Rollout dates set from the real backlog counts
- [ ] Harness pull request merged, "Final verdict" green on the default branch
- [ ] The required checks are "Final verdict", "Harness pin check / Pin not older than the base" and, with the Integrity add-on, "Integrity verdict (base checked)" (the last two added by `plan --apply` after the harness pull request is merged), plus the code scanning rule where Code Security is on; no individual job is required
- [ ] repo-watch first run done by hand after Teams is connected (1.7); its post read
- [ ] After the first nightly: GH-ACCESS baseline reviewed and `baseline_recorded_at` committed to `.harness/accepted-access.yml` before the second night
- [ ] UptimeRobot heartbeats, production SMS monitor, exposure keyword monitors (optional)
- [ ] Callers grant `issues: read` (pr-gate) and `issues: write` (repo-nightly) (4.0.0)
- [ ] Agent instructions written with `agents-md --write` and merged (1.13)
- [ ] Startup smoke test project added and `startup_smoke` set, or PR-10 switched off (1.14)
- [ ] PR-01-JS and PR-11 moved to `block-new` before 2027-01-21 (1.6)
- [ ] Optional: self-improvement (1.15), finding issues and the beta channel (1.16), left off unless the team decided otherwise

Part 2, Azure (commands, local guide or Claude skill)
- [ ] Rights checked per step (2.1), `setup.sh doctor` clean; Bicep CLI installed; `access snapshot` taken
- [ ] `core`: group, workspace, identity `id-<stem>-github` with one federated credential per repo (subject read from GitHub), table and DCR, Monitoring Metrics Publisher on the DCR only, six variables (2.3)
- [ ] `notify`: action groups; every new e-mail receiver confirmed within 30 minutes; escalation and Teams if chosen (2.4)
- [ ] `estate-logs`: Activity Log export on every app subscription, Entra AuditLogs export (2.5)
- [ ] `github-alerts` and `github-dashboards` (2.6, 2.7)
- [ ] `estate-alerts` and `estate-dashboard`, unless `ESTATE_PARTS='none'` (2.8, 2.9)
- [ ] Optional: `estate-vpn` with a log source (2.10); `core-reader` for the harness repo, the Global Administrator's Entra Reader, `ESTATE_DEPLOYMENTS_TOKEN` and `ESTATE_GITHUB_TOKEN` (2.12)
- [ ] The on-call person told before each step that pages W-4
- [ ] `HarnessResults_CL` rows seen with the KQL in 2.11
- [ ] Teams Logic App green on a test
- [ ] `access check` run; temporary rights removed by the admin who granted them
- [ ] Basic-auth publishing off on every app and slot; PR-07-BASICAUTH green

Part 3, Dashboard
- [ ] Action needed, Harness health, Pull requests and Actions, and Azure and Entra open with their tiles, and the links between them work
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
- [ ] Harness repo: scheduled drills set up on a disposable test repo and one run green (5.9)

## Appendix B. Every variable and secret

| Name | Kind | Scope | Required? | Used by | Value |
| --- | --- | --- | --- | --- | --- |
| `HARNESS_CODE_SECURITY` | Variable | Repo | Optional | pr-gate, codeql, nightly | `true` when Code Security is bought |
| `HARNESS_SECRET_PROTECTION` | Variable | Repo | Optional | pr-gate, nightly | `true` when Secret Protection is bought |
| `HARNESS_GATE_BRANCHES` | Variable | Repo | Optional | pr-gate (Gate mode job) | Base branches whose pull requests get the full gate, for example `main, feature/**`; the default branch always does; not set means `main` |
| `HARNESS_AZURE_CLIENT_ID` | Variable | Repo | For Azure | pr-gate notify, watch, nightly, self-improve rows, the estate jobs' row login | Client id of `id-<stem>-github` (named `AZURE_CLIENT_ID` before 4.0.0) |
| `HARNESS_AZURE_TENANT_ID` | Variable | Repo | For Azure | same | Tenant id (named `AZURE_TENANT_ID` before 4.0.0) |
| `HARNESS_AZURE_SUBSCRIPTION_ID` | Variable | Repo | For Azure | same | Subscription id (named `AZURE_SUBSCRIPTION_ID` before 4.0.0) |
| `AZURE_MONITOR_DCR_ENDPOINT` | Variable | Repo | For Azure | same | `dcrEndpoint` output |
| `AZURE_MONITOR_DCR_ID` | Variable | Repo | For Azure | same | `dcrImmutableId` output |
| `HARNESS_AZURE_SCHEMA` | Variable | Repo | For Azure | same | `schemaVersion` output (4 since 4.0.0) |
| `AZURE_ESTATE_CLIENT_ID` (and `HARNESS_AZURE_TENANT_ID`, `HARNESS_AZURE_SUBSCRIPTION_ID`) | Variables | Environment `harness-estate`, harness repo only | For the Azure estate job | `estate-azure` checks job only | Client id of `id-<stem>-estate-reader`; set by `setup.sh core-reader` (2.12) |
| `TEAMS_WEBHOOK_URL` | Secret | Environment `harness-main` | Required when Azure is not set up (Part 1); recommended otherwise | pr-gate notify, watch, nightly | Teams Workflows URL |
| `HEARTBEAT_URL` | Secret | Environment `harness-main` | Optional | nightly | `https://heartbeat.uptimerobot.com/...` |
| `ADVISORY_WATCH_HEARTBEAT_URL` | Secret | Environment `harness-main` | Optional | repo watch | `https://heartbeat.uptimerobot.com/...` |
| `ESTATE_GITHUB_HEARTBEAT_URL`, `ESTATE_AZURE_HEARTBEAT_URL`, `ESTATE_WATCH_HEARTBEAT_URL` | Secrets | Harness repo | Optional | `estate-github`, `estate-azure`, `estate-watch` (one each, so one job's ping never keeps another's monitor green) | `https://heartbeat.uptimerobot.com/...` |
| `BASELINE_TOKEN` | Secret | Environment `harness-main` (a repo secret works too; 1.2) | Recommended | nightly GH-BASELINE, EST-07 and GH-ACCESS; HX-VERSIONS reads its expiry | One fine-grained token, all **Read**: Administration, Metadata, Variables, Environments, Actions, Issues, Contents, Webhooks, Secrets, Code scanning alerts, Secret scanning alerts, Dependabot alerts; on an organisation repo also organisation Administration (1.2) |
| `ESTATE_READER_TOKEN` | Secret | Environment `harness-main` (or repo) | Optional | nightly EST-07 (first when set); HX-VERSIONS reads its expiry | Only for a separate alerts token: Dependabot, code and secret scanning alerts: Read |
| `ESTATE_GITHUB_TOKEN` | Secret | Environment `harness-main`, harness repo (not a repo secret: any branch's workflow could read that) | For GH-ORG and EST-09 | `estate-github` (only those two steps) | Fine-grained token or GitHub App, all **Read**: organisation Members and Administration (GH-ORG), Contents on the harness repo and the repos in `.harness/estate.yml` `repos:` (EST-09) |
| `HARNESS_RELEASE_TOKEN` | Secret | Repo, twice: an Actions secret and a Dependabot secret of the same name | Only when the harness repo is private (set it before it goes private) | pr-gate WF-01 (the harness release lookup only) | Fine-grained token, **Contents: Read** on the harness repo only (`gh secret set HARNESS_RELEASE_TOKEN -R OWNER/APP` and `gh secret set HARNESS_RELEASE_TOKEN --app dependabot -R OWNER/APP`); without it WF-01 is ERROR on every pull request |
| `ESTATE_DEPLOYMENTS_TOKEN` | Secret | Environment `harness-estate`, harness repo | For EST-05 | `estate-azure` (the EST-05 step only) | **Deployments: Read** on the repos in `.harness/estate.yml` `repos:` |
| `HARNESS_AGENT_LOGINS` | Variable | Repo | Optional | pr-gate (full gate, HX-BOTPR), self-improve | Agent and machine user logins, comma separated; with self-improvement also the App's `<slug>[bot]` |
| `HARNESS_FULL_DRAFT_AUTHORS` | Variable | Repo | Optional | pr-gate | Logins whose drafts get the full gate |
| `HARNESS_FINDING_ISSUES` | Variable | Repo | Optional, off | nightly `finding-issues` | `on` to open finding issues and the weekly backlog report (1.16) |
| `HARNESS_SELF_IMPROVE` | Variable | Repo | Optional, off | self-improve | `on` only through `setup.sh self-improve on` (1.15) |
| `HARNESS_SI_APP_ID`, `HARNESS_SI_WRITER_LOGINS` | Variables | Repo | Engine `runner` | self-improve | The harness GitHub App's id and its `<slug>[bot]` login |
| `HARNESS_SI_AZURE_CLIENT_ID`, `HARNESS_SI_AZURE_TENANT_ID`, `HARNESS_SI_AZURE_SUBSCRIPTION_ID`, `HARNESS_SI_FOUNDRY_RESOURCE` | Variables | Repo | Provider `foundry` | self-improve AI jobs | The Azure sign-in (OIDC) and the Foundry resource name |
| `HARNESS_SI_ANTHROPIC_FEDERATION_RULE_ID`, `HARNESS_SI_ANTHROPIC_ORGANIZATION_ID` | Variables | Repo | Never in 4.0.0: key-less federation is not built (the doctor reports them) | none | Reserved for key-less sign-in to the Anthropic API |
| `HARNESS_SI_CLAUDE_OAUTH_TOKEN_CREATED` | Variable | Repo | Provider `claude-subscription` | self-improve health, doctor | The day the subscription token was made (YYYY-MM-DD), for the expiry warning |
| `HARNESS_SI_APP_PRIVATE_KEY` | Secret | Environment `harness-self-improve` only | Engine `runner` | self-improve push job | The App's private key |
| `HARNESS_SI_AGENT_TOKEN` | Secret | Environment `harness-self-improve` only | Engine `cloud-agent` | self-improve assign job | A person's fine-grained token: Metadata Read; Actions, Contents, Issues, Pull requests Read and write |
| `HARNESS_SI_COPILOT_TOKEN` | Secret | Environment `harness-self-improve` only | Provider `copilot` outside an organisation | self-improve AI jobs | Fine-grained token with Copilot Requests |
| `HARNESS_SI_ANTHROPIC_API_KEY` | Secret | Environment `harness-self-improve` only | Provider `claude` with a key | self-improve AI jobs | An Anthropic API key from a workspace with a spend limit |
| `HARNESS_SI_CLAUDE_OAUTH_TOKEN` | Secret | Environment `harness-self-improve` only | Provider `claude-subscription` | self-improve AI jobs | A token from `claude setup-token`: one person's Claude plan, one year |
| `HARNESS_SI_VARS_TOKEN` | Secret | Environment `harness-self-improve` only | Optional | self-improve switch step and writer steps | Fine-grained, the repo only: Variables Read. The jobs read the switch now, so switching off stops a run in progress |
| `HARNESS_DRILL_REPOS` | Variable | Harness repo | For the scheduled drills | drills | Disposable test repos, space separated (5.9) |
| `HARNESS_DRILL_TOKEN` | Secret | Environment `harness-drills`, harness repo | For the scheduled drills | drills | Fine-grained, test repos only: Contents, Pull requests, Workflows Read and write; Actions, Metadata Read |
| `GITHUB_TOKEN` | Automatic | Job | Always | all | Set by GitHub; read-only per job |

Azure deployment settings (not GitHub settings): the answers in `harness/azure/setup.env`
(from `setup.env.example`, generated from `harness/azure/setup-questions.json`), and the team's own
tuning of the starter rules in `harness/azure/estate/alerts.parameters.json` (from the example).
Both are gitignored, as are the parameter files setup writes and the drift reports. The Teams webhook
URL for Azure is read from `TEAMS_WEBHOOK_URL` in your shell or asked for hidden, or by hand put in a
temporary parameters file that only you can read and that is deleted after the deploy (2.4). It is
never on the command line and never saved in `setup.env`.
