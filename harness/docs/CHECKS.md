# Security harness: checks reference

Every check the harness runs, from `harness/config/checks.yml`. The plain title and what it protects
against come first; the tool and the check id (used in settings, suppressions and alert queries)
are in small text. Do not edit the tables here: change `checks.yml` and run
`python -m harnesslib.checktable` (a unit test fails when they disagree).

## Summary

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

## Each check

<!-- generated:check-reference from harness/config/checks.yml by `python -m harnesslib.checktable`; do not edit by hand -->
### Secrets in code

<sub>Gitleaks, `PR-04`, Secrets</sub>

**Protects against:** Passwords, keys and tokens committed to the repository.

- **When:** Pull requests
- **Detail:** Gitleaks (commit range and tree)
- **Owner:** [Security owner]; response card [`secret-found`](USING.md#5-response-cards)
- **Job:** Secrets and private keys in code
- **Gate mode:** light and full (one of the quick checks)

### Private key files

<sub>Harness file check, `PR-04-KEYS`, Secrets</sub>

**Protects against:** Certificate and private key files (.pfx, .p12, .key and similar) committed to the repository.

- **When:** Pull requests
- **Detail:** Key container files in the tree
- **Owner:** [Security owner]; response card [`secret-found`](USING.md#5-response-cards)
- **Job:** Secrets and private keys in code
- **Gate mode:** light and full (one of the quick checks)

### Vulnerable packages (High, Critical)

<sub>NuGet Audit, `PR-01`, Dependencies</sub>

**Protects against:** Shipping a NuGet package with a known High or Critical vulnerability.

- **When:** Pull requests
- **Detail:** NuGet Audit (High, Critical)
- **Owner:** [Dev lead]; response card [`vulnerable-dependency`](USING.md#5-response-cards)
- **Job:** Build, vulnerable packages and unit tests
- **Gate mode:** full gate only

### Vulnerable packages (Moderate)

<sub>NuGet Audit, `PR-01-MED`, Dependencies</sub>

**Protects against:** Shipping a NuGet package with a known Moderate vulnerability.

- **When:** Pull requests
- **Detail:** NuGet Audit (Moderate)
- **Owner:** [Dev lead]; response card [`vulnerable-dependency`](USING.md#5-response-cards)
- **Job:** Build, vulnerable packages and unit tests
- **Gate mode:** full gate only

### New dependencies review

<sub>GitHub dependency review, `PR-03`, Dependencies</sub>

**Protects against:** A pull request adding a dependency with a known vulnerability.

- **When:** Pull requests (needs GitHub Code Security)
- **Detail:** Dependency review
- **Owner:** [Dev lead]; response card [`vulnerable-dependency`](USING.md#5-response-cards)
- **Job:** New dependencies review (needs GitHub Code Security)
- **Gate mode:** full gate only

### Vulnerable npm packages

<sub>npm audit, `PR-01-JS`, Dependencies</sub>

**Protects against:** Shipping an npm or yarn package with a known High or Critical vulnerability.

- **When:** Pull requests (optional)
- **Detail:** npm and yarn package audit (High, Critical in runtime packages)
- **Owner:** [Dev lead]; response card [`vulnerable-dependency`](USING.md#5-response-cards)
- **Job:** npm and yarn audit (PR-01-JS)
- **Gate mode:** full gate only
- **Turn it on:** Commit the lock file next to package.json (package-lock.json or yarn.lock); the audit reads the lock file

### Package licences

<sub>SBOM licence scan, `PR-11`, Dependencies</sub>

**Protects against:** Shipping a package whose licence is denied, copyleft or unknown.

- **When:** Pull requests (optional)
- **Detail:** Licences of NuGet and npm packages (from the build's SBOM)
- **Owner:** [Dev lead]; response card [`vulnerable-dependency`](USING.md#5-response-cards)
- **Job:** Build, vulnerable packages and unit tests
- **Gate mode:** full gate only
- **Turn it on:** Nothing to switch on: it runs once the app restores NuGet or npm packages (a repo with none has no licence to check)

### Known exploited vulnerabilities

<sub>CISA KEV, `EST-01`, Dependencies</sub>

**Protects against:** Running software with a vulnerability attackers are exploiting now (CISA KEV).

- **When:** Nightly
- **Detail:** KEV full sweep
- **Owner:** [Security owner]; response card [`advisory-match`](USING.md#5-response-cards)
- **Pages** the on-call person when it fails

### .NET runtime and SDK version

<sub>.NET release feed, `EST-02`, Dependencies</sub>

**Protects against:** Running or building on a .NET version that no longer gets security fixes.

- **When:** Nightly
- **Detail:** .NET runtime and SDK currency
- **Owner:** [Dev lead]; response card [`runtime-behind`](USING.md#5-response-cards)

### Vulnerable packages on main

<sub>NuGet Audit, `EST-06`, Dependencies</sub>

**Protects against:** New advisories for packages already merged to main.

- **When:** Nightly
- **Detail:** Default-branch dependency rescan
- **Owner:** [Dev lead]; response card [`vulnerable-dependency`](USING.md#5-response-cards)

### Open GitHub security alerts

<sub>GitHub security alerts, `EST-07`, Dependencies</sub>

**Protects against:** Dependabot, secret scanning and code scanning alerts left open past their due date.

- **When:** Nightly
- **Detail:** GitHub security alerts summary
- **Owner:** [Security owner]; response card [`vulnerable-dependency`](USING.md#5-response-cards)

### New advisories for our stack

<sub>Advisory feeds, `repo-watch`, Dependencies</sub>

**Protects against:** A new advisory for software we run going unnoticed for days.

- **When:** Every 4 hours (optional)
- **Detail:** Advisory watch (outside-world feeds)
- **Owner:** [Security owner]; response card [`advisory-match`](USING.md#5-response-cards)
- **Turn it on:** List the repo's own components (scope: repo, the default) in its stack-manifest.yml; a manifest of only shared services (scope: estate) is watched by the harness repo's estate watch

### Known exploited vulnerabilities (shared services)

<sub>CISA KEV, `EST-01-ESTATE`, Dependencies</sub>

**Protects against:** A shared cloud or network service (Entra ID, FortiGate, App Service) with a vulnerability attackers are exploiting now.

- **When:** Nightly, harness repo
- **Detail:** KEV full sweep of the estate components
- **Owner:** [Security owner]; response card [`advisory-match`](USING.md#5-response-cards)
- **Pages** the on-call person when it fails

### New advisories for our shared services

<sub>Advisory feeds, `estate-watch`, Dependencies</sub>

**Protects against:** A new advisory for a shared cloud or network service going unnoticed for days.

- **When:** Every 4 hours, harness repo (optional)
- **Detail:** Estate advisory watch (outside-world feeds, shared services)
- **Owner:** [Security owner]; response card [`advisory-match`](USING.md#5-response-cards)
- **Turn it on:** List the shared services (scope: estate) in the harness repo's .harness/stack-manifest.yml; EST-01-ESTATE reports an empty list every night

### Build and .NET security analysers

<sub>.NET analysers, `PR-01-CA`, Code</sub>

**Protects against:** Code that does not build, and unsafe code the .NET security analysers find.

- **When:** Pull requests
- **Detail:** Build and .NET security analysers
- **Owner:** [Dev lead]; response card [`code-finding`](USING.md#5-response-cards)
- **Job:** Build, vulnerable packages and unit tests
- **Gate mode:** full gate only

### Code security scan (community rules)

<sub>Semgrep, `PR-02`, Code</sub>

**Protects against:** Injection, unsafe APIs and hard-coded secrets in C# code.

- **When:** Pull requests
- **Detail:** Semgrep CE (p/csharp, p/secrets, custom)
- **Owner:** [Security owner]; response card [`code-finding`](USING.md#5-response-cards)
- **Job:** Code security scan (injection, unsafe patterns)
- **Gate mode:** light and full (one of the quick checks)

### Code security scan (harness rules)

<sub>Semgrep, `PR-02-HX`, Code</sub>

**Protects against:** High-confidence unsafe patterns such as raw SQL built from strings in EF Core.

- **When:** Pull requests
- **Detail:** Harness Semgrep rules (high confidence, e.g. EF Core raw SQL)
- **Owner:** [Security owner]; response card [`code-finding`](USING.md#5-response-cards)
- **Job:** Code security scan (injection, unsafe patterns)
- **Gate mode:** light and full (one of the quick checks)

### ABP framework rules

<sub>Semgrep, `PR-05`, Code</sub>

**Protects against:** ABP application services that anyone can call without an authorization check.

- **When:** Pull requests
- **Detail:** ABP guard rules
- **Owner:** [Security owner]; response card [`code-finding`](USING.md#5-response-cards)
- **Job:** Code security scan (injection, unsafe patterns)
- **Gate mode:** light and full (one of the quick checks)

### Shell script problems

<sub>ShellCheck, `HX-SHELLCHECK`, Code</sub>

**Protects against:** Unquoted variables, unsafe expansions and other shell bugs in the harness's own scripts.

- **When:** Pull requests (harness repo only)
- **Detail:** ShellCheck on the harness's own shell scripts (new findings block)
- **Owner:** [Dev lead]; response card [`gate-drift`](USING.md#5-response-cards)
- **Job:** Harness self-test (this repo only)
- **Gate mode:** full gate only

### Unit tests

<sub>xUnit, `PR-06`, Tests</sub>

**Protects against:** Merging code that breaks the unit tests.

- **When:** Pull requests (optional)
- **Detail:** xUnit unit tests (all test projects except the security tests)
- **Owner:** [Dev lead]; response card [`test-failure`](USING.md#5-response-cards)
- **Job:** Build, vulnerable packages and unit tests
- **Gate mode:** full gate only
- **Turn it on:** Add a unit test project to the solution (one whose name does not match app.yml security_test_projects). Set require_unit_tests: true in app.yml to fail instead

### Security tests

<sub>xUnit, `PR-06-SEC`, Tests</sub>

**Protects against:** Endpoints open without login, data leaking between tenants, template secrets in config and unsafe production settings.

- **When:** Pull requests
- **Detail:** Security tests (the examples and yours)
- **Owner:** [Security owner]; response card [`test-failure`](USING.md#5-response-cards)
- **Job:** Security tests (access, tenants, secrets)
- **Gate mode:** full gate only

### The app starts

<sub>Startup smoke test, `PR-10`, Tests</sub>

**Protects against:** A dependency update or agent change that builds and passes the tests but stops the app from starting.

- **When:** Pull requests (optional)
- **Detail:** App starts (startup smoke test)
- **Owner:** [Dev lead]; response card [`test-failure`](USING.md#5-response-cards)
- **Job:** App starts (PR-10)
- **Gate mode:** full gate only
- **Turn it on:** List the host projects under startup_smoke.hosts in app.yml and add the StartupSmokeTests project from the harness template

### The app starts (nightly)

<sub>Startup smoke test, `EST-10`, Tests</sub>

**Protects against:** A merged change that stops the app from starting, found the same night.

- **When:** Nightly (optional)
- **Detail:** App starts on the default branch (nightly startup smoke test)
- **Owner:** [Dev lead]; response card [`test-failure`](USING.md#5-response-cards)
- **Turn it on:** List the host projects under startup_smoke.hosts in app.yml and add the StartupSmokeTests project from the harness template

### Flaky tests

<sub>Test result history, `HX-FLAKY`, Tests</sub>

**Protects against:** Tests that pass and fail on the same code, and quarantined tests left quarantined past their date.

- **When:** Nightly (optional)
- **Detail:** Flaky tests and expired quarantine
- **Owner:** [Dev lead]; response card [`test-failure`](USING.md#5-response-cards)
- **Turn it on:** Add a unit test project; the nightly keeps its test results per run and reads them

### Azure infrastructure settings

<sub>Checkov, `PR-07`, Infrastructure</sub>

**Protects against:** Insecure Azure settings in the Bicep files, such as open network access or missing encryption.

- **When:** Pull requests (optional)
- **Detail:** Checkov and Bicep checks on infra/
- **Owner:** [Dev lead]; response card [`iac-finding`](USING.md#5-response-cards)
- **Job:** Azure infrastructure settings
- **Gate mode:** full gate only
- **Turn it on:** Set infra_dir in app.yml to the folder holding the Bicep files (only a repo with no .bicep file may set infra_dir: none)

### Basic-auth publishing on web apps

<sub>Bicep guard, `PR-07-BASICAUTH`, Infrastructure</sub>

**Protects against:** Web apps that accept deployments with a username and password.

- **When:** Pull requests (optional)
- **Detail:** Basic-auth publishing disabled on web apps (infra/)
- **Owner:** [Dev lead]; response card [`iac-finding`](USING.md#5-response-cards)
- **Job:** Azure infrastructure settings
- **Gate mode:** full gate only
- **Turn it on:** Set infra_dir in app.yml to the folder holding the Bicep files (only a repo with no .bicep file may set infra_dir: none)

### Container files

<sub>Checkov and compose rules, `PR-07-DOCKER`, Infrastructure</sub>

**Protects against:** Containers that run as root, privileged or with the host's Docker socket, and images that can change under the same name.

- **When:** Pull requests (optional)
- **Detail:** Dockerfiles and compose files
- **Owner:** [Dev lead]; response card [`iac-finding`](USING.md#5-response-cards)
- **Job:** Azure infrastructure settings
- **Gate mode:** full gate only
- **Turn it on:** Runs when the repo holds a Dockerfile or a docker-compose or compose file (the harness tree is not scanned in the harness repo)

### Firewall configuration changes

<sub>FortiGate config diff, `EST-04`, Infrastructure</sub>

**Protects against:** Unreviewed changes to the FortiGate configuration.

- **When:** Nightly, harness repo (Azure) (optional)
- **Detail:** FortiGate configuration diff
- **Owner:** [Network owner]; response card [`fortigate-change`](USING.md#5-response-cards)
- **Turn it on:** In the harness repo: set fortigate_diff.enabled: true in .harness/estate.yml with storage_account, container and prefix, and give the estate reader identity (setup.sh core-reader) Storage Blob Data Reader on that container

### Deployed app runtime and package

<sub>Azure App Service, `EST-05`, Infrastructure</sub>

**Protects against:** A deployed app that differs from what the pipeline built.

- **When:** Nightly, harness repo (Azure) (optional)
- **Detail:** Deployed runtime and package hash
- **Owner:** [Dev lead]; response card [`unknown-deployment`](USING.md#5-response-cards)
- **Turn it on:** In the harness repo: set deployed_runtime.enabled: true in .harness/estate.yml and list the apps, each with the product repo it comes from (repo: owner/name); the estate reader identity (setup.sh core-reader) needs Reader on each app's resource group

### Sign-in and Azure activity logs arriving

<sub>Azure Monitor diagnostic settings, `EST-08`, Infrastructure</sub>

**Protects against:** The Entra and Azure activity alerts going quiet because a log export was deleted, redirected or stopped.

- **When:** Nightly, harness repo (Azure) (optional)
- **Detail:** Entra and Activity Log exports in place (diagnostic settings, workspace, rows arriving)
- **Owner:** [Security owner]; response card [`log-export-missing`](USING.md#5-response-cards)
- **Turn it on:** Not configured only while the estate reader cannot read the Entra diagnostic settings: a Global Administrator elevates access once and grants it Reader at /providers/Microsoft.aadiam. Every other gap is a FAIL or an ERROR

### .NET SDK version

<sub>global.json check, `PR-09`, Pipeline and exceptions</sub>

**Protects against:** Building with a .NET SDK that no longer gets security fixes.

- **When:** Pull requests
- **Detail:** .NET SDK currency (global.json)
- **Owner:** [Dev lead]; response card [`runtime-behind`](USING.md#5-response-cards)
- **Job:** Pipeline safety and .NET version
- **Gate mode:** light and full (one of the quick checks)

### Security gate wiring

<sub>Workflow check, `WF-01`, Pipeline and exceptions</sub>

**Protects against:** A workflow change that weakens or skips the security gate.

- **When:** Pull requests
- **Detail:** Workflow gate integrity (verdict job, harness source and pin, no secrets on pull requests)
- **Owner:** [Dev lead]; response card [`gate-drift`](USING.md#5-response-cards)
- **Job:** Pipeline safety and .NET version
- **Gate mode:** light and full (one of the quick checks)

### Workflow hygiene

<sub>Workflow check, `WF-02`, Pipeline and exceptions</sub>

**Protects against:** Unpinned actions, broad token permissions and other risky workflow settings.

- **When:** Pull requests
- **Detail:** Workflow hygiene (pinned actions, permissions, timeouts, checkout credentials, dependabot.yml)
- **Owner:** [Dev lead]; response card [`gate-drift`](USING.md#5-response-cards)
- **Job:** Pipeline safety and .NET version
- **Gate mode:** light and full (one of the quick checks)

### Switched-off or ignored scanners

<sub>Suppression audit, `HX-SUPPRESS`, Pipeline and exceptions</sub>

**Protects against:** Scanner ignore files and NuGet Audit settings that hide findings.

- **When:** Pull requests
- **Detail:** Suppression audit (scanner ignore files, NuGet Audit switched off)
- **Owner:** [Security owner]; response card [`gate-drift`](USING.md#5-response-cards)
- **Job:** Pipeline safety and .NET version
- **Gate mode:** light and full (one of the quick checks)

### Agent pull requests cannot weaken the gate

<sub>Harness agent guard, `HX-BOTPR`, Pipeline and exceptions</sub>

**Protects against:** A bot or AI agent pull request that edits workflows or settings, or weakens a check, to get its change through.

- **When:** Pull requests
- **Detail:** Agent pull request guard (protected paths, category scope, go-ahead, weakened checks)
- **Owner:** [Security owner]; response card [`gate-drift`](USING.md#5-response-cards)
- **Job:** Pipeline safety and .NET version
- **Gate mode:** light and full (one of the quick checks)

### Repository settings

<sub>repo-baseline, `GH-BASELINE`, Pipeline and exceptions</sub>

**Protects against:** Branch rules, required checks and security settings drifting from the baseline.

- **When:** Nightly
- **Detail:** Repo settings baseline (repo-baseline verify)
- **Owner:** [Security owner]; response card [`gate-drift`](USING.md#5-response-cards)

### Who can access the repos

<sub>GitHub access inventory, `GH-ACCESS`, Pipeline and exceptions</sub>

**Protects against:** A new admin, deploy key, webhook, app or self-hosted runner going unnoticed.

- **When:** Nightly
- **Detail:** Access drift (collaborators, deploy keys, webhooks, apps, runners)
- **Owner:** [Security owner]; response card [`access-change`](USING.md#5-response-cards)

### Merges went through the real security gate

<sub>GitHub Actions runs, `GH-GATEPROOF`, Pipeline and exceptions</sub>

**Protects against:** A merge let through by a fake Final verdict check, [skip ci], or a cancelled or deleted gate run.

- **When:** Nightly
- **Detail:** Every merge and main commit had a real gate run (Actions runs, not the check list)
- **Owner:** [Security owner]; response card [`gate-drift`](USING.md#5-response-cards)

### Code and files no check covers

<sub>Coverage inventory, `HX-COVERAGE`, Pipeline and exceptions</sub>

**Protects against:** A new language, package ecosystem, infrastructure or pipeline file type arriving with no check that looks at it.

- **When:** Nightly
- **Detail:** Coverage drift (what the repo holds against what the gates cover)
- **Owner:** [Dev lead]; response card [`gate-drift`](USING.md#5-response-cards)

### Who can access the organisation

<sub>GitHub organisation inventory, `GH-ORG`, Pipeline and exceptions</sub>

**Protects against:** A new organisation owner, a wider base permission, two-factor switched off or a new organisation-wide app going unnoticed.

- **When:** Nightly, harness repo (optional)
- **Detail:** Organisation access (members and owners, base permission, two-factor, organisation apps)
- **Owner:** [Security owner]; response card [`access-change`](USING.md#5-response-cards)
- **Turn it on:** Runs when the harness repo belongs to an organisation and ESTATE_GITHUB_TOKEN has organisation Members: read and Administration: read; a personal account has no organisation

### Harness self-test

<sub>pytest, `HX-SELFTEST`, Pipeline and exceptions</sub>

**Protects against:** A harness change that breaks the harness's own tests.

- **When:** Pull requests (harness repo only)
- **Detail:** Harness self-test (the harness's own test suites)
- **Owner:** [Dev lead]; response card [`gate-drift`](USING.md#5-response-cards)
- **Job:** Harness self-test (this repo only)
- **Gate mode:** full gate only

### Workflow file errors

<sub>actionlint, `HX-ACTIONLINT`, Pipeline and exceptions</sub>

**Protects against:** Broken workflow and caller template files in the harness.

- **When:** Pull requests (harness repo only)
- **Detail:** actionlint on the workflows and the caller templates
- **Owner:** [Dev lead]; response card [`gate-drift`](USING.md#5-response-cards)
- **Job:** Harness self-test (this repo only)
- **Gate mode:** full gate only

### Advisory watch is running

<sub>Heartbeat, `AW-HEARTBEAT`, Pipeline and exceptions</sub>

**Protects against:** New advisories going unnoticed because the advisory watch stopped.

- **When:** Nightly
- **Detail:** Advisory watch ran in the last 10 hours
- **Owner:** [Dev lead]; response card [`watch-missed`](USING.md#5-response-cards)

### Tool versions and updates

<sub>Versions check, `HX-VERSIONS`, Pipeline and exceptions</sub>

**Protects against:** Scanners and actions falling behind, and dependency updates not running.

- **When:** Nightly
- **Detail:** Versions and updates (harness/versions.yml, Dependabot jobs)
- **Owner:** [Dev lead]; response card [`versions-behind`](USING.md#5-response-cards)

### Self-improvement is safe and healthy

<sub>Self-improvement controller, `HX-SELFIMPROVE`, Pipeline and exceptions</sub>

**Protects against:** Agent activity while switched off, a go-ahead from someone not allowed, a merge by a harness identity, or a cap reached unnoticed.

- **When:** Nightly (optional)
- **Detail:** Self-improvement health (misuse, activity while off, stale agent instructions)
- **Owner:** [Security owner]; response card [`gate-drift`](USING.md#5-response-cards)
- **Turn it on:** Switch self-improvement on (repo variable HARNESS_SELF_IMPROVE = on, enabled: true in .harness/self-improve.yml); while off the nightly still fails on any harness activity

### Shared services all watched

<sub>Stack manifests, `EST-09`, Pipeline and exceptions</sub>

**Protects against:** A shared service a product repo depends on that no advisory watch covers.

- **When:** Nightly, harness repo
- **Detail:** Estate manifest coverage (every estate component a product repo lists is watched here)
- **Owner:** [Security owner]; response card [`manifest-gap`](USING.md#5-response-cards)

### Harness releases are genuine

<sub>releasecheck verify, `HX-RELEASE`, Pipeline and exceptions</sub>

**Protects against:** A harness release tag that points at an unreviewed commit or an image the release workflow did not build.

- **When:** Nightly, harness repo
- **Detail:** Every harness release tag is a reviewed main commit and an attested image
- **Owner:** [Dev lead]; response card [`gate-drift`](USING.md#5-response-cards)

### Estate advisory watch is running

<sub>Heartbeat, `AW-HEARTBEAT-ESTATE`, Pipeline and exceptions</sub>

**Protects against:** New advisories for the shared services going unnoticed because the estate watch stopped.

- **When:** Nightly, harness repo
- **Detail:** Estate advisory watch ran in the last 10 hours
- **Owner:** [Security owner]; response card [`watch-missed`](USING.md#5-response-cards)
<!-- end generated:check-reference -->

## Integrity checks (Group 2)

The Integrity add-on (4.0.0-beta.5) runs these after the gate and reports them in the second required
check, "Integrity verdict (base checked)". They are not in `checks.yml`, so they are not in the generated tables above.
They run from the base branch's code; their list, mode and who they bind are in
`harness/config/integrity.yml`. What each one looks at, and how a person accepts a change:
[INTEGRITY.md](INTEGRITY.md).

| Check | Runs | Binds | What it asks |
| --- | --- | --- | --- |
| INT-UNICODE | every repo, every push | everyone | Does the change add hidden or invisible characters (blocks in code and agent-read files, warns elsewhere)? |
| INT-PHRASES | every repo, every push | agents block; a person gets a warning | Does added text, a new path, a commit message or the title or body address an AI? |
| INT-LOCKS | every repo, every push | agents | Does an agent's pull request change an agent-locked file? |
| INT-WORKFLOW | every repo, every push | everyone | Is the integrity wiring of the workflows intact (the verdict jobs, the reserved check names, the companion call)? |
| INT-SETTINGS | every repo, ready pull requests | agents block; a person gets a notice; Dependabot never changes settings | Are the harness settings, CODEOWNERS and `baseline.toml` no weaker than the base? |
| INT-BASETESTS | every repo, ready pull requests | agents | Is every base test still there, discoverable and not skipped (read from the source, never run)? |
| INT-SENTINEL | harness repo, ready pull requests | all | Do the base branch's quick plant suites, and the pinned scanners over a fixed corpus, find everything with the pull request's harness that they find with the base's? Runs with no network and no secrets; docs-only pull requests skip it; the label `harness-integrity-loosen` accepts an intentional loosening. |

In the harness repo the Integrity lock ("Integrity files unchanged (base checked)") also runs, on its
own, from the default branch's code (`pull_request_target`): it fails on a change to an integrity file
until a person accepts it.

## Reasons added in 3.4.0 (planned as 3.3.1)

The tables above are generated. These are the reasons (the `reason` of a result, shown in the
detail and used in `fix-hints.yml`) that 3.4.0 added or changed (3.3.1 was never released; its fixes are in 3.4.0). A fix hint for each is in
`harness/config/fix-hints.yml`.

| Check | Reason | Status | Meaning |
| --- | --- | --- | --- |
| PR-01 | `project_outside_solution` | backlog finding | A project (`.csproj`, `.vbproj`, `.fsproj`) outside the solution and its `ProjectReference` closure, so restore, NuGet Audit, the analysers and the tests never see it. Warns until PR-01's `backlog_blocks_from`, then blocks. List deliberate ones under `projects_not_built` in `app.yml` (read from the base commit) |
| PR-01 | `nuget_audit_no_vulnerability_source` | ERROR | A NuGet.Config whose audit sources leave out nuget.org, or whose package sources are cleared to feeds without nuget.org and have no audit source. HX-SUPPRESS fails with it. Never a pass |
| PR-07 | `bicep_outside_infra_dir` | backlog finding | A `.bicep` file outside `infra_dir`. PR-07-BASICAUTH reads those files too. Warns until PR-07's `backlog_blocks_from`, then blocks |
| PR-07 | harness templates (detail) | FAIL, decided WARN until 2027-02-20 (4.0.0-beta.6) | Harness repo only: PR-07 also reads Checkov on the harness's own Bicep (`harness/azure` and the PR-07-BASICAUTH snippet), which `infra_dir` (the fixture app) does not hold. Until 2027-02-20 a finding, or a file Checkov cannot parse (`checkov_parse_error`: newer Bicep syntax), in a file the pull request does not change counts in `WINDOW_FINDINGS` and warns (reason `harness_template_window` when nothing else fails), and the gate lists the date under "Blocks soon"; a finding or a parse error in a file the pull request adds or changes is new and blocks. From the date every one counts as new. A PR-07 suppression can cover a Checkov finding; a parse error has none (fix the file, or update Checkov) |
| PR-07 | `harness_iac_report_unreadable` | ERROR (4.0.0-beta.6) | Harness repo only: a Checkov report of the harness's own Bicep is missing, unreadable or of a shape the harness does not know, or the `harness/azure` run read nothing. Never a pass |
| PR-06-SEC | `security_test_removed` | FAIL | A security test (`Class.Method`) or a security test project that the base commit has and the pull request does not, or one still in the source that did not run ("in the source but did not run"). Blocks unless an approved, dated PR-06-SEC suppression allows it |
| PR-06 | `tests_fewer` | FAIL (4.0.0-beta.5) | On an agent's pull request (author a bot other than Dependabot, a `HARNESS_AGENT_LOGINS` login, or a `harness-si/` or `copilot/` branch): a unit test (`Class.Method`) the base commit has that is gone from the source, or still in the source and did not run (a class made abstract or internal, a test under `#if`, a test attribute rebound by an alias). The same rule as PR-06-SEC's, for unit tests. A person's unit test may still come and go |
| PR-06 | `unit_test_project_removed` | FAIL | A unit test project that the base commit has and the pull request does not. It no longer switches PR-06 to not configured. The reason is `unit_test_project_removed` also when the removal leaves no unit test project and `require_unit_tests` is set |
| HX-SELFTEST | `tests_not_run` | FAIL (4.0.0) | On a pull request in the harness repo: a test that the base commit collects (its own code, checked out as a worktree, collected before the pull request's tests run), whose function the pull request still defines in the same file (read from the head commit, not the work tree), did not run. A test file that makes itself a pytest plugin and drops the other tests is caught this way. A test the pull request deletes or renames is not this finding |
| HX-SELFTEST | `added_tests_missing` | ERROR (4.0.0) | On a pull request in the harness repo: the pull request adds test files, which never run in the selftest job (a test can change its own run, the other test files or the record step), and the results of the job that runs them (selftest-added) are missing, or the list of added files could not be made. Never a pass |
| HX-SELFTEST | `added_results_mismatch` | ERROR (4.0.0) | The results of the added test files name a test that is not in an added file: they cannot stand in for the base commit's tests. Never a pass |
| HX-SELFTEST | `base_tests_unreadable` | ERROR (4.0.0) | The base commit's tests could not be collected (or the collection lists none), so there is nothing to compare with. Never a pass |
| WF-02 | `wf-expression-injection` | FAIL (4.0.0) | A `run:` script, or the `script:` of `actions/github-script`, expands with `${{ }}` a value an outside person sets: the pull request title, body, head branch or label, `github.head_ref`, an issue, comment, review or discussion text, a commit message or author, a `workflow_run` branch or commit message, a label, milestone or release text, or an object holding them (`toJSON(github.event)`). An `env.NAME` whose value holds one counts too, also through other env entries. A comparison whose value is only true or false is not reported. Not followed: `inputs.*` (chosen by the caller or the person who starts the run) and step or job outputs. GitHub pastes the value into the script before the shell runs it (expression injection). Fix: pass it through `env:` and read `"$NAME"`. Workflow hygiene: new findings always block; a dated baseline makes existing ones backlog |
| WF-01 | `wf-settings-dir` | FAIL | A gate caller passes a `settings-dir` other than the base commit's callers. Locked: it blocks |
| WF-01 | `wf-harness-downgrade` | FAIL (4.0.0-beta.5) | A harness pin older, in release order, than the base commit's pin of the same harness workflow (matched by the workflow it calls, not the caller's file name), or a version comment that is no release. The gate of a pull request runs from the pull request's own caller, so this rule protects only from this release on; the pin check (`pin-check.yml`, on `pull_request_target`, so it runs from the default branch) refuses the same downgrade on the merge commit whatever release the head pins. An intentional rollback: a person's pull request with the label `harness-pin-rollback` whose latest commit someone else with write access approved. Locked: it blocks |
| WF-01 | `wf-pin-check-caller` | FAIL (4.0.0-beta.5) | The pin check caller runs on anything but `pull_request_target` alone (types opened, synchronize, reopened, labeled, unlabeled at least), has a job that is not the one pinned call of `pin-check.yml`, an `if:` or another job name; or another job has a name that could report "Harness pin check / Pin not older than the base". The pin check also refuses removing the caller, unless the rollback is intentional. Locked: it blocks |
| WF-01 | `wf-reserved-name` | FAIL (4.0.0-beta.5) | A job outside the canonical ones has a reserved check name (the three verdicts, the pin check's, and the names an add-on registers in `config/workflow-rules.d`), or a name expression that could render as one. Locked: it blocks |
| WF-01 | `wf-companion-caller` | FAIL (4.0.0-beta.5) | A product gate caller holds the jobs of an add-on's caller part (registered in `config/companion-calls.d`) in another shape than the part, or calls the companion workflow at another pin than the gate. From the companion's first release on the pin check also requires the part (`companion_called`). Nothing to check without an add-on. Locked: it blocks |
| WF-01 | `wf-registry` | FAIL (4.0.0-beta.5) | A harness fragment in `config/workflow-rules.d` or `config/companion-calls.d` cannot be read, has an unknown key or repeats an id: fail closed. Locked: it blocks |
| WF-01 | `skip_ci_marker` | FAIL | The pull request title, body or a commit message holds a GitHub skip-CI marker (`[skip ci]`, `[ci skip]`, `[no ci]`, `[skip actions]`, `[actions skip]`, a `skip-checks: true` trailer; any case or spacing). GitHub would run no workflows on the merge commit. Locked: it blocks. The finding's rule is `wf-skip-ci-marker` |
| EST-07 | held alerts (detail) | PASS or FAIL (4.0.0-beta.4) | Harness repo only: an open code scanning alert of a job a self-improvement task added (`harness/config/agent-added.yml` `scans`) is held until the entry's date and listed as "held until <date>" instead of failing; from 14 days before, the detail says how many start to count then. From the date the normal deadlines apply, as for every other scan |
| PR-02, PR-02-HX, PR-05, PR-07 | `rule_window` | FAIL, decided WARN (4.0.0-beta.7; `agent_rule_window` in 4.0.0-beta.4 to beta.6) | Only findings of a graduated rule (`harness/config/rules.d/<ID>.yml`), in code the pull request does not change, before the rule's `warn_until`: the result carries `WINDOW_FINDINGS` and the report says "(new rule, blocks from <date>)". Warns whatever the check's mode, even in a locked check. A new finding still blocks; from the date the findings count like the check's others |
| EST-07 | `alert_dismissed_without_suppression` | FAIL | An alert dismissed (Dependabot, by a person or an auto-triage rule; code scanning) or a secret scanning alert resolved other than as revoked, in the last `closed_lookback_days` (default 30), with no live suppression. The detail names who closed it and the reason code. Not counted (4.0.0-beta.6): a `google_api_key` alert resolved as false positive or used in tests whose first location is `.githooks/gitleaks.toml` or the vendored `PR-04-gitleaks/default/gitleaks.toml` and whose value is one of the 16 upstream Gitleaks test values 4.0.0-beta.5 wrote there (matched by sha256); a notice names them |
| EST-02, PR-09 | `tfm_unresolved` | ERROR | A project whose target framework cannot be read, also after reading `Directory.Build.props` and other `.props` files. Never a pass on the SDK pin alone |
| EST-04 | `approved_change_invalid` | ERROR | No unapproved change, but an approved-change record breaks a rule (needs section, reason, owner, `approved_by` not the owner, `created`, and `expires` at most 365 days after `created`). A record that breaks a rule approves nothing |
| GH-GATEPROOF | `final_verdict_not_from_gate` | FAIL | A pull request merged in the last two days without a green "Final verdict" job in a real pr-gate run on its head: a fake check, a `[skip ci]` head, a cancelled or deleted gate run, a draft run only, or a merge past a red verdict |
| GH-GATEPROOF | `main_commit_without_gate_run` | FAIL | An update of the default branch (push, force push, merge) with no pr-gate push run: a `[skip ci]` merge message, or a force push |
| GH-GATEPROOF | `github_api_error` | ERROR | GitHub could not be read. Never a pass; a night that errors counts as late |

`kev_no_matches` (listed in 3.3.0) is gone: it could never be produced. "No KEV match at all" is
`kev_canary_missing` or `kev_canary_not_matched`.
