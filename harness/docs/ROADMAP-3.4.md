# Roadmap: 3.4 and 3.5, new features

3.3 ([ROADMAP-3.3.md](ROADMAP-3.3.md)) makes the existing harness solid and adds nothing new. 3.4 and 3.5 are where new checks, tests and features land: 3.4 is about knowing when something is wrong (identity and alerting), 3.5 about catching more in code. Ongoing self-improvement work is in [SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md); open work and deferred ideas with no release yet are in [TODO.md](TODO.md).

## 3.4, know when something is wrong: identity and alerting

The GitHub 2FA and access drift check shipped in 3.3.0 ([ROADMAP-3.3.md](ROADMAP-3.3.md)). Order inside each release is by value. Each item gets a design and a test plan when it is picked up.

| # | Item | Why | Effort |
|---|---|---|---|
| 1 | **Sign-in alert rules** | Entra rules exist for admin and service principal changes only. Add sign-in from new country, password spray, impossible travel and repeated MFA failures, e-mail only by default. | M |
| 2 | **Issue per finding** | Nightly and watch findings that need a person (harness findings, not Dependabot alerts, which GitHub already tracks) open one GitHub issue each, deduplicated on `dedup_key`, closed when resolved, with due date and owner; sends a `finding_issue` row so the overdue rules cover findings. Also an issue when a harness security fix is waiting (HX-VERSIONS `security_fix_waiting`). Add the KEV page lifecycle deferred from 3.3.0 (TODO 17): a paging KEV match is never tracked, gets no Resolved row and takes no decision today, so the "Open page alerts" tile stays up for 90 days. 3.3.0 already cleans up the open state this builds on (per-channel delivery, status rows no longer stored as open alerts). | M |
| 3 | **Teams notifications and W-5** | The Teams code is fixed in 3.3.0 (retries, per-channel delivery, the host list); what is left is wiring the owner's webhook and deploying W-5 from `setup.sh` with the production URLs. Test: a first post that fails is retried and reaches the channel once. | S |
| 4 | **Anything 3.3 defers** | Listed with the reason in [TODO.md](TODO.md): "Deferred from 3.3", and the rows added for 3.3.0 (items 6, 8, 17, 20, 23 and 25 to 33). | n/a |

Tested with real Entra events and settings changes on the test repos, and alerts arriving in e-mail (and Teams once wired).

## 3.5, catch more in code: checks, tests and proof

| # | Item | Why | Effort |
|---|---|---|---|
| 1 | **Guard rules ABP-07, FN-01, FN-02** | Planned since 3.0, never built. Semgrep or Checkov custom rules reporting to PR-02-HX or PR-07. | M |
| 2 | **More example security tests** (only if needed) | Built only if the release tests or drills show a gap the current examples miss; otherwise the product team writes its own. Candidates: low-privilege user, account lockout, destination guard (tests refuse any non-test database), a database permission matrix beyond the login and tenant isolation examples. | M |
| 3 | **Licence scan** | Copyleft and unknown licences in NuGet and npm packages, warn first. | S |
| 4 | **Pull request template with a review checklist** | A short always-on checklist (authorization, tenant filter, input handling, secrets, logging) next to the gate. | S |
| 5 | **Drill suite (last)** | Proves the gate still blocks between releases. The release suite written for 3.3.0 (the scenario catalogue of planted failures and the live drills with planting, verdict reading and clean-up, draft against ready and a ruleset regression; TODO 6) is the base. What is left: run it monthly on a schedule, send one Azure row per scenario, alert on any scenario that is not blocked, a passing control for every check, scenarios for items 1 and 3 when they exist, and the small gaps (a date-flip drill, the auto-merge and full-scan steps, automated fire drills). | M |

Tested with planted pull requests on the test app.

## 4.0 (only if still wanted)

Id aliases or workflow file renames, and the rename of the Azure repo variables to `HARNESS_AZURE_CLIENT_ID`, `HARNESS_AZURE_TENANT_ID` and `HARNESS_AZURE_SUBSCRIPTION_ID` (3.3.0 instead stops setup when a repo already uses the `AZURE_*` names for its own deploys). 3.3 changes display names only. Renaming check ids or workflow files breaks installed `rollout.yml` / `suppressions.yml` keys, Azure row keys, alert queries and every caller at its next pin bump, so it needs aliases and a major version.
