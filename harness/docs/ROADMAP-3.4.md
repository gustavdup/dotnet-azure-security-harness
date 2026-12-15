# Roadmap: 3.4 and 3.5, new features

3.3 ([ROADMAP-3.3.md](ROADMAP-3.3.md)) makes the existing harness solid and adds nothing new. 3.4 and 3.5 are where new checks, tests and features land: 3.4 is about knowing when something is wrong (identity and alerting), 3.5 about catching more in code. Ongoing self-improvement work is in [SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md); deferred ideas with no release yet are in [GAPS.md](GAPS.md).

## 3.4, know when something is wrong: identity and alerting

Order inside each release is by value. Each item gets a design and a test plan when it is picked up.

| # | Item | Why | Effort |
|---|---|---|---|
| 1 | **GitHub 2FA and access drift check** | The brief lists MFA on the Git platform as P0 and it is still missing. Adds to repo-baseline verify and the nightly: two-factor required, outside collaborators, deploy keys, webhooks, installed apps, self-hosted runners; new entries since the last run are findings. | M |
| 2 | **Sign-in alert rules** | Entra rules exist for admin and service principal changes only. Add sign-in from new country, password spray, impossible travel and repeated MFA failures, e-mail only by default. | M |
| 3 | **Issue per finding** | Nightly and watch findings that need a person (harness findings, not Dependabot alerts, which GitHub already tracks) open one GitHub issue each, deduplicated on `dedup_key`, closed when resolved, with due date and owner; sends a `finding_issue` row so the overdue rules cover findings. Also an issue when a harness security fix is waiting (HX-VERSIONS `security_fix_waiting`). | M |
| 4 | **Teams notifications and W-5** | Built but never wired. Needs the owner's webhook and the production URLs. | S |
| 5 | **Anything 3.3 defers** | Listed with the reason in the 3.3 CHANGELOG. | n/a |

Tested with real Entra events, settings and access changes on the test repos, and alerts arriving in e-mail (and Teams once wired).

## 3.5, catch more in code: checks, tests and proof

| # | Item | Why | Effort |
|---|---|---|---|
| 1 | **Guard rules ABP-07, FN-01, FN-02** | Planned since 3.0, never built. Semgrep or Checkov custom rules reporting to PR-02-HX or PR-07. | M |
| 2 | **More example security tests** | Low-privilege user, account lockout, destination guard (tests refuse any non-test database), a database permission matrix beyond T01 and T02. Teams copy them into their own security test project. | M |
| 3 | **Licence scan** | Copyleft and unknown licences in NuGet and npm packages, warn first. | S |
| 4 | **Pull request template with a review checklist** | A short always-on checklist (authorization, tenant filter, input handling, secrets, logging) next to the gate. | S |
| 5 | **Drill suite (last)** | Proves the gate still blocks between releases. A designed scenario catalogue, not only the 21 hand-run drills: at least one planted failure per check (including items 1 to 3), a passing control per check, every known bypass class from the reproducers, GitHub-side regressions (ruleset or setting edited in the UI), and draft versus ready behaviour. Manual and monthly; opens short-lived pull requests, checks the right check blocks and merge is refused, cleans up, sends one Azure row per scenario, alerts on any scenario that is not blocked. Last, so the catalogue covers this release's new checks. | L |

Tested with planted pull requests on the test app.

## 4.0 (only if still wanted)

Id aliases or workflow file renames. 3.3 changes display names only. Renaming check ids or workflow files breaks installed `rollout.yml` / `suppressions.yml` keys, Azure row keys, alert queries and every caller at its next pin bump, so it needs aliases and a major version.
