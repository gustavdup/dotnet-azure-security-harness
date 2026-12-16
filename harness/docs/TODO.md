# To do: things that can still be built

Work that is designed but not built. Nothing here needs a licence or someone else's access; that
is in [TO-CONFIGURE.md](TO-CONFIGURE.md). What still has to be proven live is in
[TO-TEST.md](TO-TEST.md). Gap analysis and ideas: [GAPS.md](GAPS.md); planned for the next
releases: [ROADMAP-3.3.md](ROADMAP-3.3.md) and [ROADMAP-3.4.md](ROADMAP-3.4.md); keeping the harness
effective over time: [SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md).

Updated for 3.2.0 (December 2026). Highest value first. **Status**: Open (not started), Partial
(some of it exists), Planned (in ROADMAP-3.3.md or ROADMAP-3.4.md).

## Open

| # | Item | Why it matters | Status | Depends on | Size |
|---|---|---|---|---|---|
| 1 | **Deploy workflow**: one protected deploy path, a single hashed zip promoted from dev to production, no credentials in the build output | Today the harness checks the code, not what is deployed. This proves production runs what was built and reviewed | Open | Nothing | L |
| 2 | **Deploy hook for EST-05**: the deploy writes the package hash tag and a deployment record | EST-05 (deployed runtime and package hash) is coded but off: nothing writes the hash it compares against. With it, a hand-edited or swapped production package is reported | Partial: the EST-05 logic exists | 1 | M |
| 3 | **SBOM per build** (CycloneDX), kept as a build artefact | Lets the nightly rescan what is actually deployed, so a new CVE in running software is caught | Open | 1 | S |
| 4 | **W-5 production-down paging**: wire the Application Insights availability test into `harness/azure/setup.sh` (`productionUrls`) and test it once | The availability test exists in the alert Bicep, but setup never deploys it, so nobody is paged when the site is down | Partial: Bicep exists | Azure | S |
| 5 | **Sign-in alert rules** (risky or unusual sign-in, VPN, impossible travel, password spray) | No sign-in rule exists yet; only audit-log rules (admin roles, app credentials) | Open | Entra ID P1 for SignInLogs (TO-CONFIGURE) | M |
| 6 | **GitHub 2FA and access drift check**: 2FA required for the organisation, collaborators, deploy keys, webhooks, apps and self-hosted runners, in `repo-baseline verify` and EST-07 | A new collaborator, deploy key or webhook is a way in that no check sees today | Open | Nothing | M |
| 7 | **Guard rules ABP-07, FN-01, FN-02** as Semgrep or Checkov custom rules (reporting to PR-02-HX or PR-07) | Planned in the brief, never built | Open | Nothing | M |
| 8 | **PR-01-JS: npm and yarn package gate** (`yarn npm audit`, block High and Critical in runtime packages, warn on build-only, same suppression model) | NuGet Audit covers .NET only. Low priority while the front end only installs browser libraries (MVC, no SPA); Dependabot alerts and security updates cover it meanwhile. Build it when an Angular, React or Blazor front end is added | Open (low priority) | Nothing | S |
| 9 | **PR-08 ZAP baseline** against a short-lived test copy of the app (SQL test container, mocked external integrations) | Finds missing security headers, cookie flags and similar runtime issues that code scanning cannot see | Open | Nothing | L |
| 10 | **Real-browser login smoke test** after a deploy | Proves login and authorisation work end to end | Open | 1, 9 | M |
| 11 | **ERROR instead of INFRA everywhere** (Azure rules first, then GitHub, then drop the old name) | One word for "could not run" across GitHub, Teams and the dashboard | Open | Nothing | M |
| 12 | **Per-check on/off switch** (`enabled` in `checks.yml`); never allowed for secrets, workflow hardening or the build | Lets a team switch off a check that does not fit, visibly | Open | Nothing | S |
| 13 | **Licence check** in dependency review (copyleft and denied licences) | Flags packages with licences the business cannot use | Open | Code Security | S |
| 14 | **Exception and backlog report**: suppressions and baselines expiring, gates about to flip, on a schedule | The nightly and the pull request comment warn 14 days ahead; a periodic list for the owners keeps dates from being forgotten | Partial: 14-day "blocks soon" warnings exist | Nothing | S |
| 15 | **Embedded mode**: copy the harness into a single repo once and maintain it there (callers use `./.github/workflows/...`), from the same files as the central repo, with a docs section "Which mode? One repo: embed. Several: central." and a test that the copied-in mode runs | Simpler for a team with one codebase: no releases, image or cross-repo access | Open (its dependency, the central repo, is met) | Nothing | S |
| 16 | **Richer security test examples**: low-privilege user, lockout, destination guard (tests refuse any non-test database), a pull request review checklist | The examples cover T01 to T04 only | Open | Nothing | M |
| 17 | **Advisory watch, layer 1** (a faster first pass for critical advisories on the stack) | Layer 2 runs every 4 hours | Open | Nothing | M |
| 18 | One folder per Azure alert rule (optional) | Easier to find and change one alert | Open | Nothing | S |
| 19 | **Gate as an organisation required workflow**: an organisation ruleset "Require workflows to pass" that runs the gate caller from a central repo at a pinned commit; test it live (fake "Final verdict" from another workflow, gate switched off in the pull request) and add it to repo-baseline for organisation repos | A job token can post a check or status named "Final verdict" that the ruleset counts (3.3.0 live test). WF-01 turns the real one red, but until it exists, or when a pull request switches its gate off, only code owner review of `/.github/` stops a merge. A required workflow cannot be edited or switched off by the pull request | Open | An organisation-owned repo | M |

Also open, from the ideas in GAPS.md section C: added-lines-only custom lint, EF Core migration
order lint, architecture tests per module, a permission matrix beyond T01 and T02, a
production-defect register with one regression test per defect. The coverage drift check and any
Copilot work are tracked in [SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md), not here.

## Planned for 3.3 and 3.4

See [ROADMAP-3.3.md](ROADMAP-3.3.md) (solid, no new features: leftovers removed, plain names,
the pull request comment with warnings and run history (3.3.1: the three dashboards, the nightly collectors and the 2FA and access drift check), a
fresh install with Azure on, team docs) and [ROADMAP-3.4.md](ROADMAP-3.4.md) (new features: 3.4 sign-in alert rules, an issue per finding, Teams; 3.5 guard rules, more
example tests, licence scan, a review checklist, the drill suite). The gate restructure is a
GAPS.md item, only if gate minutes stay high after 3.2.1.
Time-limited acceptance records are item 5 of [SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md).

## Done since the first list

| Item | Where |
|---|---|
| Full-history secret scan (was "weekly full scan", first part) | 3.2.0: the manual Full security scan (`.github/workflows/full-scan.yml`): every branch and tag, grouped by secret, with the whole-tree code checks. Run by hand, never scheduled |
| Local pre-commit secret hook | 3.2.0: `harness/templates/githooks/`, `harness/bin/install-hooks.sh` |
| Dependabot alert poll (new alerts within hours) | Partial in 3.2.0: EST-07 deadlines by severity, the KEV join and failed security updates, nightly. Dependabot security pull request rows in [ROADMAP-3.3.md](ROADMAP-3.3.md); an issue per finding in [ROADMAP-3.4.md](ROADMAP-3.4.md); a 4-hour collector is deferred ([GAPS.md](GAPS.md)) |
| Central harness repo (the dependency of embedded mode) | 3.0.0 |
| `.snk` key pairs, PR-02-HX as its own blocking check, code scanning rule in the ruleset, suppression caps for medium and low | 3.1.3 |
| Lists moved out of a temporary folder into the repo | This folder (GAPS.md section B, item 3) |
