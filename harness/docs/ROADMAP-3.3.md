# Roadmap: 3.3, solid

**Shipped as one release, v3.3.0** (see [CHANGELOG.md](../CHANGELOG.md)). The part first planned as 3.3.1 (the three dashboards, their collectors and the GitHub 2FA and access drift check, section at the end) ships in 3.3.0 too, together with the fixes from a full review of the harness. This page is kept as the plan of record.

3.3 finishes what 3.2 started, removes transitional code, makes the existing results easy to read, and proves the whole harness on a fresh install with Azure on. New features are in [ROADMAP-3.4.md](ROADMAP-3.4.md); ongoing self-improvement work in [SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md); open work and deferred ideas in [TODO.md](TODO.md).

3.2.1 (draft mode: draft pull requests run only the quick checks, the full gate runs when the pull request is ready for review) ships before 3.3. Starting point for 3.3: the test app pinned to 3.2.1 on GitHub, still sending Azure schema 1 rows to the test install's resource group. That install is upgraded once, at the release candidate commit before the 3.3.0 tag (owner decision of 16 December, replacing "after the tag"; see the last section); until then the 3.3 Azure checks run in the fresh-install resource group.

The numbers in brackets are the 3.2.0 scope items (design review, December 2026).

Every item is tested before release on real pull requests in the test app (harness pinned to the release candidate commit) and, where it sends or shows data, in Azure (the test install's resource group). Azure changes deploy before the release that sends the rows.

## A. Finish and remove leftovers

- **PR-02-HX step 2.** 3.2.0 keeps the dated Semgrep baseline for the harness's own rules when rollout.yml sets PR-02-HX to `block-new`. 3.3 drops it: PR-02-HX exceptions are fingerprint suppressions only.
- **Refuse forced rollout values.** 3.2.0 shows a forced mode as a note; 3.3 makes those values (a non-block default, warn on a locked check, a warn window past 90 days) configuration errors.
- **3.1.x shapes end.** The 3.1.x dependabot.yml group shape for app jobs, the `max_age_days_high` key in estate.yml and the WF-01 mode carried to WF-02 are accepted in 3.2.x only; 3.3 removes the code that reads them.
- **One alert routing file.** `alert-routes.yml` and `paging-rules.yml` overlap (3.2.0 aligned them). Merge into one file with one loader; the old file name is refused with a message that says what to move (no installs needed a transition).
- **Old GHCR package.** Remove the orphaned package left by the repository rename (documented in 3.2.0).
- **EST-04 and EST-05 stay.** Both are built and off by default. 3.3 documents exactly what the team configures (firewall exports for EST-04, the deployed runtime endpoint for EST-05) and how they test it, in [TO-CONFIGURE.md](TO-CONFIGURE.md) and [TO-TEST.md](TO-TEST.md). They cannot be tested without the team's environment.

**Test plan:** unit tests for each refused value and removed shape (a 3.1.x shape is a configuration error with a fix hint); the reproducer suite; an upgrade of the test app from 3.2.x that hits each removed shape and follows the CHANGELOG fix.

## B. Make the existing results clear

### Plain names (7, 8)

- Display names only. Check ids, workflow file names, job keys and Azure row keys (`check_id`, `workflow`, `dedup_key`) stay: they are configuration keys in product repos and alert queries.
- Workflows: `Security gate (pull requests and main)`, `Nightly security check (main, settings, updates)`, `New advisories watch (every 4 hours)`, `CodeQL code scan`, `Dependabot auto-merge (optional)`. The caller templates get the same `name:` lines.
- The inner `verdict` job in pr-gate becomes `Results and fix-it summary`, so the checks list shows one required check (the caller's, `Final verdict`).
- Job display names, plain words first and the tool in the job's small text: `Build the harness image (this repo only)`, `Security checks` (the caller's group job), `Secrets and private keys in code`, `Code security scan (injection, unsafe patterns)`, `Build, vulnerable packages and unit tests`, `Security tests (access, tenants, secrets)`, `Azure infrastructure settings`, `Pipeline safety and .NET version`, `Harness self-test (this repo only)`, `New dependencies review (needs GitHub Code Security)`, `Post results to the pull request`, `Send alerts (main branch only)`. Draft-mode jobs follow the same style.
- **Check names (owner decision 2026-12-15, done in 3.3).** The required check is **Final verdict** and the draft check is **Draft verdict**. GitHub matches required check names exactly (a throwaway pull request showed `Verdict` did not count for `verdict`), so the ruleset's required check (repo-baseline `required_status_checks`) and every caller's name expression change together, ruleset first, in one short window per repo; pull requests opened before it stay blocked until they merge the default branch. Job ids, output names, Azure row keys and `check_id` values stay `verdict`.
- **Draft pull requests are not red.** On a draft, the caller's gate job reports under its own name, `Draft verdict` (green or red on the quick checks only), and the required check is not reported, so the merge box shows it as expected and waiting, never as passed. It is never made green, neutral or skipped on a draft, because GitHub counts all three as passing for a required check. The draft summary says in plain words that the full checks run when the pull request is marked ready for review and that merging needs them. WF-01 accepts only this exact name form in the caller template.
- `checks.yml` gains `title`, `protects`, `tool`, `group` and `internal` per check. `protects` is the "which gap it closes" column the brief asked for. The verdict rows carry them; the comment, the job summary, notify (`alert_title`) and the dashboards show the title with the id in small text.
- The check tables in `harness/README.md`, SETUP-GUIDE and the checks reference are rewritten from `checks.yml`: plain title and what it protects against first, the tool (NuGet Audit, Semgrep, Gitleaks, Checkov) and the id in a smaller column. A unit test keeps the README table in step with `checks.yml`.
- The example security tests drop the T01 to T04 prefixes. The old fix-hint keys are removed (no installs used them; a test checks that none is left).

**Test plan:** a draft pull request shows `Draft verdict` and the required `Final verdict` as expected (not failed, not passed), and ready for review always produces the required check from a full run (reproducers: a skipped, neutral or renamed job never passes the required check; the draft flag cannot be forged from pull request content). Every check has a title, protects line and group; the job-name map in `prcomment.py` matches the workflow job names; no old fix-hint key is left. Test app: one clean pull request (one `Final verdict`, plain job names) and one with a planted secret (the row reads "Secrets in code", PR-04 in small text). Azure (fresh-install resource group): a main-branch failure row carries the new `alert_title`; `harness-verdict-failed-main` still fires.

### Pull request comment (6, 8)

- **Pass with warnings.** Headline "PASSED WITH n WARNINGS: nothing blocks yet", the warnings table open, one `::warning` annotation per warned check on the verdict job, the yellow label `harness: warnings` (repo-baseline already creates it), and a `warnings` column on the verdict row in Azure.
- **Table.** Columns Check, Protects against, Mode, Result; groups Secrets, Dependencies, Code, Tests, Infrastructure, Pipeline and exceptions; harness internals collapsed unless failing.
- **Clearer fix text.** Every BLOCK and WARN row says what is wrong in plain words and the next step; review every entry in fix-hints.yml against a real failure from the drills.
- **Run history inside the one comment.** The comment stays a single comment edited in place. The latest run is shown in full at the top (headline, grouped table, fix text). Below it, each earlier run is its own collapsed dropdown (`<details>`), newest first, whose summary line reads time, commit, mode (draft quick checks or full), result, and findings new and fixed since the run before; opening it shows that run's table and fix text as it was. A cancelled or superseded run adds no dropdown and never overwrites a newer run (the marker carries the run id). GitHub caps a comment at 65,536 characters: the newest runs keep their full content, and when the cap gets close the oldest runs keep only their summary line, with a note saying so. Important with 3.2.1 drafts: a pull request goes through several draft runs and full runs, and people and coding agents need to see what changed. No new comment per run and no `minimizeComment`. A neutral check run stays deferred ([TODO.md](TODO.md)).

**Test plan:** a pull request with a warned check shows the headline, label and annotation; one pull request taken through two draft pushes, ready for review, a failing full run and a fix shows one comment with the latest run in full and four earlier-run dropdowns, each opening to its own table, with correct new and fixed findings; a cancelled run adds no dropdown; a pull request with enough runs to near the size cap trims the oldest to summary lines; a blocked pull request shows the grouped table; each drill's comment is read for plain-language fix text.

### Alert e-mails

Check in a real alert e-mail and in the portal that each rule's display name and the action group short name read well (verify-while-building item 9).

## C. Prove it works

- **Fresh install with Azure on.** After A and B: a clean agent installs the release candidate into a new, temporary product repo using only SETUP-GUIDE, runs `setup.sh` into a new resource group with exports on, and confirms rows, the existing dashboard and every alert rule. Doc findings are fixed before release.
- **Upgrade test (GitHub side).** The test app and the harness repo itself go from 3.2.x to 3.3 using only the CHANGELOG, including the baseline apply on both repos. The Azure side of the upgrade is tested once, on the test install at the release candidate commit, before the tag.
- **Teardown test.** The fresh-install resource group is removed by tag; nothing is left behind (rules, exports, federated credentials, role assignments).
- **Open checks closed.** Activity Log rows arrive in the workspace (export created in 3.1.3, not yet seen); the "Verify while building" list below.

## D. Docs for the team

Not shipped in 3.3.0 (moved to [TODO.md](TODO.md), section 2): the first two items below. The lists pass did ship.

- **One-page quick start for developers:** what the gate does, drafts versus ready for review, what to do when blocked, who to ask.
- **SETUP-GUIDE trimmed** (about 1,300 lines): install path first, reference material after; BUILD-NOTES pruned to what is still true.
- **Lists last.** After everything above, merge the gap analysis (formerly GAPS.md) into [TODO.md](TODO.md), and compare it, [TO-CONFIGURE.md](TO-CONFIGURE.md) and [TO-TEST.md](TO-TEST.md) with the roadmaps: no item in two places, nothing done still listed, nothing open missing.

## E. Release gate

A full review of the whole harness (not only the 3.3 diff) with fixes, the reproducer suite with 0 bypassed, and the fresh install from C, all green before the tag.

## Dashboards, collectors and the access drift check (2, 10), first planned as 3.3.1

First planned as a follow-up release after 3.3; both parts were built alongside 3.3 and ship in v3.3.0. Collectors are nightly jobs that read data the checks do not produce (Dependabot pull requests, Actions runs, pull request gate runs) from the GitHub API and send it to Azure for the dashboards.


- One build script writes three dashboards: `security-harness` ("Action needed", keeps the existing resource name so bookmarks land there), `security-harness-health` ("Harness health"), `security-harness-activity` ("Pull requests and Actions"). Header links to the other two.
- "Action needed": open pages, main blocked, open critical and high Dependabot alerts with severity, KEV, due date and overdue (`vuln_alert` rows, sent since 3.2.0), failed security updates, Dependabot security pull requests waiting for approval, expiring suppressions.
- "Harness health": run heartbeat per workflow and repo, checks in ERROR, delivery failures, harness version per repo, update jobs, token expiry, settings drift, gates in warn mode.
- "Pull requests and Actions": gate outcomes per day, checks that block most, warnings over time, run durations and estimated minutes (the input for the "Gate restructure (only if needed)" trigger in [TODO.md](TODO.md)), Dependabot pull requests opened and merged.
- **Data for them, from the nightly** (no new schedule, no new 4-hour job): `security_pr` rows (open Dependabot pull requests: group, age, `Final verdict` on the head, review decision), `workflow_run` rows from `GET /actions/runs` (duration, conclusion, attempt, event), and `pr_run` / `pr_check` rows from each pull request run's archive artifact, with a `mode` column (draft quick checks or full) so minutes per mode show on the dashboard. New record types, so `harness-verdict-failed-main` never fires on them. Each collector job has least privilege and runs no repo code. Schema additions deploy before the release that sends them.
- `dashboard.bicep`: three explicit resources (`loadJsonContent` needs a literal path).

**Test plan:** every panel query parses, panel ids are unique, Bicep builds, a least-privilege test per new job. Azure: each panel shows test-app data (no "no data" panel where rows exist), header links open the other dashboards, "Action needed" lists an overdue fixture, no rule fires on `pr_run` rows.

### GitHub 2FA and access drift check (moved from 3.4)

The brief lists MFA on the Git platform as P0. Access drift is who or what can get into the repos, as opposed to settings drift (GH-BASELINE) and new code no check covers (SELF-IMPROVEMENT.md).

- **repo-baseline verify:** two-factor required where the owner is an organization. On a personal-account repo it reports NOT_CONFIGURED with the reason, never PASS.
- **A new nightly check:** collaborators and their permission, outside collaborators, deploy keys (and whether they can write), webhooks (host only, never secrets), installed GitHub Apps and their permissions where readable, self-hosted runners. New entries since the last run are findings: a new admin, a write deploy key or a new webhook is high, a new read collaborator is a warning. The first run records a baseline and is never a pass by itself.
- An `accepted access` list with owner and expiry, like suppressions, stops repeat findings.
- An endpoint the token cannot read reports ERROR or NOT_CONFIGURED with the permission it needs, never PASS.
- Findings show in the nightly summary and Azure rows like the other estate checks, with fix hints and a `checks.yml` entry.

**Test plan:** detection unit tests from recorded fixtures (read-only calls on the real repos; nothing is created); a reproducer that a token which cannot read never passes; on the test repos, the first nightly records the baseline and a later run with no change reports nothing new. Azure: the rows arrive after the test install's upgrade.

- **Fresh install:** the 3.3 fresh-install steps cover the dashboards and the access drift check (setup.sh, three dashboards with data, header links, the access check's baseline run).
- **Azure upgrade of the test install (before the 3.3.0 tag, at the release candidate commit).** One upgrade from the 3.1.3 install straight to 3.3.0 using only the CHANGELOG: `setup.sh --adopt`, the full setup (results schema level 3, alert rules, three dashboards), `--add-repo` for each repo; setup sets `HARNESS_AZURE_SCHEMA` to 3 on every connected repo. Check: `vuln_alert`, collector and access drift rows arrive, the overdue rules fire once for an overdue fixture, every dashboard panel shows data, Activity Log rows arrive.

## Verify while building

Carried from the 3.2.0 design review. Ticked items were settled while building 3.2.0.

1. `minimizeComment` with the job token on a private repo: no longer needed (3.3 keeps run history inside one comment).
2. How a neutral check run looks in the merge box: no longer needed in 3.3 (neutral check deferred).
3. [x] A label can be added to a pull request with only `pull-requests: write`.
4. [x] GraphQL `vulnerabilityAlerts.dependabotUpdate` with the reader token.
5. Whether `allow: dependency-type: all` lets Dependabot fix transitive npm alerts.
6. Whether Dependabot alerts are raised for SHA-pinned actions.
7. [x] The rule ids in the pinned Semgrep `p/csharp` pack per injection class (`harness/config/locked-rules.yml`).
8. Whether Azure's built-in Grafana renders dashboard-level links.
9. Whether alert e-mails and the portal show a scheduled query rule's `displayName`; the action group short name.
