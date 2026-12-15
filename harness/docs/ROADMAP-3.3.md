# Roadmap: 3.3, visibility

3.2.0 shipped the controls: the lock policy, EST-07 deadlines with the KEV join, failed Dependabot security updates, Dependabot labels and groups, the Azure schema 2 with the alert and overdue rules, and the Azure names. 3.3 makes the results easy to see and act on. Items carried further out are in [ROADMAP-3.4.md](ROADMAP-3.4.md). Drills, coverage drift, escapes, effectiveness numbers, accepted risks and AI-drafted pull requests are in [SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md).

The numbers in brackets are the 3.2.0 scope items (design review, December 2026).

Every item is tested in two places before it is released:

- **Real pull requests on the test app** (harness-test-app): one pull request per scenario named in the item, with the harness pinned to the release candidate commit.
- **Azure** (resource group rg-harness-app): rows arrive with the expected columns, the dashboards and rules named in the item show or fire as described. Azure changes deploy before the release that sends the rows (the ingestion API drops columns the stream does not declare).

## 1. Plain names (7, 8)

**Design**

- Display names only. Check ids, workflow file names, job keys and Azure row keys (`check_id`, `workflow`, `dedup_key`) stay: they are configuration keys in product repos and alert queries.
- Workflows: `Security gate (pull requests and main)`, `Nightly security check (main, settings, updates)`, `New advisories watch (every 4 hours)`, `CodeQL code scan`, `Dependabot auto-merge (optional)`. The caller templates get the same `name:` lines.
- The inner `verdict` job in pr-gate becomes `Results and fix-it summary`, so the checks list shows one `verdict` (the caller's, the required check).
- `checks.yml` gains `title`, `protects`, `tool`, `group` and `internal` per check (the table in the design answers, question 10). The verdict rows carry them; the comment, the job summary, notify (`alert_title`) and the dashboards show the title with the id in small text.
- The example security tests drop the T01 to T04 prefixes. fix-hints.yml keeps the old keys for one release.

**Test plan**

- Unit: every check in `checks.yml` has a title, protects line and group; the job-name map in `prcomment.py` matches the workflow job names; old T01 to T04 fix-hint keys still resolve.
- Test app: one clean pull request (checks list shows one `verdict`, plain job names) and one with a planted secret (the comment row reads "Secrets in code", id PR-04 in small text).
- Azure: a main-branch failure row carries the new `alert_title`; `harness-verdict-failed-main` still fires (it matches on keys, not names).

## 2. Pull request comment rewrite (5, 6, 8, 14)

**Design**

- **History (5).** A new comment only when the result changes (overall verdict, or the set of blocking and warning findings, compared by a fingerprint in the marker). Older harness comments are minimised as OUTDATED (GraphQL `minimizeComment`). The same result on a new push edits the latest comment. A cancelled or superseded run never posts, and never overwrites a comment whose marker carries a newer run id. A collapsed "Earlier runs" list in the newest comment. Setting `pr_comment: on-change | every-run | single`, default `on-change`.
- **Pass with warnings (6).** Headline "PASSED WITH n WARNINGS: nothing blocks yet", the warnings table open, one `::warning` annotation per warned check on the verdict job, the yellow label `harness: warnings` (repo-baseline already creates it in 3.2.0), and a `warnings` column on the verdict row in Azure.
- **Table (8).** Columns Check, Protects against, Mode, Result; groups Secrets, Dependencies, Code, Tests, Infrastructure, Pipeline and exceptions; harness internals collapsed unless failing.
- **Neutral check (6, 14).** An optional caller job (not the required `verdict` job, never a job that runs app code) holds `checks: write` and creates a non-required `harness warnings` check run, conclusion neutral, from a `warnings-summary` output of the reusable workflow. Old callers keep working without it; WF-01 learns the template job.

**Test plan**

- Unit: change detection (same result edits, new result posts and minimises), cancelled run posts nothing, the label is added and removed, WF-01 accepts the optional job and refuses `checks: write` on any job that checks out the pull request head.
- Test app: push three commits to one pull request (fail, same fail, pass): two comments, the first minimised, the second edited once. A pull request with a warned check shows the label, the annotation and the neutral check.
- Verify while building: `minimizeComment` with the job token and `pull-requests: write` on a private repo; how the neutral check and its title look in the merge box.

## 3. Collectors, issue per finding, KEV join every 4 hours (2, 3, 4, 10)

3.2.0 already has: EST-07 deadlines, the KEV join and failed security updates in the nightly; one `vuln_alert` row per open Dependabot alert from the nightly (schema 2); the `harness-alert-open`, `harness-overdue` and `harness-overdue-kev` rules.

**Design**

- **4-hour security inbox collector.** A second job in the advisory watch with its own permissions (`pull-requests: read`, `vulnerability-alerts: read` or the reader token), so the feed job stays `contents: read`. It reads open Dependabot alerts with the same EST-07 code (deadlines, KEV join with the catalogue the watch already downloads, `dependabotUpdate` error) and sends `vuln_alert` rows every 4 hours instead of nightly, `security_pr` rows (open Dependabot pull requests: group kind, age, `verdict` conclusion on the head, review decision) and one `inbox_snapshot` marker row per run.
- **Nightly Actions collector.** `workflow_run` rows from `GET /actions/runs` (duration, conclusion, attempt, event) and `pr_run` / `pr_check` rows from each pull request run's archive artifact. New record types, so `harness-verdict-failed-main` never fires on pull request rows.
- **Issue per finding (4).** Nightly and watch findings that need a person open one GitHub issue each, labelled `harness-finding` plus a severity label (labels created by repo-baseline in 3.2.0), deduplicated on `dedup_key`, closed when the finding resolves, with the advisory, the fixed version, the due date and the owner from `owners.yml`. The issue job holds `issues: write` and runs no repo or harness code from the pull request. Each issue also sends a `finding_issue` row.
- **Overdue rules cover findings.** `harness-overdue` and `harness-overdue-kev` read the latest row per `repo` and `dedup_key` for any record type with a `due` column. In 3.2.0 only `vuln_alert` rows carry `due`; once 3.3 sends `finding_issue` rows, the same rules cover findings without a rule change (the query has no record type filter).
- **Dependabot leftovers (3).** A triage comment on Dependabot security pull requests (GHSA, severity, KEV, due date, owner), and an issue when a security fix for a harness component is waiting (HX-VERSIONS FAIL `security_fix_waiting`).

**Test plan**

- Unit: row shapes for `security_pr`, `inbox_snapshot`, `workflow_run`, `pr_run`, `pr_check`, `finding_issue`; issue deduplication (a second run with the same finding edits, a resolved finding closes); least privilege of each new job (a test per workflow).
- Test app: the 11 open Dependabot alerts give 11 `vuln_alert` rows within 4 hours; a failed security update shows its error; a planted KEV CVE pages; a harness finding opens one issue and closes it after the fix.
- Azure: rows of each type arrive with every column; `harness-overdue` fires once for an overdue fixture and not again for the next row; no rule fires on `pr_run` rows.

## 4. Three dashboards (10)

**Design**

- One build script writes three dashboards: `security-harness` ("Action needed", keeps the existing resource name so bookmarks land there), `security-harness-health` ("Harness health"), `security-harness-activity` ("Pull requests and Actions"). Panel lists as in the design answers, question 2.
- "Action needed": open pages, main blocked, open critical and high alerts, `vuln_alert` rows with severity, KEV, due date and overdue, failed security updates, security pull requests waiting for approval, open finding issues, expiring suppressions.
- "Harness health": run heartbeat per workflow and repo, checks in INFRA, delivery failures, harness version per repo, update jobs, token expiry, settings drift, gates in warn mode.
- "Pull requests and Actions": gate outcomes per day, checks that block most, warnings over time, run durations and estimated minutes, Dependabot pull requests opened and merged.
- `dashboard.bicep`: three explicit resources (`loadJsonContent` needs a literal path), header links to the other two.
- [SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md) item 4 adds panels to these dashboards later.

**Test plan**

- Unit: every panel query parses (`--queries` walks all three), panel ids are unique per dashboard, the shared variables exist, Bicep builds.
- Azure (rg-harness-app): deploy, then check each panel shows data from the test app (no "no data" panels where rows exist), the header links open the other two dashboards, and "Action needed" lists the overdue fixture.

## Also in 3.3

- **PR-02-HX step 2.** 3.2.0 keeps the dated Semgrep baseline for the harness's own rules when rollout.yml sets PR-02-HX to `block-new`. 3.3 drops it: PR-02-HX exceptions are fingerprint suppressions only.
- **Refuse forced rollout values.** 3.2.0 shows a forced mode as a note; 3.3 makes those values (a non-block default, warn on a locked check, a warn window past 90 days) configuration errors.
- **3.1.x shapes end.** The 3.1.x dependabot.yml group shape for app jobs, the `max_age_days_high` key in estate.yml and the WF-01 mode carried to WF-02 are accepted in 3.2.x only.

## Verify while building

Carried from the 3.2.0 design review. Ticked items were settled while building 3.2.0.

1. `minimizeComment` with the job token and `pull-requests: write` on a private repo.
2. How a neutral check run and its title look in the merge box, and which workflow group it lands under.
3. [x] A label can be added to a pull request with only `pull-requests: write` (GitHub's fine-grained permission table lists the labels endpoint under Pull requests write; 3.2.0 `labels` job).
4. [x] GraphQL `vulnerabilityAlerts.dependabotUpdate` (linked pull request and update error) with the reader token: 3.2.0 EST-07 reads it; the test fixtures were recorded from the test app.
5. Whether `allow: dependency-type: all` lets Dependabot fix transitive npm alerts.
6. Whether Dependabot alerts are raised for SHA-pinned actions.
7. [x] The rule ids in the pinned Semgrep `p/csharp` pack per injection class: `harness/config/locked-rules.yml` (3.2.0). p/csharp has no OS command injection rule.
8. Whether Azure's built-in Grafana renders dashboard-level links.
9. Whether alert e-mails and the portal show a scheduled query rule's `displayName`; the length limit for a data collection rule name; the 12-character action group short name (3.2.0 sets display names and enforces 12 characters; not yet seen in a real alert).
