# To do: open work, gaps and ideas

One list for everything that can still be built: the planned 3.4, 3.5 and 4.0 work (the former
ROADMAP-3.4.md, now folded in), gaps and ideas with no release yet, and the reference material
from the gap analysis against the original brief and a reference harness. Nothing here needs a
licence or someone else's access; that is in [TO-CONFIGURE.md](TO-CONFIGURE.md). What still has
to be proven live is in [TO-TEST.md](TO-TEST.md). Keeping the harness effective over time:
[SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md).

Updated for 4.0.0 (December 2026); this file replaces the former GAPS.md and ROADMAP-3.4.md. Rows 2, 4, 6, 8, 20, 26, 37, 40, 54, 55, 57, 59 and 62 were closed in 4.0.0 (see "Done" at the end); rows 1, 16, 29 and 30 are partial.
**Status**: Open (not started), Partial (some of it exists). Size: S, M, L. Rows are grouped by
theme and ordered from most to least important for a three-person .NET team, inside each group
and across groups. Rows were renumbered in 3.3.1: "(was row N)" is the number in 3.3.0 and
3.3.1 documents before this change, "(was roadmap 3.4 item N)" and "(was roadmap 3.5 item N)" the
former roadmap rows. Rows 4, 6 and 10 of the old list are closed (see "Done" at the end).
Rows 41 to 47 were added after that renumbering (the 3.3.1 recheck and final review, now planned for 3.4.1); they sit
in their group by importance, so the numbers there are not in order. Existing numbers stay. Rows 48 to 61 were added in 3.4.0 ("Deferred from 3.4.0").

**4.0.0 (this release).** Self-improvement and the new checks: the harness finds its own gaps and breakages, opens one issue per root cause, has an AI plan, write and review the fix, runs the full gate until it is green, and asks people to review a ready pull request; people always merge. Off by default. New checks HX-BOTPR, HX-COVERAGE, HX-FLAKY, HX-SELFIMPROVE, PR-01-JS, PR-10, EST-10 and PR-11; beta releases. Why each part is the way it is: [DECISIONS-4.0.md](DECISIONS-4.0.md).

**3.4.0.** A setup and structure release, not new gate checks. Why each part is
the way it is: [DECISIONS-3.4.md](DECISIONS-3.4.md).
- The Azure setup is split into three parts and named steps: core (`core`, `notify`, optional
  `core-reader`), github (`github-alerts`, `github-dashboards`) and Azure and Entra (`estate-logs`,
  `estate-alerts`, `estate-dashboard`, optional `estate-vpn`; the team's after install). An upgrade
  touches only core and github.
- The scheduled jobs are split by what they watch: `repo-nightly`, `repo-watch`, and in the harness
  repo `estate-github`, `estate-azure` and `estate-watch`.
- A local HTML setup guide (`harness/setup-guide/`) and a Claude Code skill (`/harness-setup`), next
  to the written guide (rows 32 and 33, partial).
- The W-4b and W-4c false alarm in a quiet tenant is fixed: EST-08 checks the exports nightly and
  W-4c is an Activity Log alert; the silent rules are on request only.
- VPN sign-in alerts (rows 19 and 21, the Azure part) as the optional `estate-vpn` kit.

## 1. Open work

### Keeping the harness effective

| # | Item | Why it matters | Status | Depends on | Size |
|---|---|---|---|---|---|
| 1 | **Self-improvement**: [SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md) is the reference for how the harness keeps itself effective: what already detects drift, the process steps (monthly review, the `harness-escape` rule), the self-improvement pipeline built in 4.0.0 (issue first, AI plan and code, the full gate until green, AI review, a ready pull request that people review and merge) and the build items still open (escape tracking, effectiveness numbers, accepted risks with review dates, upgrade helper) | 4.0.0 built items 2 (coverage drift: HX-COVERAGE and the coverage detector) and 7 (AI-drafted improvement pull requests); item 1 is row 29. Read it before picking the next row here | Partial, 4.0.0: items 1, 2 and 7 built (self-improvement off by default; the live proof is in [TO-TEST.md](TO-TEST.md)); items 3 to 6 open | Nothing (item 1 there is row 29 here) | S to L per item |
| 65 | **HX-SELFIMPROVE `merge_by_harness`: a time window or an acknowledged list** (4.0.0 review) | The check reads the last 200 closed pull requests, so one merge by a harness or agent identity keeps the repo nightly red until it drops out of those 200, even after a person has looked at it. A time window (for example 30 days) or a reviewed list of acknowledged pull request numbers would let it go green once handled, without hiding a new one | Open | None | S |
| 66 | **One parser for the harness owner/repo from a clone's `origin` remote** (4.0.0) | `install.origin_source`, `repobaseline.init` (`harness_source_from`) and `channel.origin_repo` each parse the remote URL; one shared helper keeps them from drifting apart | Open | None | S |

### Gate and merge safety

| # | Item | Why it matters | Status | Depends on | Size |
|---|---|---|---|---|---|
| 41 | **GH-GATEPROOF: two pull requests on the same head** (3.3.1 recheck R-01, for 3.4.1). A second pull request from the merged head into another branch whose `pr-gate.yml` is a fake, closed before the nightly, leaves a newer fake run that decides (PASS). Fix: count only runs whose `head_branch` (and head repo) is the merged pull request's own, and read `GET /repos/{repo}/pulls?state=all&head=<owner>:<head.ref>`: another pull request from that head into a branch other than the default, created before the merge, is FAIL `final_verdict_not_from_gate`. Add the variant to drill D19 Round 2 (3.4.0, S1): a newer "Draft verdict" run for another base no longer hides the "Final verdict" (like "Branch verdict" before); the head-branch check above is still open and needs a plant. | The one known way to merge on a fake verdict that the nightly does not find (CHANGELOG 3.3.1 "Not changed, known"). Sooner than 3.3.2 if the D19 sitting shows GitHub lets such a pull request merge | Open | Nothing | S |
| 3 | **Guard rules ABP-07, FN-01, FN-02** (was roadmap 3.5 item 1): Semgrep or Checkov custom rules reporting to PR-02-HX or PR-07 | Planned since 3.0, never built. Catches ABP and function-level mistakes at pull request time. Test with planted pull requests on the test app | Open | Nothing | M |
| 5 | **CodeQL for `python` and `actions` on the harness repo** (was row 29) | The harness is Python and workflows; today CodeQL scans neither. Switch on first thing after the v3.3.0 tag: new alerts could block that round's own pull requests | Open | The v3.3.0 tag | S |
| 7 | **A nightly check of every `v*` tag** in the harness repo (was row 27): each points at a reviewed main commit and an attested image | The split tag rulesets stop moving or deleting a tag, so most of the need is gone; a check would also catch a tag created by an admin outside the release flow | Open | Nothing | S |
| 42 | **GH-GATEPROOF false FAIL on a git-flow hotfix head** (3.3.1 recheck R-02, for 3.4.1): when the merged head is also the head of an open pull request into another branch (`develop` or a release branch), the fallback in `_for_other_base` takes that pull request and leaves out the real gate run: FAIL "made for another base branch", which is false. Fix with row 41 (drop the fallback, or use it only when the run lists the merged pull request's own number) Still open after the 3.4.0 round-2 fix: dropping the fallback alone would widen row 41's hole, so both change together. | A repo with hotfix pull requests into two branches gets a red, locked GH-GATEPROOF for up to two nights. A repo that only targets main never sees it | Open | Row 41 | S |
| 43 | **A settings folder that is a symlink on main cannot be fixed by a pull request** (3.3.1 recheck R-04, for 3.4.1): the base commit's link makes every job that reads `app.yml` a PolicyError, so the pull request that makes the folder plain is red. Fix: read the base's settings through the base's own link target, or say in CHANGELOG 3.3.1 breaking item 19 "make the folder plain before upgrading". Also raise PolicyError when `git ls-tree` on the base fails (today read as a first install), and treat a gitlink at the path as an error | Only a repo whose `.harness` (or a parent) is a link today; the installed test app is not | Open | Nothing | S |
| 44 | **Adding to an existing baseline is a dead end through the gate** (3.3.1 recheck R-07, for 3.4.1): the pull request's own baseline is used only when the base has none, so a pull request that only adds keys to an existing Checkov or workflow baseline is red on `new_findings`. Fix: use the pull request's baseline whenever `_only_baseline_change()` holds (it changes no Bicep, workflow or code), or correct the README ([Rollout dates](../README.md#rollout-dates), the baseline paragraph): fix the finding or add a PR-07 (WF-02) suppression | A harness bump that brings a new rule for old Bicep cannot land by a baseline addition; the README sentence about it is circular | Open | Nothing | S |

### Settings and access

| # | Item | Why it matters | Status | Depends on | Size |
|---|---|---|---|---|---|
| 9 | **Private mode proven** (was row 5): a private harness repo and a private product repo without Code Security; Actions access and GHCR package access for callers; `attestation: unavailable` on the release. The other parts that need GitHub Enterprise on a private repo are not built or tested: the `harness-release` approval (required reviewers) and immutable releases (row 11). The code for private mode is in 3.3.0; the live proof is not. Once the harness repo is private, product repos need read access to its 5 ghcr `scanners/*` packages (gitleaks, semgrep, checkov, actionlint, syft) Before the repo goes public, decide on the real ids in tracked files: `.harness/estate.yml` (the test subscription id and group), `harness/validate/plants/fixtures/baseline/recording.json` (the recorder's token scopes and repo path), the handle in `.github/CODEOWNERS` and `.harness/baseline.toml` (round 2 N27). | Every test so far ran on public repos | Open | The owner's GitHub plan (TO-CONFIGURE, TO-TEST 1 to 3) | M |
| 45 | **GH-GATEPROOF issue-events read on a private repo** (3.3.1 recheck R-06, for 3.4.1): the nightly reads `GET /repos/{repo}/issues/{n}/events` of every merged pull request with a job token that has `pull-requests: read` only. GitHub documents that permission for the endpoint, but it has run only on public repos, which answer the read whatever the token. Check it on the first private install (TO-TEST row 26 (g)); if it is 403, add `issues: read` to the nightly job and the caller template | A 403 would make every night after a merge ERROR on a locked check | Open | A private install (row 9) | S |
| 46 | **Squash message defaults in repo-baseline** (3.3.1 final review item 4, for 3.4.1): set `squash_merge_commit_title: PR_TITLE` and `squash_merge_commit_message: BLANK` in repo-baseline, with a verify row. The pull request body and commit messages then no longer reach main by default, so a skip-CI marker in a Dependabot body (upstream release notes) is harmless in practice | WF-01 `skip_ci_marker` blocks such a pull request today; with the defaults set only the title is a default input of the squash message | Open | Nothing | S |
| 10 | **repo-baseline gaps still open** (was row 25). Closed in 3.3.1: a target row for each ruleset, `can_admins_bypass=false` sent and verified (`env.<name>.admin_bypass`) for every environment with reviewers, and a CODEOWNERS floor over the whole settings folder. Still open, read from `harness/github/repo-baseline`: (a) `actions.patterns_allowed = ["*"]` with `allowed_actions = "selected"` passes the floor (the verify row compares with the configured list only); (b) no floor row for an environment other than `harness-main`, and dropping the `harness-release` reviewers is applied without `--allow-weaker` (only rulesets compute a WEAKER line); (c) `plan` shows a diff only for rulesets: auto-merge, the Actions allowlist, workflow permissions, fork settings and environments change with no diff line; (d) `plan` and `tier` come from the file, not from what the API answers | Each needs a reviewed change to a code-owned file, so none is silent drift; closing them makes the floor complete | Open | Nothing | M |
| 11 | **Immutable releases** switched on for the harness repo, with a verify row (was row 28) | Stops a published release's assets from changing. Not built or tested in 3.3.0 (the owner has no GitHub Enterprise plan); a TO-CONFIGURE row says to switch it on by hand if the plan offers it | Open | The GitHub plan | S |
| 12 | **GH-ACCESS first night** (was row 30): someone who can delete both the Actions caches and the workflow runs can still make a night look like the first, which records a quiet baseline | The committed `baseline_recorded_at` marker is the only full guard, and it is required from the second night (FAIL `baseline_marker_missing`) | Open (limit) | Nothing | S |
| 13 | **GH-ACCESS and an organisation base permission** (was row 18): every member then reads as a collaborator with that permission | Noise on organisation repos (warn findings), not a gap. A base permission of write makes every member a writer, so the single-maintainer escape is (correctly) FAIL there | Open | An organisation-owned repo | S |

### Alerting and response

| # | Item | Why it matters | Status | Depends on | Size |
|---|---|---|---|---|---|
| 14 | **Teams notifications and W-5 production-down paging** (was roadmap 3.4 item 3): the Teams code is fixed in 3.3.0 (retries, per-channel delivery, the host list); W-5 deploys from `setup.sh` since 3.4.0 (`estate-alerts`, web tests from `productionUrls`; `--rule web-tests` for a level change); what is left is wiring the owner's webhook and a live W-5 page. Test: a first post that fails is retried and reaches the channel once | A small team learns about a down site or a failed nightly where it already looks. Without a channel the advisory watch stays red | Partial: code done, wiring open | The Teams webhook (TO-CONFIGURE) | S |
| 15 | **Advisory watch limits found in the 3.3.0 review** (was row 17): a manifest change whose full-history fetch keeps failing keeps that feed ERROR until it succeeds; no KEV page for a Dependabot alert while the KEV catalogue cannot be read (EST-07 is ERROR then); a lost notify cache pages an open KEV alert once more. Also the KEV page lifecycle: a paging KEV match (watch or `dependabot-kev`) is never tracked, gets no Resolved row and takes no decision, so the dashboard's "Open page alerts" tile stays up for 90 days after a page (row 16 builds on this); and a decision covers one advisory id per feed, so one CVE seen through three feeds needs three decisions (documented in the advisory-watch README) | The first three fail visibly, not silently; worth closing when the watch is next changed | Open | Nothing | S |
| 47 | **Advisory watch: a 3.3.0 vendor item retired before its customer action is known** (3.3.1 final review item 7, for 3.4.1): a vendor-managed item tracked by 3.3.0 has no `customer_action` until a 3.3.1 run sees the advisory. If the first run does not see it (MSRC error, or the document is past the 45-day lookback), it is sent as Resolved with "the advisory asks no customer action". Fix: do not retire a vendor item whose record has no `customer_action` key | One-time, on upgrade only; harmless for the current estate (its four open vendor items are all "No") | Open | Nothing | S |
| 16 | **Issue per finding** (was roadmap 3.4 item 2): nightly and watch findings that need a person (harness findings, not Dependabot alerts, which GitHub already tracks) open one GitHub issue each, deduplicated, closed when resolved, with due date and owner; sends a `finding_issue` row so the overdue rules cover findings. Includes the KEV page lifecycle from row 15 | A finding with an owner and a due date gets fixed; a line in a nightly summary does not | Partial, 4.0.0: the repo nightly's `finding-issues` job (`self-improve finding-issues`) opens one issue per finding (label `harness-finding`, owner from `owners.yml`, due date by severity: critical 7, high 14, medium 30, low 90 days), closes it when a full run no longer finds it and reopens it if it returns, under its own switch `HARNESS_FINDING_ISSUES` (off unless exactly `on`). Not built: the `finding_issue` Azure row for the overdue rules, and the KEV page lifecycle from row 15 | Nothing | S |
| 17 | **Check the VERIFY fields in the alert rules against a real tenant** (was row 8): W-1 privileged group membership (the group display name field of "Add member to group"), and the W-1 PIM operation name, which as written cannot match any event (a dead filter term) | Written from the documentation, not from a real event; a wrong field name means a rule that never fires. W-2 (federated identity credentials) is confirmed: two vendor rules use the same activity name | Partial: W-2 confirmed, W-1 open | A test tenant event | S |
| 18 | **Review findings left as suspected** (was row 20): M24 (team owners in `init`), M29 (alert rule overlap timing) and M30 (W-1 and W-3 operation names; W-2 is confirmed) were fixed from reading, not proven against GitHub or Azure behaviour. M34 (archive digest) is closed: the code gap is fixed and tested. With M29: the overdue and main-verdict-missing rules each depend on one hourly evaluation (`first_overdue` or `first_seen` within the last 65 minutes); if Azure skips or delays it by more than 5 minutes the item is never alerted. Stateful rules split by item (`autoMitigate`) would survive a skipped run | A live check closes them; the stateful rules need live timing proof on Azure | Open | Live GitHub and Azure | S |
| 19 | **Sign-in alert rules** (was roadmap 3.4 item 1): sign-in from a new country, password spray, impossible travel and repeated MFA failures, e-mail only by default. Test with real Entra events, alerts arriving in e-mail | Entra rules exist for admin and service principal changes only; a stolen password shows up first as a strange sign-in | Partial, 3.4.0: VPN sign-in rules V-0 to V-6b in the optional `estate-vpn` kit (source `entra-signin` needs Entra ID P1; FortiGate sources too). Not built: repeated MFA failures outside the VPN. Not proven live (TO-TEST 16) | A VPN log source (TO-CONFIGURE) | M |
| 21 | **VPN and firewall alerting with real configuration** (was row 23): EST-04 FortiGate diff on a real backup, VPN sign-in rules. Four cases are not handled yet (3.3.0 makes the first fail closed): sections under `config global` and each VDOM of a multi-VDOM backup (ERROR until they are read); two backups between runs (only the last is compared); encrypted `ENC` lines and other secrets (not compared); approved-change records (3.3.1: they now need owner, approver, reason, created and a limit of 365 days). Delete this row if the team does not run FortiGate | EST-04 is built and off; it was tested on sample files only | Partial: EST-04 exists (now in the harness repo's `estate-azure`, reading with the estate reader); the VPN sign-in rules are the `estate-vpn` kit (3.4.0, row 19); FortiGate onboarding is asked by setup (SETUP-GUIDE 2.20). The four EST-04 cases above are still open | The team's firewall exports (TO-CONFIGURE) | M |
| 22 | **Defender for Cloud** signals into the results and alerts (was row 24) | Not covered by any check | Open | Defender plans | M |
| 23 | **Advisory watch, layer 1** (was row 16): a faster first pass for critical advisories on the stack | Layer 2 runs every 4 hours | Open | Nothing | M |

### Deploy and runtime

| # | Item | Why it matters | Status | Depends on | Size |
|---|---|---|---|---|---|
| 24 | **Deploy workflow** (was row 1): one protected deploy path, a single hashed zip promoted from dev to production, no credentials in the build output | Today the harness checks the code, not what is deployed. This proves production runs what was built and reviewed | Open | Nothing | L |
| 25 | **Deploy hook for EST-05** (was row 2): the deploy writes the package hash tag and a deployment record | EST-05 (deployed runtime and package hash) is coded but off: nothing writes the hash it compares against. With it, a hand-edited or swapped production package is reported | Partial: the EST-05 logic exists | 24 | M |
| 27 | **PR-08 ZAP baseline** (was row 11) against a short-lived test copy of the app (SQL test container, mocked external integrations) | Finds missing security headers, cookie flags and similar runtime issues that code scanning cannot see | Open | Nothing | L |
| 28 | **Real-browser login smoke test** after a deploy (was row 12) | Proves login and authorisation work end to end | Open | 24, 27 | M |

### Test and proof

| # | Item | Why it matters | Status | Depends on | Size |
|---|---|---|---|---|---|
| 29 | **Run the drills and planted scenarios monthly on a schedule, one Azure row per scenario, alert on any not blocked** (was roadmap 3.5 item 5). The tooling is done in 3.3.1 (the release suite, the scenario catalogue, the live drills with planting, verdict reading and clean-up, draft against ready, a ruleset regression) | Proves the gate still blocks between releases, not only on release day. Also feeds SELF-IMPROVEMENT item 1 and the self-improvement drill detector | Partial, 4.0.0: `.github/workflows/drills.yml` runs the live drills on the 3rd of each month on the test repos in `HARNESS_DRILL_REPOS` (environment `harness-drills`), one Azure row per scenario (`DRILL-<id>`), a red run and the e-mail rule SI-5 when a drill is not blocked. Still open: the offline planted scenarios on a schedule (needs the scanner images), a passing control for every check, the small gaps (a date-flip drill, the auto-merge and full-scan steps, automated fire drills), and D13, D19, the D11 minutes step and R1 to R4, which stay manual | Nothing (the tooling exists) | M |
| 30 | **More example security tests** (was roadmap 3.5 item 2; only if needed): a database permission matrix beyond the login and tenant isolation examples | Built only if the release tests or drills show a gap the current examples miss; otherwise the product team writes its own | Partial, 4.0.0: a low-privilege user, account lockout and a destination guard (tests refuse any database that is not a test database) are examples in `examples/security-tests/`, and `examples/integration-tests/` has the critical-path models; the database permission matrix is open (only if needed) | Nothing | M |

### Docs and usability

| # | Item | Why it matters | Status | Depends on | Size |
|---|---|---|---|---|---|
| 31 | **Write the worked example from the test app's gulp 4 to 5 upgrade** (was row 10, the rest is done): how to clear npm Dependabot alerts that security updates cannot fix, with a parent upgrade, and how to record a runtime package with no fixed version | EST-07 now names the parent package to upgrade ("upgrade first: gulp@4.0.2"); the example shows the team what to do with it. 4.0.0 adds PR-01-JS, which audits the same lock file at pull request time | Open: planned with the 4.0.0 test app work | Nothing | S |
| 32 | **One-page quick start** for a product team (was row 31; ROADMAP-3.3 section D) | SETUP-GUIDE is long; most teams need the first hour only | Partial, 3.4.0: the local guide and the Claude skill walk a team through the whole setup (GitHub, Azure, the product repos, the estate jobs, the proof), and the skill runs `repo-baseline init` with an answers file or leaves it to the person's terminal; a one-page quick start is still open | Nothing | S |
| 33 | **SETUP-GUIDE trim** (was row 32; ROADMAP-3.3 section D): move reference material to the READMEs it duplicates | Shorter steps are followed more reliably | Partial, 3.4.0: part 2 rewritten as the named steps; parts 1 and 7 still long. Part 1 numbers its sections in another order than the guide's GitHub steps (1.1 to 1.11); the guide's links to part 1 leave the number out (round 2 G3). Part 2 has the same clash (the page's Azure steps 2.1 to 2.12 against SETUP-GUIDE 2.1 to 2.20): since round 3 its "Read more" labels leave the number out too, and the journey's links name the section. A trim should give parts 1 and 2 the journey's order | Nothing | M |
| 34 | **BUILD-NOTES prune** (was row 33; ROADMAP-3.3 section D): keep what is still true (it still lists old test counts, the Workbook and 1.x plants) | A build record that is partly stale misleads | Open | Nothing | S |
| 35 | **A rule-level "what" for the secret rules** (was row 19; the CA3003, CA5394 and CA5351 hints are done, 3.3.0) | They fall back to the generic PR-04 text | Open | Nothing | S |

### Optional and low value

| # | Item | Why it matters | Status | Depends on | Size |
|---|---|---|---|---|---|
| 36 | **Embedded mode** (was row 15): copy the harness into a single repo once and maintain it there (callers use `./.github/workflows/...`), from the same files as the central repo, with a docs section "Which mode? One repo: embed. Several: central." and a test that the copied-in mode runs | Simpler for a team with one codebase: no releases, image or cross-repo access | Open | Nothing | S |
| 38 | **Capitalised "Verdict"** check names (was row 21) | Display only. GitHub matches required checks case-sensitively, so it needs the ruleset and every caller switched in one window per repo | Open (low value) | Nothing | S |
| 39 | **One folder per Azure alert rule** (was row 22) | Easier to find and change one alert | Superseded in 3.4.0 (decision D8): one folder per part (`core/`, `notify/`, `github/`, `estate/`) and the team's own folder `team-azure-alerts/`; every rule is listed once in `setup-questions.json` and can be deployed alone with `--rule` | Nothing | S |

### Deferred from 3.4.0

| # | Item | Why it matters | Status | Depends on | Size |
|---|---|---|---|---|---|
| 48 | **Escalation steps table on Harness health** | The escalation rows (pending, sent, cancelled) show only on Azure and Entra, which a team without that part does not have | Open | Nothing | S |
| 49 | **A tighter custom role for the estate reader** instead of Monitoring Reader on the subscription | Monitoring Reader reads more than EST-08 needs (diagnostic settings and the workspace) | Open | Nothing | S |
| 50 | **Product repos with no Azure login: a central collector** (decision D24) | Today every product repo logs in to Azure to write its rows; a collector in the harness repo could read each repo's run archives and send the rows with one login | Open, not in 3.4.0: decide with real timings | Nothing | M |
| 51 | **GH-ACCESS app category** | Until GH-ORG has run live on an organisation, GH-ACCESS still reports organisation-wide apps from every repo; then drop that category from GH-ACCESS | Open | GH-ORG live (TO-TEST 31) | S |
| 52 | **A maintenance window for setup and upgrade** | Every setup step that writes a watched resource, and every upgrade, pages W-4 once per resource type it writes (deletes per resource) (group V); an agreed window that holds W-4 for the operator would remove the noise | Open, owner to decide | Nothing | M |
| 56 | **Visual drift on the dashboards** | Drift compares the deployed definition; a panel moved in the portal and saved shows as drift with no picture of what changed | Open | Nothing | S |
| 60 | **Rebuild `setup.env` from the install** (`setup.sh status --write-env` or similar) | When the file is lost the names can be derived again, but the contacts and changed defaults must be typed in by hand from the portal (USING.md, "Keep this file") | Open | Nothing | S |
| 61 | **`setup.sh remove-repo OWNER/REPO`** | Removing a product repo is a manual list today (USING.md section 21): the ruleset first, then the callers, the environment and variables, the federated credential and `github-alerts`. A command would plan and do the Azure and GitHub variable part, and say what the repo admin does | Open | Nothing | S |
| 63 | **Remove the pre-3.2.0 name fallbacks from setup** | No compatibility before hand-over, but `lib/names.sh` (fixed names such as `law-harness`), `lib/exports.sh` `owned_names` (`harness-activity-log`, `harness-entra`), the old rule names in `steps/estate-alerts.sh` stale specs and `validate/live/azure_checks.py` `RETIRED_RECORDS` still accept them; harmless, kept in 3.4.0 to avoid a late change to tested paths | Open | Nothing | S |
| 64 | **Upgrade: defaults for keys added after install, and drift records in an older form** (3.4.0 round 4 N2, N3) | `upgrade` fills a new key's default only in the GitHub part (`gpart_get`); `load_install` sets none, so the first release that adds a key to `core` or `notify` and raises their revision would deploy an empty value. And a release that changes a canonical form in `lib/drift.py` would report drift on every install at its first `plan upgrade` (the rule is now in the module's docstring) | Open: nothing wrong in 3.4.0; due in the release that adds such a key or changes a form | Nothing | S |

### Deferred from 3.3 (revisit if the need shows up)

| Item | Why deferred |
|---|---|
| Pull request comment history as separate comments (new comment only when the result changes, older ones minimised) | `minimizeComment` with the job token is unverified on private repos. 3.3 keeps the history inside the single comment ("Run history" section). |
| Neutral "harness warnings" check run (optional caller job with `checks: write`) | Extra permission surface, and WF-01 now refuses `checks: write`; the warnings headline, label and annotations already show the warning state. |
| 4-hour security inbox collector | The nightly sends one `vuln_alert` row per Dependabot alert, KEV deadlines are 2 days, and the nightly collectors send the Dependabot security pull request rows. |
| Triage comment on Dependabot pull requests | The Dependabot pull request body already shows the advisory and severity. |

### Ideas from the reference harness (not scheduled)

- Added-lines-only custom lint with a unit-tested script (good shape for raw SQL or `DisableFilter` rules).
- EF Core migration order lint (inferred fit for Azure SQL).
- Architecture tests per module (NetArchTest equivalents for ABP layering).
- Database-level permission and visibility tests (a permission matrix beyond the login and tenant example tests).
- Destination guard (tests refuse any non-test database), disposable per-run test secrets, real-login auth proof.
- Production-defect register with one regression test per defect; the test must fail on the defect and pass on the fix. Covered by item 3 (escape tracking) of [SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md).
- Build once, promote the scanned artefact; two manual confirmations for production (row 24).
- A written secure-coding standard; a "trace a change before review" checklist; an impact note per behaviour change.

The coverage drift check (HX-COVERAGE) and the AI work (self-improvement) are described in [SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md), not here.

## 2. Only if needed: gate restructure

Not planned. Revisit only if the product repo's gate uses more than about 2,000 minutes a month
(the "Pull requests and Actions" dashboard shows the estimate); draft mode removes most repeated
full runs.

- One "Quick checks" job for the static checks (secrets, key files, Semgrep, workflow and policy guards): fewer jobs, each rounded up to a whole minute.
- Stages: build and test run only after Quick checks pass; a skipped stage reads "not run: fix Quick checks first" and never counts as PASS.
- One build per gate run, shared by the analyser, unit test and security test jobs without weakening the result seals. Trade-off: a red build then hides the security test results.
- The nightly skips its expensive parts when main is unchanged since its last success and there are no new advisories.

## 3. Reference

From the gap analysis of December 2026 against the original planning brief and a reference
harness (a Go/Vue/Kubernetes app with a functional regression harness). The reference repo is for
ideas only: never copy its code, names or fixtures.

### Coverage of the brief (3.3.0)

| Brief item | Status | Evidence |
|---|---|---|
| 1.1 Close entry and persistence gaps | Deferred by design | Incident clean-up out of scope; the harness flags new privilege only |
| 1.2 Shift-left CI | Done | `pr-gate.yml`, single required "Final verdict" |
| 1.3 Daily checks | Done | `repo-nightly.yml` daily; `repo-watch.yml` every 4 hours |
| 1.4 Reuse reference harnesses | Partial | Patterns rebuilt; mapping table condensed |
| 1.5 Lean, quick wins first | Done | Rollout modes in `rollout.yml`; free tier works |
| D2 Mapping table | Done | `checks.yml` `protects` (the "which gap it closes" column), [CHECKS.md](CHECKS.md) |
| D3 Draft workflow YAML | Done (exceeded) | Working reusable workflows and caller templates |
| P0 rebuild, DFIR, POPIA, legacy inventory, firewall hardening | Deferred | Pointers only |
| P0 identity clean-up, least privilege | Partial (detects new only) | W-1, W-2, N-4, N-5, N-8 alert rules |
| P0 MFA including the Git platform | Done | `access.two_factor_required` (repo-baseline verify, organisation owners; NOT_CONFIGURED on a personal account) |
| P0 secrets out of files | Done (repo side) | PR-04, PR-04-KEYS, ConfigGuardTests, HX-SUPPRESS |
| P1 secret detection and push protection | Done | PR-04; push protection in the repo-baseline floor |
| P1 SAST | Done | PR-02, PR-02-HX, PR-01-CA (with the analyser canary), PR-05, CodeQL |
| P1 SCA | Done | PR-01, PR-01-MED, PR-03, EST-06, Dependabot; PR-01-JS (npm and yarn, 4.0.0); PR-11 licences (4.0.0) |
| P1 container scanning | Deferred | No containers in the stack |
| P1 IaC | Done | PR-07, HX_AZURE_1, PR-07-BASICAUTH |
| P1 fail on high and critical, with exceptions | Done | `suppressions.yml` with expiry caps |
| P2 KEV | Done | EST-01, advisory watch, KEV join on CVE, KEV page for Dependabot alerts |
| P2 running runtime against .NET metadata | Partial | EST-02 and PR-09 cover the repo side; the deployed side (EST-05) is coded but off |
| P2 Entra daily diff | Done differently | Alert rules every 5 minutes, no inventory diff; GH-ACCESS covers GitHub access |
| P2 firewall config diff | Partial | EST-04 built, off, sample files only |
| P2 default-branch rescan | Done | EST-06 |
| P2 Teams, fail loudly | Partial | Notify built; Teams never connected (row 14) |
| P2 SBOM and Dependency-Track | Partial | The harness image SBOM is attested; a CycloneDX SBOM per app build since 4.0.0 (PR-11); no Dependency-Track |
| P2 Defender | Deferred | Row 22 |
| P2 Sentinel-style alerts | Partial | Admin, credential and blinding rules exist; sign-in rules are row 19 |
| 6 Owner and response step per alert | Done (placeholders) | `alert-routes.yml`, response cards |

### Rules worth keeping (from the reference)

- Numbered harness rules and test-case rules: harness changes in their own pull request with a before and after run; never change app code, baselines or allowlists just to go green; classify failures with an evidence level.
- A short always-on review checklist next to the gate (4.0.0: the pull request template).

### Do not copy

- Jobs allowed to fail with no end date.
- Jobs that exit 0 with a skip message; self-test passes that prove nothing.
- Inline escape hatches and allowlists with no expiry.
- Path-scoped job skipping on pull requests.
- Tag-only image pins and `@latest` installs.
- A switch that promotes a build despite a failed pipeline.
- Kubernetes and GitOps scale jobs, container scans, golden database chains, load suites.
- AI rule mirroring, agent fleets, "95 to 99% pass: commit with caution".
- Any code, names or fixtures.

### What this harness has that the reference does not

| Capability | Evidence | Why it matters |
|---|---|---|
| One fail-closed required check | "Final verdict"; a missing or skipped result fails | Reference security jobs are mostly advisory |
| Dated warn-to-block rollout with "blocks soon" notices | `rollout.yml` | Reference has a dated calendar for one gate only |
| Central expiring exceptions with caps and a second approver | `suppressions.yml`, HX-POLICY | Reference allowlists never expire |
| Scanner-level ignores and analyser silencing refused | HX-SUPPRESS, `--disable-nosem`, `--ignore-gitleaks-allow`, the analyser canary | Reference relies on ignore files and inline comments |
| Tamper protection | Sealed results, HX-RESULTS, the verdict digest, Python that never imports from the checkout | Reference trusts the job's own output |
| Workflow hardening and supply-chain pins | WF-01, digest-pinned image, SHA-pinned callers, attested release image and SBOM | Reference has no digest pins in CI |
| Repo settings and access as code with a nightly drift check | repo-baseline (with a floor), GH-BASELINE, GH-ACCESS | Reference settings are applied by hand |
| IaC scanning | PR-07, HX_AZURE_1, PR-07-BASICAUTH | None in reference |
| Update management | Dependabot templates, HX-VERSIONS | No update bot in reference |
| Outside-world watch | Advisory watch (KEV, MSRC, Fortinet, .NET, ABP, GitHub advisories), EST-01, EST-02 | None in reference |
| Identity and control-plane alerts, paging, escalation | W-1 to W-6, N-4 to N-9, Logic App | None in reference |
| Central results and dashboards | `HarnessResults_CL`, three Grafana dashboards, nightly collectors | Reference has a local HTML run archive only |
| Fix-it pull request comment, response cards | `prcomment.py`, `fix-hints.yml`, run history | Reference has an advisory AI review only |
| Security tests as a gate | PR-06-SEC; "none found" fails | Reference harness job is allowed to fail |
| Install and release tooling, multi-repo | `repo-baseline init`, `setup.sh`, the two-step release | Reference is one repo with a manual install guide |
| Self-tests block | HX-SELFTEST, HX-ACTIONLINT | Reference script tests are not a gate |
| Proven by planted defects | Real drill pull requests and the reproducer plants (0 bypassed at each release; the release suite, see Done) | Reference documents open known failures |

## 4. Done

| Item | Where |
|---|---|
| Harness pin checked at pull request time (was row 2) | 4.0.0: WF-01 `wf-harness-release` in product repos: the pin must be the commit of a tag with a published (not draft) release whose pre-release flag matches the repo's channel. With a private harness repo the job token cannot read its releases and WF-01 is ERROR until a token with access is given ([TO-CONFIGURE.md](TO-CONFIGURE.md)) |
| Licence scan and SBOM per app build (were rows 4 and 26) | 4.0.0: PR-11 judges the licences of the NuGet and npm packages from the build's CycloneDX SBOM (artefact `harness-sbom-build-test`, 90 days), policy in `harness/config/licences.yml`, warn first. A nightly rescan of what is deployed still needs the deploy workflow (row 24) |
| Pull request template with a review checklist (was row 6) | 4.0.0: `.github/pull_request_template.md` has a short checklist for the reviewer |
| Per-check on/off switch (was row 8) | 4.0.0: `gates.<id>.enabled: false` in `rollout.yml` (owner and note required), not `checks.yml`, which a product repo cannot bring (owner to confirm, [DECISIONS-4.0.md](DECISIONS-4.0.md)); never for the secrets, workflow hardening or build checks, a locked check or a harness HX-* check; listed as not running on every run |
| Exception and backlog report (was row 20) | 4.0.0: one weekly issue from the repo nightly (Mondays, under `HARNESS_FINDING_ISSUES`): suppressions and baselines expiring, gates about to block, accepted gaps, snoozes and dismissals due, open tasks, overdue finding issues |
| npm and yarn package gate (was row 37) | 4.0.0: PR-01-JS, optional, `warn-until` first |
| Live drills for the estate jobs (was row 55) | 4.0.0: `drills.sh --estate-repo` E01 to E03 (read-only: the newest `estate-github`, `estate-azure` and `estate-watch` runs) |
| Secrets check matches known findings by fingerprint, not line (was row 57) | 4.0.0: PR-04 counts each secret once by a content fingerprint (rule, file, the match with the secret blanked out) |
| A per-finding exception for PR-02 (was row 59) | 4.0.0: a `check: PR-02` suppression by the finding's 24-character fingerprint, approved by someone other than the owner; never for a locked rule |
| CodeQL on `HARNESS_GATE_BRANCHES` (was row 62) | 4.0.0: `codeql.yml` analyses pull requests into the default branch and the gate branches |
| 4.0 renames (was row 40) | 4.0.0 (decision D9): the harness's Azure repo variables are `HARNESS_AZURE_CLIENT_ID`, `HARNESS_AZURE_TENANT_ID` and `HARNESS_AZURE_SUBSCRIPTION_ID`, also on the `harness-estate` environment; a clean break with no alias. Setup never reads, writes or deletes a repo's own `AZURE_*` deploy variables, so 3.3.0's "stop when a repo already holds them" guard is gone. No check-id aliases and no workflow file renames |
| Check-id rename `advisory-watch` to `repo-watch` (was row 54) | 4.0.0 (decision D9): the repo watch writes check id `repo-watch` (result file, dedup keys, rows, dashboards, alert routes); no alias, old rows age out. The tool folder `harness/github/advisory-watch/` keeps its name. Its state (schema 3) and tracked items (schema 2) are re-seeded once; `page_allowed_checks` must name existing check ids |
| Drop `harness/azure/steps/legacy.sh` and split the stale-rule list by part (was row 53) | 3.4.0: `lib/legacy.sh` is gone; stale rules are checked per part |
| Redeploy the W-5 web tests at a new paging level (was row 58) | 3.4.0: `setup.sh estate-alerts --rule web-tests`, refused when the parameters file has no Application Insights id or no production URLs |
| Azure setup split into parts and named steps, jobs split by what they watch, local guide and Claude skill, EST-08, W-4c Activity Log alert, VPN kit, GH-ORG, HX-RELEASE, EST-09 | 3.4.0 ([DECISIONS-3.4.md](DECISIONS-3.4.md)) |
| Gate detection of a fake "Final verdict" (was row 4, detection part) | 3.3.1: the nightly GH-GATEPROOF finds merges that had no real gate run (known limit: two pull requests on the same head, CHANGELOG 3.3.1 "Not changed, known"; row 41), and live drill D19 tests whether GitHub lets such a pull request merge. Prevention needs an organisation plan: [TO-CONFIGURE.md](TO-CONFIGURE.md), "if the team moves to a GitHub organisation plan" |
| Reproducer tools in the repo (was row 6) | 3.3.1: T2 runs on the release commit (`--source`), exact plant expectations, a stub-scanner meta-test. The flat single-artifact download is a test-setup-only limit that fails closed |
| Npm alerts Dependabot cannot fix, the tooling part (was row 10) | 3.3.1: EST-07 names the parent package to upgrade ("upgrade first: gulp@4.0.2"); the worked example is row 31 |
| Drill suite tooling (was roadmap 3.5 item 5, tooling part) | 3.3.1: the scenario catalogue and live drills; the monthly schedule is row 29 |
| GitHub 2FA and access drift check (collaborators, deploy keys, webhooks, apps, runners) | 3.3.0: `access.two_factor_required` and GH-ACCESS |
| One word for "could not run": ERROR everywhere | 3.3.0: stored, shown, routed and queried as ERROR; Azure schema level 3 |
| Three dashboards, nightly collectors, Dependabot security pull request rows | 3.3.0 |
| Plain names, "Final verdict" and "Draft verdict", the pull request comment with warnings and run history | 3.3.0 |
| Harness image SBOM and attested releases; split `v*` tag rulesets (nobody, an admin included, can move or delete a release tag; only creation can have an admin bypass); repo-baseline floor | 3.3.0 |
| Deployment-slot basic-auth policies in PR-07-BASICAUTH (`Microsoft.Web/sites/slots/basicPublishingCredentialsPolicies`): a slot needs both policies `allow: false` | 3.3.0 (was item 7) |
| Fix hints for CA3003, CA5394 and CA5351 | 3.3.0 (was row 19, now row 35) |
| Full-history secret scan | 3.2.0: the manual Full security scan (`.github/workflows/full-scan.yml`): every branch and tag, grouped by secret, with the whole-tree code checks. Run by hand, never scheduled |
| Local pre-commit secret hook | 3.2.0: `harness/templates/githooks/`, `harness/bin/install-hooks.sh` |
| Dependabot alert poll | 3.2.0: EST-07 deadlines by severity, the KEV join and failed security updates, nightly; 3.3.0 adds the security pull request rows and the KEV page |
| Central harness repo (the dependency of embedded mode) | 3.0.0 |
| `.snk` key pairs, PR-02-HX as its own blocking check, code scanning rule in the ruleset, suppression caps for medium and low | 3.1.3 |
| Lists moved out of a temporary folder into the repo; the gap analysis merged into this file | 3.2.0 and 3.3.0 |
