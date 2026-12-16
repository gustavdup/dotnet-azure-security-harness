# To do: open work, gaps and ideas

One list for everything that can still be built: work scheduled in a roadmap, gaps and ideas with
no release yet, and the reference material from the gap analysis against the original brief and a
reference harness. Nothing here needs a licence or someone else's access; that is in
[TO-CONFIGURE.md](TO-CONFIGURE.md). What still has to be proven live is in
[TO-TEST.md](TO-TEST.md). Planned releases: [ROADMAP-3.4.md](ROADMAP-3.4.md) (3.4 and 3.5).
Keeping the harness effective over time: [SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md).

Updated for 3.3.1 (December 2026); this file replaces the former GAPS.md. **Status**: Open (not
started), Partial (some of it exists), Planned (in a roadmap, release named). Size: S, M, L.

## 1. Scheduled

Each item is described in its roadmap; this table only points there.

| Item | Release |
|---|---|
| Sign-in alert rules (new country, password spray, impossible travel, repeated MFA failures; some need Entra ID P1) | Planned 3.4, [item 1](ROADMAP-3.4.md) |
| An issue per finding (nightly and watch findings, deduplicated, with owner and due date) | Planned 3.4, [item 2](ROADMAP-3.4.md) |
| Teams notifications and W-5 production-down paging (the availability test exists in the alert Bicep; `setup.sh` does not deploy it yet) | Planned 3.4, [item 3](ROADMAP-3.4.md) |
| Guard rules ABP-07, FN-01, FN-02 (Semgrep or Checkov custom rules reporting to PR-02-HX or PR-07) | Planned 3.5, [item 1](ROADMAP-3.4.md) |
| More example security tests (low-privilege user, lockout, destination guard, a permission matrix beyond the login and tenant tests), built only if the release tests or drills show a gap | Planned 3.5, [item 2](ROADMAP-3.4.md) |
| Licence scan (copyleft and denied licences) | Planned 3.5, [item 3](ROADMAP-3.4.md) |
| Pull request template with a review checklist | Planned 3.5, [item 4](ROADMAP-3.4.md) |
| Drill suite (scheduled planted pull requests on real GitHub) | Planned 3.5, [item 5](ROADMAP-3.4.md) |

## 2. Not scheduled

Highest value first.

| # | Item | Why it matters | Status | Depends on | Size |
|---|---|---|---|---|---|
| 1 | **Deploy workflow**: one protected deploy path, a single hashed zip promoted from dev to production, no credentials in the build output | Today the harness checks the code, not what is deployed. This proves production runs what was built and reviewed | Open | Nothing | L |
| 2 | **Deploy hook for EST-05**: the deploy writes the package hash tag and a deployment record | EST-05 (deployed runtime and package hash) is coded but off: nothing writes the hash it compares against. With it, a hand-edited or swapped production package is reported | Partial: the EST-05 logic exists | 1 | M |
| 3 | **SBOM per app build** (CycloneDX), kept as a build artefact | Lets the nightly rescan what is actually deployed, so a new CVE in running software is caught. The harness image has had an attested SBOM since 3.3.0; the product app does not | Open | 1 | S |
| 4 | **Gate as an organisation required workflow**: an organisation ruleset "Require workflows to pass" that runs the gate caller from a central repo at a pinned commit; test it live (fake "Final verdict" from another workflow, gate switched off in the pull request) and add it to repo-baseline for organisation repos | A job token can post a check or status named "Final verdict" that the ruleset counts (3.3.0 live test), and a workflow on another branch can post one without any change under `/.github/` in the pull request (3.3.1 review, F-NEW-1; drill D19 tests whether GitHub lets such a pull request merge). GH-GATEPROOF (3.3.1, nightly) detects every merge that had no real gate run, but only after the merge; prevention is this item. WF-01 (`wf-check-write`, which since 3.3.0 also reads the workflow's top-level permissions) turns the real one red, and the floor checks that `/.github/` has a real code owner, but when a pull request switches its gate off, only that code owner review stops a merge. A required workflow cannot be edited or switched off by the pull request. Item 26 (a pull request time check of the harness pin) is the neighbouring gap | Open | An organisation-owned repo | M |
| 5 | **Private mode proven**: a private harness repo and a private product repo without Code Security; Actions access and GHCR package access for callers; `attestation: unavailable` on the release. The other parts that need GitHub Enterprise on a private repo are not built or tested: the `harness-release` approval (required reviewers) and immutable releases (item 28). The code for private mode is in 3.3.0; the live proof is not | Every test so far ran on public repos | Open | The owner's GitHub plan (TO-CONFIGURE, TO-TEST 1 to 3) | M |
| 6 | **Reproducer tools in the repo**: one canonical plant runner and workflow emulator under `harness/validate/`, run on every release; the emulator must also reproduce the flat single-artifact download, so that plant names the HX-RESULTS layout error instead of failing closed for another reason | A plant list that lives outside the repo drifts; each release re-proves "0 bypassed" by hand. The release suite is on main since 3.3.0 (`harness/validate/release-suite.sh`, `plants/`, `live/`; [TESTING.md](TESTING.md)); what is left is the flat single-artifact emulation, which `manifest.yml` `known_issues` carries | Partial: the suite is on main; the flat emulation is open | Nothing | S |
| 8 | **Check the VERIFY fields in the alert rules against a real tenant**: W-1 privileged group membership (the group display name field of "Add member to group"), and the W-1 PIM operation name, which as written cannot match any event (a dead filter term) | Written from the documentation, not from a real event; a wrong field name means a rule that never fires. W-2 (federated identity credentials) is confirmed: two vendor rules use the same activity name | Partial: W-2 confirmed, W-1 open | A test tenant event | S |
| 9 | **PR-01-JS: npm and yarn package gate** (`yarn npm audit`, block High and Critical in runtime packages, warn on build-only, same suppression model) | NuGet Audit covers .NET only. Low priority while the front end only installs browser libraries (MVC, no SPA); Dependabot alerts and security updates cover it meanwhile. Build it when an Angular, React or Blazor front end is added | Open (low priority) | Nothing | S |
| 10 | **Worked example: npm Dependabot alerts that security updates cannot fix** (build tooling pinning vulnerable transitive packages; a runtime package with no fixed version) | Shows a team how to clear these with parent upgrades and `resolutions`, and how to record the one that has no fix | Open | Nothing | S |
| 11 | **PR-08 ZAP baseline** against a short-lived test copy of the app (SQL test container, mocked external integrations) | Finds missing security headers, cookie flags and similar runtime issues that code scanning cannot see | Open | Nothing | L |
| 12 | **Real-browser login smoke test** after a deploy | Proves login and authorisation work end to end | Open | 1, 11 | M |
| 13 | **Per-check on/off switch** (`enabled` in `checks.yml`); never allowed for secrets, workflow hardening or the build | Lets a team switch off a check that does not fit, visibly | Open | Nothing | S |
| 14 | **Exception and backlog report**: suppressions and baselines expiring, gates about to flip, on a schedule | The nightly and the pull request comment warn 14 days ahead; a periodic list for the owners keeps dates from being forgotten | Partial: 14-day "blocks soon" warnings and the dashboard suppressions tile exist | Nothing | S |
| 15 | **Embedded mode**: copy the harness into a single repo once and maintain it there (callers use `./.github/workflows/...`), from the same files as the central repo, with a docs section "Which mode? One repo: embed. Several: central." and a test that the copied-in mode runs | Simpler for a team with one codebase: no releases, image or cross-repo access | Open | Nothing | S |
| 16 | **Advisory watch, layer 1** (a faster first pass for critical advisories on the stack) | Layer 2 runs every 4 hours | Open | Nothing | M |
| 17 | **Advisory watch limits found in the 3.3.0 review**: a manifest change whose full-history fetch keeps failing keeps that feed ERROR until it succeeds; no KEV page for a Dependabot alert while the KEV catalogue cannot be read (EST-07 is ERROR then); a lost notify cache pages an open KEV alert once more. Also: **the KEV page lifecycle**: a paging KEV match (watch or `dependabot-kev`) is never tracked, gets no Resolved row and takes no decision, so the dashboard's "Open page alerts" tile stays up for 90 days after a page (fits ROADMAP 3.4 item 2); and a decision covers one advisory id per feed, so one CVE seen through three feeds needs three decisions (documented in the advisory-watch README) | The first three fail visibly, not silently; worth closing when the watch is next changed | Open | Nothing | S |
| 18 | **GH-ACCESS and an organisation base permission**: every member then reads as a collaborator with that permission | Noise on organisation repos (warn findings), not a gap. A base permission of write makes every member a writer, so the single-maintainer escape is (correctly) FAIL there | Open | An organisation-owned repo | S |
| 19 | **A rule-level "what" for the secret rules** (the CA3003, CA5394 and CA5351 hints are done, 3.3.0) | They fall back to the generic PR-04 text | Open | Nothing | S |
| 20 | **Review findings left as suspected**: M24 (team owners in `init`), M29 (alert rule overlap timing) and M30 (W-1 and W-3 operation names; W-2 is confirmed) were fixed from reading, not proven against GitHub or Azure behaviour. M34 (archive digest) is closed: the code gap is fixed and tested. With M29: the overdue and main-verdict-missing rules each depend on one hourly evaluation (`first_overdue` or `first_seen` within the last 65 minutes); if Azure skips or delays it by more than 5 minutes the item is never alerted. Stateful rules split by item (`autoMitigate`) would survive a skipped run | A live check closes them; the stateful rules need live timing proof on Azure | Open | Live GitHub and Azure | S |
| 21 | **Capitalised "Verdict"** check names (optional) | Display only. GitHub matches required checks case-sensitively, so it needs the ruleset and every caller switched in one window per repo | Open (low value) | Nothing | S |
| 22 | One folder per Azure alert rule (optional) | Easier to find and change one alert | Open | Nothing | S |
| 23 | **VPN and firewall alerting with real configuration**: EST-04 FortiGate diff on a real backup, VPN sign-in rules. Four cases are not handled yet (3.3.0 makes the first fail closed): sections under `config global` and each VDOM of a multi-VDOM backup (ERROR until they are read); two backups between runs (only the last is compared); encrypted `ENC` lines and other secrets (not compared); approved-change records (3.3.1: they now need owner, approver, reason, created and a limit of 365 days) | EST-04 is built and off; it was tested on sample files only | Partial: EST-04 exists | The team's firewall exports (TO-CONFIGURE) | M |
| 24 | **Defender for Cloud** signals into the results and alerts | Not covered by any check | Open | Defender plans | M |
| 25 | **repo-baseline floor and plan gaps**: `actions.patterns_allowed = ["*"]` with `allowed_actions = "selected"` passes the floor; no floor and no WEAKER line for an environment other than `harness-main` (dropping the `harness-release` reviewers is applied without `--allow-weaker`); `plan` diffs rulesets only (auto-merge, the Actions allowlist and fork settings change with no diff line); `plan` and `tier` come from the file, not from what the API answers | Each needs a reviewed change to a code-owned file, so none is silent drift; closing them makes the floor complete | Open | Nothing | M |
| 26 | **Harness pin checked at pull request time**: WF-01 (or the policy job) checks that a caller's harness pin is a release commit, and that the pinned tag has a published GitHub release | Today HX-VERSIONS finds a non-release pin the next night (FAIL `harness_pin_not_release`), after the pull request merged. Needs a tag lookup in the policy job (network, and a token for a private harness repo) | Open | Nothing | S |
| 27 | **A nightly check of every `v*` tag** in the harness repo (each points at a reviewed main commit and an attested image) | The split tag rulesets stop moving or deleting a tag, so most of the need is gone; a check would also catch a tag created by an admin outside the release flow | Open | Nothing | S |
| 28 | **Immutable releases** switched on for the harness repo, with a verify row | Stops a published release's assets from changing. Not built or tested in 3.3.0 (the owner has no GitHub Enterprise plan); a TO-CONFIGURE row says to switch it on by hand if the plan offers it | Open | The GitHub plan | S |
| 29 | **CodeQL for `python` and `actions` on the harness repo** | The harness is Python and workflows; today CodeQL scans neither. Switch on first thing after the v3.3.0 tag: new alerts could block that round's own pull requests | Open | The v3.3.0 tag | S |
| 30 | **GH-ACCESS first night**: someone who can delete both the Actions caches and the workflow runs can still make a night look like the first, which records a quiet baseline | The committed `baseline_recorded_at` marker is the only full guard, and it is required from the second night (FAIL `baseline_marker_missing`) | Open (limit) | Nothing | S |
| 31 | **One-page quick start** for a product team (ROADMAP-3.3 section D) | SETUP-GUIDE is long; most teams need the first hour only | Open | Nothing | S |
| 32 | **SETUP-GUIDE trim** (ROADMAP-3.3 section D): move reference material to the READMEs it duplicates | Shorter steps are followed more reliably | Open | Nothing | M |
| 33 | **BUILD-NOTES prune** (ROADMAP-3.3 section D): keep what is still true (it still lists old test counts, the Workbook and 1.x plants) | A build record that is partly stale misleads | Open | Nothing | S |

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
- Build once, promote the scanned artefact; two manual confirmations for production (item 1 above).
- A written secure-coding standard; a "trace a change before review" checklist; an impact note per behaviour change.

The coverage drift check and any Copilot work are tracked in [SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md), not here.

## 3. Only if needed: gate restructure

Not planned. Revisit only if the product repo's gate uses more than about 2,000 minutes a month
(the "Pull requests and Actions" dashboard shows the estimate); draft mode removes most repeated
full runs.

- One "Quick checks" job for the static checks (secrets, key files, Semgrep, workflow and policy guards): fewer jobs, each rounded up to a whole minute.
- Stages: build and test run only after Quick checks pass; a skipped stage reads "not run: fix Quick checks first" and never counts as PASS.
- One build per gate run, shared by the analyser, unit test and security test jobs without weakening the result seals. Trade-off: a red build then hides the security test results.
- The nightly skips its expensive parts when main is unchanged since its last success and there are no new advisories.

## 4. Reference

From the gap analysis of December 2026 against the original planning brief and a reference
harness (a Go/Vue/Kubernetes app with a functional regression harness). The reference repo is for
ideas only: never copy its code, names or fixtures.

### Coverage of the brief (3.3.0)

| Brief item | Status | Evidence |
|---|---|---|
| 1.1 Close entry and persistence gaps | Deferred by design | Incident clean-up out of scope; the harness flags new privilege only |
| 1.2 Shift-left CI | Done | `pr-gate.yml`, single required "Final verdict" |
| 1.3 Daily checks | Done | `nightly-estate.yml` daily; `advisory-watch.yml` every 4 hours |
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
| P1 SCA | Partial | PR-01, PR-01-MED, PR-03, EST-06, Dependabot. No npm or yarn gate (section 2, item 9) |
| P1 container scanning | Deferred | No containers in the stack |
| P1 IaC | Done | PR-07, HX_AZURE_1, PR-07-BASICAUTH |
| P1 fail on high and critical, with exceptions | Done | `suppressions.yml` with expiry caps |
| P2 KEV | Done | EST-01, advisory watch, KEV join on CVE, KEV page for Dependabot alerts |
| P2 running runtime against .NET metadata | Partial | EST-02 and PR-09 cover the repo side; the deployed side (EST-05) is coded but off |
| P2 Entra daily diff | Done differently | Alert rules every 5 minutes, no inventory diff; GH-ACCESS covers GitHub access |
| P2 firewall config diff | Partial | EST-04 built, off, sample files only |
| P2 default-branch rescan | Done | EST-06 |
| P2 Teams, fail loudly | Partial | Notify built; Teams never connected (scheduled 3.4) |
| P2 SBOM and Dependency-Track | Partial | The harness image SBOM is attested; no SBOM per app build (section 2, item 3) |
| P2 Defender | Deferred | Section 2, item 24 |
| P2 Sentinel-style alerts | Partial | Admin, credential and blinding rules exist; sign-in rules scheduled 3.4 |
| 6 Owner and response step per alert | Done (placeholders) | `alert-routes.yml`, response cards |

### Rules worth keeping (from the reference)

- Numbered harness rules and test-case rules: harness changes in their own pull request with a before and after run; never change app code, baselines or allowlists just to go green; classify failures with an evidence level.
- A short always-on review checklist next to the gate (scheduled 3.5).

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
| Proven by planted defects | Real drill pull requests and the reproducer plants (0 bypassed at each release; the release suite, item 6) | Reference documents open known failures |

## 5. Done

| Item | Where |
|---|---|
| GitHub 2FA and access drift check (collaborators, deploy keys, webhooks, apps, runners) | 3.3.0: `access.two_factor_required` and GH-ACCESS |
| One word for "could not run": ERROR everywhere | 3.3.0: stored, shown, routed and queried as ERROR; Azure schema level 3 |
| Three dashboards, nightly collectors, Dependabot security pull request rows | 3.3.0 |
| Plain names, "Final verdict" and "Draft verdict", the pull request comment with warnings and run history | 3.3.0 |
| Harness image SBOM and attested releases; split `v*` tag rulesets (nobody, an admin included, can move or delete a release tag; only creation can have an admin bypass); repo-baseline floor | 3.3.0 |
| Deployment-slot basic-auth policies in PR-07-BASICAUTH (`Microsoft.Web/sites/slots/basicPublishingCredentialsPolicies`): a slot needs both policies `allow: false` | 3.3.0 (was item 7) |
| Fix hints for CA3003, CA5394 and CA5351 | 3.3.0 (part of item 19) |
| Full-history secret scan | 3.2.0: the manual Full security scan (`.github/workflows/full-scan.yml`): every branch and tag, grouped by secret, with the whole-tree code checks. Run by hand, never scheduled |
| Local pre-commit secret hook | 3.2.0: `harness/templates/githooks/`, `harness/bin/install-hooks.sh` |
| Dependabot alert poll | 3.2.0: EST-07 deadlines by severity, the KEV join and failed security updates, nightly; 3.3.0 adds the security pull request rows and the KEV page |
| Central harness repo (the dependency of embedded mode) | 3.0.0 |
| `.snk` key pairs, PR-02-HX as its own blocking check, code scanning rule in the ruleset, suppression caps for medium and low | 3.1.3 |
| Lists moved out of a temporary folder into the repo; the gap analysis merged into this file | 3.2.0 and 3.3.0 |
