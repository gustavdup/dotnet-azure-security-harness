# Harness gaps

Gap analysis of the security harness (this repo) against the original planning brief, the TODO / TO-CONFIGURE / TO-TEST lists, and a reference harness (a Go/Vue/Kubernetes app with a functional regression harness on a separate branch).

- Date: 2026-12-15
- Harness state checked: v3.1.2 plus merged 3.1.3 PRs #65, #67, #68 (#66 open). Product install: a test product repo pinned to v3.1.2.
- Decision: these gaps are **not** being built now. Pick them up after 3.1.3.
- Updated after 3.2.0: items now planned point to [ROADMAP-3.3.md](ROADMAP-3.3.md) (solid, no new features) or [ROADMAP-3.4.md](ROADMAP-3.4.md) (new features).
- The reference repo is for ideas only. Never copy its code, names or fixtures.
- The lists this analysis checked now live in this folder, with the section D corrections applied: [TODO.md](TODO.md), [TO-CONFIGURE.md](TO-CONFIGURE.md), [TO-TEST.md](TO-TEST.md).

## Summary

The core of the brief is covered: PR gate, daily checks, secrets, SAST, SCA, IaC, exceptions with expiry, KEV watch, identity alerts, central results and dashboards. The gaps are mostly private-mode proof, the npm gate, a few planned rules, deploy-side checks and richer test examples.

## A. Coverage of the brief

| Brief item | Status | Evidence |
|---|---|---|
| 1.1 Close entry/persistence gaps | Deferred by design | Incident clean-up out of scope; harness flags new privilege only |
| 1.2 Shift-left CI | Done | `pr-gate.yml`, single required `Final verdict`; 13 drills passed |
| 1.3 Daily checks | Done | `nightly-estate.yml` daily; `advisory-watch.yml` every 4 hours |
| 1.4 Reuse reference harnesses | Partial | Patterns rebuilt; mapping table condensed |
| 1.5 Lean, quick wins first | Done | Rollout modes in `rollout.yml`; free tier works |
| D1 Phased plan | Done | Plan section 6 |
| D2 Mapping table | Partial | No "which gap it closes" column |
| D3 Draft workflow YAML | Done (exceeded) | Working reusable workflows and caller templates |
| D4 Open questions, D5 assumption labels | Done | Assumption / Verify / Confirm labels |
| P0 rebuild, DFIR, POPIA, legacy inventory, firewall hardening | Deferred | Pointers only |
| P0 identity clean-up, least privilege | Partial (detects new only) | W-1, W-2, N-4, N-5, N-8 alert rules |
| P0 MFA incl. Git platform | **Missing** | No 2FA check in repo-baseline; planned for [3.3.1](ROADMAP-3.3.md) |
| P0 secrets out of files | Done (repo side) | PR-04, PR-04-KEYS, ConfigGuardTests, HX-SUPPRESS |
| P1 secret detection + push protection | Done | PR-04; push protection refused an AWS key in a drill |
| P1 SAST | Done | PR-02, PR-02-HX, PR-01-CA, PR-05, CodeQL |
| P1 SCA | Partial | PR-01, PR-01-MED, PR-03, EST-06, Dependabot. **No npm/yarn gate** |
| P1 container scanning | Deferred | No containers in the stack |
| P1 IaC | Done | PR-07, HX_AZURE_1, PR-07-BASICAUTH |
| P1 fail on high/critical + exceptions | Done | `suppressions.yml` with expiry caps |
| P2 KEV | Done | EST-01, advisory-watch |
| P2 running runtime vs .NET metadata | Partial | EST-02, PR-09 cover repo side; deployed side (EST-05) coded but off |
| P2 Entra daily diff | Done differently | Alert rules every 5 min; no inventory diff. Federated-credential adds possibly not matched by W-2 (unverified) |
| P2 firewall config diff | Partial | EST-04 built, off, sample files only |
| P2 default-branch rescan | Done | EST-06 |
| P2 Teams, fail loudly | Partial | Notify built; Teams never connected |
| P2 SBOM / Dependency-Track | Missing / deferred | TODO 2 |
| P2 Defender | Deferred | Not on any list |
| P2 Sentinel-style alerts | Partial | Admin and SP-credential rules exist; no sign-in, VPN, impossible-travel or spray rule |
| 6 Owner + response step per alert | Done (placeholders) | `alert-routes.yml`, response cards |

## B. Top 10 gaps (value vs effort)

| # | Gap | Approach | When |
|---|---|---|---|
| 1 | 3.1.3 unfinished | Done: 3.1.3 released (#66 merged, docs, tag, test app re-pinned) | Done |
| 2 | Private mode never proven | Private harness + private product repo, no Code Security; test Actions access and GHCR package access for callers | Before hand-over, once the owner's GitHub plan and subscriptions are in place (not testable in 3.3) |
| 3 | TODO / TO-CONFIGURE / TO-TEST lists only in a temp folder | Done in 3.2.0: [TODO.md](TODO.md), [TO-CONFIGURE.md](TO-CONFIGURE.md), [TO-TEST.md](TO-TEST.md), with the corrections in section D | Done |
| 4 | No npm/yarn gate | Low priority for the target team: front end is ASP.NET Zero MVC (yarn only installs browser libraries into `wwwroot/lib`, no SPA). Dependabot npm alerts and security updates cover it for now. If an Angular/React/Blazor app is added, build PR-01-JS (`yarn npm audit`, block High/Critical in runtime packages, warn on build-only, same suppression model) | Later |
| 5 | Teams and W-5 unwired | Owner supplies webhook; add `productionUrls` to `setup.sh`; test once | [3.4](ROADMAP-3.4.md) item 3 |
| 6 | No full-history secret scan | Done in 3.2.0: the manual Full security scan (every branch and tag, plus the whole-tree code checks), run at install (SETUP-GUIDE 1.6). Never scheduled | Done |
| 7 | Planned guard rules ABP-07, FN-01, FN-02 never built | Semgrep / Checkov custom rules reporting to PR-02-HX / PR-07 | [3.5](ROADMAP-3.4.md) item 1 |
| 8 | No GitHub 2FA or access-drift check | Add to repo-baseline verify and EST-07 (collaborators, deploy keys, webhooks, apps, runners) | [3.3.1](ROADMAP-3.3.md) (P0 in the brief) |
| 9 | No deploy hooks, SBOM, EST-05 | Start with publish-folder Gitleaks, hash and tag; then SBOM. EST-05 stays built and off: the team configures and tests it ([TO-CONFIGURE.md](TO-CONFIGURE.md)) | Later |
| 10 | Thin test examples, no local hook | Local pre-commit Gitleaks hook done in 3.2.0 (`harness/bin/install-hooks.sh`). Still open: low-privilege, lockout and destination-guard example tests; review checklist | [3.5](ROADMAP-3.4.md) items 2 and 4 |

Other later items: sign-in / impossible-travel / spray alert rules are [3.4](ROADMAP-3.4.md) item 1 (some need Entra ID P1); VPN rules, firewall diff with real config (EST-04 stays built and off, the team configures it), Defender.

### Deferred from 3.3 (not scheduled)

Cut from the 3.3 plan to keep it a solid release with no new features. Revisit if the need shows up.

| Item | Why deferred |
|---|---|
| Pull request comment history as separate comments (new comment only when the result changes, older ones minimised) | `minimizeComment` with the job token is unverified on private repos. 3.3 keeps the history inside the single comment instead ("Run history" section). |
| Neutral "harness warnings" check run (optional caller job with `checks: write`) | Extra permission surface; the 3.3 warnings headline, label and annotations already show the warning state. |
| 4-hour security inbox collector | The nightly sends one `vuln_alert` row per Dependabot alert since 3.2.0, and KEV deadlines are 2 days. 3.3 adds the Dependabot security pull request rows to the nightly instead. |
| Triage comment on Dependabot pull requests | The Dependabot pull request body already shows the advisory and severity. |

### Gate restructure (only if needed)

Not planned. Revisit only if the product repo's gate uses more than about 2,000 minutes a month after 3.2.1 draft mode, which removes most repeated full runs.

- One "Quick checks" job for the static checks (secrets, key files, Semgrep, workflow and policy guards): fewer jobs, each rounded up to a whole minute.
- Stages: build and test run only after Quick checks pass; a skipped stage reads "not run: fix Quick checks first" and never counts as PASS.
- One build per gate run, shared by the analyser, unit test and security test jobs without weakening the result seals. Trade-off: a red build then hides the security test results.
- The nightly skips its expensive parts when main is unchanged since its last success and there are no new advisories.

## C. Ideas from the reference harness worth taking

### Checks and tests
- Local pre-commit / pre-push hook with an install script (catch a secret before push, so it never needs rotating).
- Scheduled full-history secret scan.
- Licence scan (copyleft check). Planned: [3.5](ROADMAP-3.4.md) item 3.
- Added-lines-only custom lint with a unit-tested script (good shape for raw SQL or `DisableFilter` rules).
- EF Core migration order lint (inferred fit for Azure SQL).
- Architecture tests per module (NetArchTest equivalents for ABP layering).
- DB-level permission and visibility tests (permission matrix beyond the login and tenant example tests).
- Destination guard (tests refuse any non-test database), disposable per-run test secrets, real-login auth proof.
- Production-defect register with one regression test per defect; the test must fail on the defect and pass on the fix. Covered by item 3 (escape tracking) of [SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md).
- Build once, promote the scanned artefact; two manual confirmations for production.

### Process and rules
- Numbered harness rules and test-case rules: harness changes in their own PR with a before/after run; never change app code, baselines or allowlists just to go green; classify failures with an evidence level.
- A written secure-coding standard plus a short always-on review checklist (PR template).
- "Trace a change before review" checklist.
- Impact note per behaviour change.

### Do not copy
- Jobs allowed to fail with no end date.
- Jobs that exit 0 with a skip message; self-test passes that prove nothing.
- Inline escape hatches and allowlists with no expiry.
- Path-scoped job skipping on PRs.
- Tag-only image pins and `@latest` installs.
- A switch that promotes a build despite a failed pipeline.
- Kubernetes/GitOps scale jobs, container scans, golden DB chains, load suites.
- AI rule mirroring, agent fleets, "95 to 99% pass: commit with caution".
- Any code, names or fixtures.

## D. Corrections to the TODO / TO-CONFIGURE / TO-TEST lists

### Done: remove or narrow
- TO-TEST 5: CodeQL flagged `cs/sql-injection` in a drill. Replace with "the `code_scanning` ruleset rule blocks a merge, live".
- TO-TEST 15: nightly and advisory-watch ran green on the product repo with rows in Azure.
- TO-TEST 3: narrow to "different tenant, by a person"; a docs-only install into a new resource group was done.
- TO-TEST 7 and 8: 20 of 20 dashboard queries ran; only the live "All" filter and empty panels remain.
- TODO 15: its dependency (central repo) is met.

### Stale or wrong
- TODO 9: the W-5 availability test exists in the alert Bicep; missing is `setup.sh` wiring and a test.
- TODO 3: EST-05 logic exists; missing is the deploy hook that writes the hash tag and deployment record.
- TO-CONFIGURE "Entra ID P1 sign-in alerts" and TO-TEST 12: no sign-in rule exists. This is a build item.

### Missing from the lists
- Private harness repo: Actions access and GHCR package access for callers, and a test of it.
- Dependabot bumping the harness pin in a product repo; the Dependabot PR comment (marked VERIFY).
- GitHub 2FA check.
- Guard rules ABP-07, FN-01, FN-02.
- GitHub access inventory in EST-07.
- Uptime monitors.
- Code-owner review proven with two real people.
- `rg-harness-app` was installed with exports off, so its identity rules cannot fire yet.
- Re-enable or delete `rg-harness-test` (W-4 was disabled there).
- Stale branches in both repos.
- `setup.sh --add-repo` and second-install tests.

## E. What this harness has that the reference does not

| Capability | Evidence | Why it matters |
|---|---|---|
| One fail-closed required check | `Final verdict`; missing or skipped result fails | Reference security jobs are mostly advisory |
| Dated warn-to-block rollout with "blocks soon" notices | `rollout.yml` | Reference has a dated calendar for one gate only |
| Central expiring exceptions with caps and a second approver | `suppressions.yml`, HX-POLICY | Reference allowlists never expire |
| Scanner-level ignores refused | HX-SUPPRESS, `--disable-nosem`, `--ignore-gitleaks-allow` | Reference relies on ignore files and inline comments |
| Tamper protection | Sealed results, HX-RESULTS, drill #16 | Reference trusts the job's own output |
| Workflow hardening and supply-chain pins | WF-01, digest-pinned image, SHA-pinned callers | Reference has no digest pins in CI |
| Repo settings as code with nightly drift check | repo-baseline, GH-BASELINE | Reference settings are applied by hand |
| IaC scanning | PR-07, HX_AZURE_1, PR-07-BASICAUTH | None in reference |
| Update management | Dependabot templates, HX-VERSIONS | No update bot in reference |
| Outside-world watch | advisory-watch (KEV, MSRC, Fortinet, .NET, ABP), EST-01, EST-02 | None in reference |
| Identity and control-plane alerts, paging, escalation | W-1 to W-6, N-4 to N-8, Logic App | None in reference |
| Central results and dashboards | `HarnessResults_CL`, Grafana, offline HTML | Reference has a local HTML run archive only |
| Fix-it PR comment, response cards | `prcomment.py`, `fix-hints.yml` | Reference has an advisory AI review only |
| Security tests as a gate | PR-06-SEC; "none found" fails | Reference harness job is allowed to fail |
| Install and release tooling, multi-repo | `repo-baseline init`, `setup.sh`, release workflow, templates | Reference is one repo with a manual install guide |
| Self-tests block | HX-SELFTEST, HX-ACTIONLINT | Reference script tests are not a gate |
| Proven by planted defects | 13 real drill PRs | Reference documents open known failures |

## F. Idea: coverage drift check (not built)

This is item 2 of [SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md); this section keeps the detailed design.

A nightly check that inventories the repo and reports anything new that the harness does not cover. Warn only, never block; routed to the harness owner and the "Harness health" dashboard. Optionally also an information-only note on the PR that adds it.

| New in the codebase | Why uncovered | Signal |
|---|---|---|
| New ecosystem | No gate or Dependabot entry | `package.json` with an SPA, `Dockerfile`, `requirements.txt` |
| New project type | Type-specific rules missing | Azure Functions, Blazor, worker service |
| Infra outside `infra_dir` | Checkov scans that folder only | `.bicep`, `.tf`, ARM JSON elsewhere |
| Solution or project not in `app.yml` | Not built or analysed | second `.sln`/`.slnx`, stray `.csproj` |
| Test projects not matched | PR-06 / PR-06-SEC skip them | outside `test_globs`, not `*.SecurityTests` |
| New public endpoints | No security test covers them | controllers or app service methods outside the login allowlist (UnauthenticatedRejectionTests) |
| New config or secret-bearing files | Possibly unscanned paths | `appsettings.*.json`, `local.settings.json`, `.env` |
| New workflows | Not harness callers | workflows using `secrets.` or `azure/login` |
| New languages | No Semgrep rules | `.ts`, `.py`, `.ps1` |

Design notes:
- Detection is deterministic code (same answer every run, no licence, covered by self-tests). No AI in the detection.
- Compare the inventory with `app.yml`, `checks.yml`, Dependabot config and rule sets; report only new, uncovered items. An "accepted gaps" list (owner, expiry) stops repeat noise.
- Extends what HX-VERSIONS already does for package ecosystems.
- Endpoint detection is the hard part (needs ABP routing conventions). Everything else is S/M effort; endpoints M.

### Decided shape (not scheduled)

- **Own workflow**, "Harness coverage check", not part of the nightly: different cadence and permissions (`issues: write`, `models: read`).
- **Triggers:** push to main touching structural files (`*.csproj`, `*.sln*`, `package.json`, `Dockerfile`, `infra/**`, `.github/workflows/**`, controllers and app services), weekly as a backstop, and manual. Not on PRs.
- **AI analysis per new drift item** (GitHub Models from Actions, no Copilot seat): what changed and in which commit or PR, whether an existing check partly covers it or nothing does, why, and a plan (extend check X, add a new check, write a security test, or accept with reason and expiry). Confirm GitHub Models availability on the plan and that sending code snippets is acceptable.
- **Where it goes:** one GitHub issue per drift item (label `harness-coverage`, the markdown plan as the issue body; durable, searchable, closes when fixed) plus one Azure row with the issue link for the "Harness health" dashboard, and on "Action needed" when risky.

### Copilot for the fix, not the detection (optional, later)

Tracked as item 7 of [SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md).

When a gap is found, the nightly opens one issue per gap (label `harness-coverage`, max about 3 a night) and assigns it to the Copilot coding agent, which drafts a PR: Dependabot entry, `app.yml` / `test_globs` fix, or, most valuable, the missing security test for a new endpoint. The PR goes through the normal gate and code-owner review and is never auto-merged. Needs a paid Copilot plan (Pro+, Business or Enterprise) and uses Actions minutes. Same pattern as Copilot fix PRs for nightly security findings.
