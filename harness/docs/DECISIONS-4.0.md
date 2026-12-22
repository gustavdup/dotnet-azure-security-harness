# Decisions in 4.0.0

Every decision the 4.0.0 release was built on: what the owner asked for, the open decisions that
were taken by default while the owner was away (each marked **owner to confirm**), and the defaults
the build groups chose. Read this before you change how self-improvement starts work, what an agent
may touch, or how a new check is rolled out. How it works: [SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md).
Setting it up: the Setup and usage guide ([USING.md](USING.md), [SETUP-GUIDE.md](SETUP-GUIDE.md)).
The 3.4.0 decisions still hold: [DECISIONS-3.4.md](DECISIONS-3.4.md).

4.0.0 is the self-improvement release: the harness opens an issue for each gap or breakage it
finds, has an AI write and review the fix, runs the full gate until it is green, and asks people to
review a ready pull request. It also adds new checks (HX-BOTPR, HX-COVERAGE, HX-FLAKY,
HX-SELFIMPROVE, PR-01-JS, PR-10, EST-10, PR-11) and beta releases. It was first planned as 3.5.0 and
renamed 4.0.0 by the owner because a team must change its callers to keep the harness working.

## 1. What the owner asked for (22 Dec 2026)

| # | Owner's requirement | How 4.0.0 meets it |
|---|---|---|
| O1 | The harness opens an issue, writes and reviews code for it, and opens a pull request ready for a person's review. Topics: gates not covered yet, coverage drift, breaking dependency updates (product and harness), harness tools and APIs changing | The pipeline in SELF-IMPROVEMENT section 1; detectors for coverage, Dependabot, check ERROR, deprecations, flaky tests, drills and manual requests |
| O2 | The AI service is a setting: GitHub Copilot, Claude Code with an Anthropic API key, or Claude in Microsoft Foundry on Azure; roles may mix providers | `provider:` and `roles.<role>.provider` (copilot, claude, foundry) |
| O3 | The owner chooses the model and effort per role: create issue, review issue, plan, code, review. Where a provider cannot honour a choice, say so and offer the closest option | `roles.<role>.model` and `effort`; "not honoured" is reported in the run, the audit row and `doctor`, never an error |
| O4 | Both the harness repo (first) and product repos (a Dependabot pull request that breaks the build or tests) | Categories and "where the fix lands" (SELF-IMPROVEMENT section 1) |
| O5 | Autonomy per category: a low-risk dependency fix may go straight to a pull request; a new gate or a harness change waits for a person; the pull request always needs a person's review and still passes the full gate | Risk fixed in code; the start policy and the go-ahead |
| O6 | Triggers: a weekly scan, a failed Dependabot pull request, a harness check ERROR, a manual request; and detect what the tests and gates do not cover | `self-improve.yml` triggers and the coverage detector |
| O7 | Easy on and off: one master switch, off by default, per category and per repo, shown by status, doctor and the dashboard, a kill switch that acts within one run | `HARNESS_SELF_IMPROVE`, `enabled:`, `categories.<name>.enabled`, `setup.sh self-improve on\|off\|status\|doctor` |
| O8 | Issue first for all work, a Dependabot fix included: a detailed issue (evidence, cause, approach, acceptance, category, limits, roles) starts the plan, the code, the loop and the review; the pull request says "Fixes #n"; one issue per root cause | The issue engine and its fixed sections; the fingerprint |
| O9 | Merging and approving code is always a person. Starting work (the go-ahead) is a policy setting: never, low-risk or always; attempts and budget per issue (a person may raise them); automatic starts per day and week, open agent pull requests and spend caps, after which work waits for a person | `start:`, `per_issue:`, `limits:`, the raise labels |
| O10 | Snooze (with a date) and dismiss (with a reason, recorded through a reviewed pull request, with a review date) a suggestion; the locked classes may only be snoozed; only repo writers | `si:snooze`, `si:wontfix`, `/snooze`, `/wontfix`, `.harness/self-improve-ignores.yml` |
| O11 | A startup smoke gate ("the app starts"), scope `off`, `all` or `dependency-and-agent` (the default), chosen from the event payload only, nightly on the default branch, a skip is "not run", never a pass; wired into the test app with example integration tests | PR-10, EST-10, `app.yml startup_smoke`, `examples/integration-tests/` |
| O12 | Beta releases: `vX.Y.Z-beta.N`, a GitHub pre-release; a product repo never moves to a beta unless it opts in (`harness_channel: beta`). 4.0.0 ships first as 4.0.0-beta.1 to the test app | `release.yml`, `releasecheck`, `updates.yml harness_channel`, WF-01 and HX-VERSIONS per channel |
| O13 | Include the TODO renames (rows 40 and 54) in 4.0.0, as a late group | Decision D9 below; built after the docs |
| O14 | The harness's own live acceptance test is blind: the detector and the agents must find a real coverage gap of the harness repo without being told which, through the generic inventories only. Nothing in the repo names or hints at it; the offline plants use synthetic repos | The coverage detector's two inventories; [TO-TEST.md](TO-TEST.md) |
| O15 | Do not optimise the harness self-test in 4.0.0; measure the real gate and self-test durations once 4.0.0 runs on the test app, then decide | The self-test timeout was left as it was |

## 2. Open decisions taken by default (D1 to D12)

The plan asked the owner twelve questions. Each was taken as the plan recommended; **owner to
confirm** every one.

| # | Decision | Taken | Why |
|---|---|---|---|
| D1 | Default engine for the code role | **`runner`**, with `cloud-agent` kept as an option. **Owner to confirm: this overrides the owner's earlier choice of the Copilot cloud agent** | `runner` checks the patch before it reaches a branch, needs no personal token, honours effort, and has no unproven GitHub behaviour in its path (run approval by API, bot comments, model ids). The cost: no network firewall on a hosted runner |
| D2 | Default provider | `copilot`; `claude` (an API key) for the live test, since it needs only a key; `foundry` built and planned only (`setup.sh self-improve-foundry` is a what-if, never deployed) | Owner to confirm |
| D3 | Identity for `cloud-agent` | For a team: a machine user with a Copilot seat and write access, so no person loses the right to approve. For the test repos: the owner's own token (the owner then cannot approve those pull requests, which are closed, not merged) | Owner to confirm |
| D4 | Start policy and limits | `start: low-risk` centrally (the template ships `never`: the first week on a repo is `never`); 3 attempts, USD 5, 90 minutes and 24 hours an issue; 3 automatic starts a day and 8 a week; 2 open agent pull requests; USD 10 a day and 50 a month | Three people can review about one agent pull request each a day; a fix not green in three tries is usually the wrong approach. Owner to confirm |
| D5 | Agents never edit workflows, except value-only additions to a code scanning workflow in the harness repo after a person's go-ahead; any other workflow change arrives as a snippet a reviewer pastes | Yes. The exact rules (built by the guard group, owner to confirm): values added to a step's `with:` block or a job's matrix only; refused keys `exclude*`, `paths-ignore`, `ignore*`, `skip*`, `config`, `config-file`, `if`, `continue-on-error`, `env`, `token`, `upload`, `wait-for-processing`, `ram`, `threads`; no `${{` in an added value; no new step, job, trigger, permission, environment or secret reference; actions pinned; never the gate, release, self-improve, nightly, watch, full-scan or auto-merge workflows | Some coverage gaps can only be closed in a workflow file; without the exception such a fix would end as a pasted snippet instead of a tested change |
| D6 | Who builds the npm gate | The build (PR-01-JS), so 4.0.0 has it for certain; the live test of `new-gate` uses a planted gap | Owner to confirm |
| D7 | Startup smoke default | `run_on: dependency-and-agent` with `also_when_changed: true` (a person's pull request that changes `Program.cs`, `Startup*.cs`, `*Module.cs` or `appsettings*.json` is tested too) | A person's pull request that breaks startup another way is found by EST-10 the next night. Owner to confirm |
| D8 | A drill that is not blocked | E-mail in 4.0.0 (SI-5 in `not_wake_up`); page it after a month without false alarms | Owner to confirm |
| D9 | The renames (TODO rows 40 and 54) | Rename the check id `advisory-watch` to `repo-watch` and the Azure repo variables to `HARNESS_AZURE_*`; nothing else (no check-id aliases, no workflow file renames). A clean break with no alias; old rows age out of the test workspace | Owner to confirm. **Built** (group K1): both renames; the 3.3.0 guard that stopped setup on a repo's own `AZURE_*` variables is removed (the names no longer meet); the watch's state and tracked-items files re-seed once (schemas 3 and 2); `page_allowed_checks` must name existing check ids. Upgrade steps: CHANGELOG 4.0.0 |
| D10 | Which Copilot plan; is the team's GitHub an organisation | Needed before the live tier: the plan decides which start call works and whether the workflow token can pay for the Copilot CLI | Owner decision; blocks the live tier only |
| D11 | Data approval: may the test repos' code go to Copilot and the Anthropic API | Needed before the live tier; the real product repos need the team's own decision at hand-over. Nothing is sent before `data.approved_by` and `approved_on` are filled in | Owner decision; blocks the live tier only |
| D12 | Is `missing-test` low risk (starts on its own under `low-risk`) | Yes: tests only, and the limits bound the cost | Owner to confirm |

## 3. Defaults the build chose (owner to confirm)

| # | Decision | Taken | Why |
|---|---|---|---|
| B1 | Where the per-check on/off switch lives (TODO row 8) | `gates.<id>.enabled: false` in `rollout.yml`, owner and note required. Never for the secrets (PR-04, PR-04-KEYS), workflow hardening (WF-01, WF-02, HX-SUPPRESS, HX-BOTPR) or build (PR-01, PR-01-CA) checks, a locked or new-findings-always-block check, a harness HX-* check, or a check that may neither warn for ever nor is optional | The row said `checks.yml`, but that file is read from the harness only, so a team could not switch anything. `rollout.yml` is repo-editable and CODEOWNERS-reviewed. A pull request cannot switch a check off for itself: the switch counts from the base commit |
| B2 | Finding issues (TODO row 16) and the weekly backlog report (row 20) | Their own switch, `HARNESS_FINDING_ISSUES`, **off** unless exactly `on`, independent of the self-improvement switch (they use no AI). They run in the repo nightly (the backlog report on Mondays); `self-improve` with `task=report` runs only the monthly lessons | They are not AI work, so they should not need the self-improvement switch; off until the owner turns them on |
| B3 | The repo-nightly caller grants `issues: write` | A clean breaking change in the CHANGELOG, no shim (only the test app is installed) | The finding-issues job writes issues; a called job cannot have more than its caller grants |
| B4 | The pr-gate caller grants `issues: read` | Required | HX-BOTPR reads the task issue, its labels and timeline |
| B5 | New checks in a `rollout.yml` that does not list them | HX-COVERAGE and HX-FLAKY `warn`; PR-01-JS and PR-11 `block-new`; PR-10 `block` (the default) | An older product `rollout.yml` must never turn the nightly red on reports, nor let a new runtime finding through |
| B6 | The shipped dates for the new pull request checks | PR-01-JS, PR-10 and PR-11 `warn-until:2027-01-21`. **Before that date, change PR-01-JS and PR-11 to `block-new`**: left on `warn-until`, from the date they block everything, the build-only packages and unknown licences included. PR-10 is meant to block after the date | Warn first, as every new check |
| B7 | Optional new checks | PR-01-JS, PR-10, EST-10, PR-11, HX-FLAKY and HX-SELFIMPROVE are optional (a repo with nothing for them sees "not configured", never blocked); HX-COVERAGE is required | A repo with no `package.json`, startup host, packages or test results must not be blocked |
| B8 | Lock table | HX-BOTPR and HX-SELFIMPROVE always block; HX-COVERAGE and HX-FLAKY may warn for ever | The guard and the misuse check must never warn; coverage and flaky tests are reports for people |
| B9 | Beta channel and Dependabot | One Dependabot template for both channels, no ignore rule | Dependabot never proposes a pre-release to a stable pin (its source: a pre-release is offered only to a ref that is itself a pre-release), an ignore rule cannot express "all betas" and on the beta channel it would hold back the final release. WF-01, WF-02 and HX-VERSIONS refuse a beta pin on the stable channel |
| B10 | A rollback pull request | Opened with the harness App (so the gate runs on it); HX-BOTPR accepts it only when it is exactly GitHub's revert of that merge commit; a person reviews and merges it. A rebase merge cannot be proven and stays a FAIL for a person | A revert can delete tests, which would otherwise read as weakening |
| B11 | npm audit registry | Pinned to the public registry, so a repo's own registry setting cannot answer with an empty report | Trade-off: names and versions of private-registry packages go to the public audit endpoint, as `npm audit` does by default |
| B12 | Licences of npm packages | Read from the lock file the pull request carries, not checked against the registry; NuGet licences come from the restored packages | A changed licence field shows in the lock file diff a reviewer reads |
| B13 | A restore failure on a Dependabot pull request | Counted as fixable (a build break); the "failed twice" rule (one re-run first) absorbs most network blips | No reason code tells a network error from a version conflict |
| B14 | The agent pull request's draft runs | An agent pull request always runs the full gate, draft or not (author type Bot, or a login in `HARNESS_FULL_DRAFT_AUTHORS` or `HARNESS_AGENT_LOGINS`). Side effect: a developer's own Copilot draft pull requests get the full gate too | Selecting full is stricter, so nobody gains by it |
| B15 | Organisation repos and the Copilot CLI | No `HARNESS_SI_COPILOT_TOKEN` needed on an organisation's repo (the workflow token with `copilot-requests: write`) | Fewer secrets |
| B16 | Where HX-SELFIMPROVE runs | In the repo nightly every night (optional, locked), not in the self-improvement workflow, whose jobs are all skipped while the switch is off. Off with nothing found is "not running" (`self_improve_off`), never a pass; activity looks back at most 26 hours and never before the switch went off | Misuse while switched off is exactly what it must see. Deviates from the plan table, which placed it in the self-improve workflow |
| B17 | HX-COVERAGE with a private harness repo | The harness image ships the harness's reusable workflows (`/harness/workflows`); the release checks they match the commit. No readable copy is ERROR `harness_workflows_unreadable` (not "not run": a skip must never look like a pass) | A product repo's job token can never read another private repo |

## 4. Known limits accepted for 4.0.0

| Limit | Effect | Where it is tracked |
|---|---|---|
| A private harness repo | WF-01's release check cannot read the harness releases with the job token and is ERROR. HX-COVERAGE is not affected: the harness image ships the harness's workflows (an image built before that is ERROR `harness_workflows_unreadable`) | [TO-CONFIGURE.md](TO-CONFIGURE.md); decide before installs move to a private harness repo |
| Engine `runner` has no network limit | An injected agent could send repo source out | Use `cloud-agent` for sensitive private code, or an egress-limited runner later |
| Undocumented Copilot cloud agent behaviour | Run approval by API, `@copilot` comments by a token user, accepted model ids, the author login of agent pull requests | Live checks in [TO-TEST.md](TO-TEST.md); `runner` does not depend on them |
| The coverage detector does not evaluate job and step `if:` conditions, product Semgrep rules passed through a variable, the harness area (a check with no test or plant) or changed-line coverage | A gap can be missed (a job switched off by a variable still counts) or shown when a product rule covers it | [SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md), "Later" |
