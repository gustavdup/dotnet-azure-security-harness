# Testing the harness: the release test suite

One set of tests, run the same way after every change and before every release. It proves that
the harness still stops what it was built to stop (planted attacks end BLOCKED, never BYPASSED),
that good code still passes, and that the live parts on GitHub and Azure still work on a test
install. Tiers T1, T2 and T7 are offline and scripted, and T8 (Integrity add-on) is scripted on Linux; T3 to T6 run against a test product repo
and a test Azure install, and ask the owner before every step that changes or posts anything.

Never point a live tier at a real product repo or a production install: the drills push
throwaway secrets and keys, and the Azure drills create and delete resources.

## The tiers

| Tier | What it proves | How to run | Pass | Time | Cost | When |
|---|---|---|---|---|---|---|
| T1 unit suites | Every harness module, the workflows' wiring, the docs tables and the public-content rules behave as tested | `harness/validate/release-suite.sh --tier T1` (the three pytest suites HX-SELFTEST runs) | 0 failed in all three suites | about 7 min | none | every pull request (HX-SELFTEST), every release |
| T2 planted scenarios | Each attack the harness was fixed for is still stopped, and each control still passes | `harness/validate/release-suite.sh --tier T2 --jobs 3`; quick form `--quick` | every scenario in `harness/validate/plants/manifest.yml` and `manifest.d/*.yml` ran; plants BLOCKED (WARNED where the scenario declares a warn window), controls OK, 0 BYPASSED; only the listed known issues may differ; the tree is unchanged afterwards | quick: a few minutes on a laptop (the HX-SELFTEST part about 30 s on a runner, in parallel); full: about 1 hour with 3 workers | none (local Docker) | every quick suite except `baseline` runs in HX-SELFTEST on every pull request (`harness/tests/test_400_fxr7_o_plants.py`, the suites in parallel), so a stale plant or control fails the pull request that makes it stale; `baseline` (about 3 min) runs in `--quick` and the full T2; the full T2 (with the Docker `gate` suite): before every release and after a scanner image or workflow change |
| T3 GitHub drills | The released gate on a real pull request: secrets, keys, injection, packages, NuGet Audit switched off, a missing authorization attribute, unsafe infra, a broken build, tampering, workflow changes, draft and ready, a fake "Final verdict" (D12 from a job with `checks: write`; D19 from a workflow on another branch), the code scanning rule, a public key control; the ruleset, Dependabot, the comment and GH-ACCESS | `harness/validate/live/drills.sh --repo OWNER/TEST-APP --execute --confirm-once` (`--preview` plants locally first) | every drill row PASS (the run's own `verdict.json` shows each expected check, matched by its whole id, with the expected outcome; a control passes); exit 0, never 4 | about 1 hour (19 drills), mostly waiting | Actions minutes on the test repo (free on a public repo) | every release, after T5, on the test app moved to it; since 4.0.0 also monthly by `drills.yml` (below) |
| T4 Azure checks | Rows arrive, the dashboards run and show data, the alert rules are deployed and on, notify records each delivery; fire drills on a throwaway install | `harness/validate/live/azure.sh --subscription SUB --resource-group RG --workspace NAME --read-only [--expect-estate] [--estate-repo OWNER/REPO]`; fire drills and the split drill `--execute --drill-config FILE` | A1 to A5, A7 and A8 PASS, and the EST-08 check; each fire drill alert seen; A9 (the split drill) PASS | read-only: 2 min; drills: 1 to 2 days of waiting | read-only: none; drills: about USD 0.25 a day while the throwaway group exists | read-only: every release and after an Azure change; drills: each release that changes alert rules or the results schema |
| T5 release | The release is the reviewed main commit plus the image pins, built by the release workflow, attested, verifiable by anyone | `harness/validate/live/release.sh --repo OWNER/HARNESS --version X.Y.Z --suite-summary SUMMARY --execute` | R0 to R6 PASS (`releasecheck verify` exits 0, `gh attestation verify` passes); R7 (the pin reaches the product repos) is a manual step | about 30 min with the approvals | none | every release |
| T6 upgrade and fresh install | A product repo moves from the last release by the CHANGELOG steps alone; a new install from SETUP-GUIDE alone works; both tear down cleanly | `harness/validate/live/upgrade.sh upgrade ...` and `... fresh ...` | U2 and U6 PASS, smoke checks green; fresh install: F1 PASS, smoke green, teardown done | upgrade: 1 hour; fresh: half a day | fresh: a throwaway resource group for a day | upgrade: every release; fresh: every minor release, and after a SETUP-GUIDE or `setup.sh` change |
| T7 docs | Every relative link and anchor in every Markdown file opens; no em or en dash in any tracked file; no denied name in public text | `harness/validate/release-suite.sh --tier T7`; set `HARNESS_DOCS_DENYLIST` to a names file kept outside the repo. Without it T7 FAILS: the names were not checked. A `--quick` run skips only the names check and prints "names NOT checked" | links, dashes and denylist PASS | seconds | none | every pull request with docs, every release |
| T8 sentinel canaries (Integrity add-on only) | The sentinel reports each of three canary weakenings by its own row, and the sandbox holds (no network, no environment, no Docker socket, read-only code) | `harness/validate/release-suite.sh --tier T8` on Linux with bubblewrap and Docker | every canary weaker by its own row; the sandbox tests PASS | about 10 minutes | none | every release; by hand on a pull request that changes the sentinel (not run there automatically yet) |

`release-suite.sh` with no `--tier` runs T1, T2 (full) and T7, plus T8 where the Integrity add-on is
installed (`harness/validate/sentinel/` exists), and prints one summary; it exits 0 only when all of
them pass. `--tier T8` in a tree without the add-on FAILS ("the Integrity add-on is not installed
here"). A `--quick` run is never a release pass.

**Exit codes of the live runners** (`drills.sh`, `azure.sh`, `release.sh`, `upgrade.sh`, 3.4.0):
0 every step ran and passed, 1 a step failed, 4 INCOMPLETE: a step was held or skipped, or
nothing passed at all (for example `--execute` with no terminal, or an owner who typed "skip"
everywhere; a read-only run that records no PASS also ends 4). Never read 4 as a pass.

## Release checklist

In this order. Record each result (the summaries and logs) in the release pull request.

1. On the release commit on `main` (the tagged commit itself: T2 takes the approved harness
   source from the pinned image reference, or from `--source`, and always uses the local fake
   image): `HARNESS_DOCS_DENYLIST=<names file> harness/validate/release-suite.sh --jobs 3`. T1,
   T2 (full) and T7 PASS, with the names checked. "Suite PASS on the release commit" is a
   release step: keep `summary.txt`.
2. T5 steps R0 to R2 with `--read-only` and `--suite-summary <summary.txt from step 1>`: R0 checks that summary is a full pass on the release commit (without it R0 is a manual step), R1 checks VERSION and CHANGELOG, R2 runs the preflight.
3. T5 R3 to R6 with `--execute`: build, the owner's tag, publish, verify. R7 (manual): the Dependabot pull request that moves the callers to the new release passes its gate on the test app.
4. T6 upgrade on the test app to the new release (U1 to U7), with Azure.
5. T3 drills on the upgraded test app, then T4 `--read-only` on its install.
6. T4 fire drills and T6 fresh install, when the release changes alert rules, the results
   schema, `setup.sh` or SETUP-GUIDE.
7. Close every drill pull request, delete the drill branches, tear down throwaway groups and
   repos. Update `harness/docs/TO-TEST.md` with what the release proved live.

## Automated and manual

| Part | Automated | Manual (a person) |
|---|---|---|
| T1, T2, T7, T8 | all | none |
| T3 | planting, pushing, opening, waiting, reading the verdict and the comment, verify, close and delete | each push, pull request and close is confirmed by the owner; reading comments in full (R3); billed minutes of draft runs; the collaborator change for GH-ACCESS |
| T4 | A1 to A5 queries and rule lists; A7 planted rows through the alert rules (VPN rules too); A8 the parts, tags and deployment names | Grafana filters and header links; the fire drills' waiting and alert history; Teams once connected |
| T5 | preflight, verify, attestation, starting the runs | approving each run in the `harness-release` environment; the tag (repo admin) |
| T6 | ruleset plan, verify, the caller pins, the pull request | the code and settings changes the CHANGELOG lists; merging; a fresh install by the guide; deleting a throwaway repo |

**T3 in detail (3.4.0).** The judge (`harness/validate/live/drill_judge.py`) reads each run's own
`verdict.json` (the artifact `harness-run-pr-gate-<run id>`): every expected check id must be a row
with exactly that id (PR-04 is not PR-04-KEYS) and the expected outcome, BLOCK for `FAIL` and
`DRAFT-FAIL`, ERROR for `ERROR`. The pull request comment is a second check, read only above its
"All checks" table. The verdict job's conclusion comes from the Actions jobs of the pr-gate run,
not the check list, so a planted "Final verdict" check (D12) cannot be judged. `--confirm-once`
prints the whole plan and asks once, on the terminal (`/dev/tty`); with no terminal, or any answer
but `yes`, nothing runs and the exit is 4. A step the plan does not name still asks one by one, and
a manual pass or fail step still asks. `--approve-for OWNER/REPO` (with `--execute`; it implies
`--confirm-once`) answers the printed plan yes without a terminal, so an unattended agent can run the
drills on the test app. Only the steps that plan names run: any other change step is refused (HELD
and logged), never answered yes.
It is refused (exit 2, nothing run) unless the value equals `--repo`, the repo's default branch has
`.harness/drill-target.yml` with `disposable_test_repo: true` and `repo: OWNER/REPO` naming that
repo, and the repo is neither the harness repo the script runs from nor a copy of the harness. The
log and the summary say "owner approval given by --approve-for for test repo OWNER/REPO
(non-interactive)". Manual steps are never approved: without a terminal they are HELD, so such a
run ends 4 until a person records them; with a terminal the person at it is asked for pass, fail or
skip. The approved plan includes dispatching the nightly on the test repo (R4), the same run the
schedule makes every night, so it can post to that repo's alert routes. The clean-up closes only the
pull requests and deletes only the `drill/*-<stamp>` branches this run made (kept in fresh per-run
files, never read from an earlier run's log), and never the default branch. `azure.sh` and the
other runners have no such option. D19 posts a fake "Final verdict" from a workflow on another
branch, (a) on a `[skip ci]` head with no gate run and (b) after the red gate run was deleted, and
records whether GitHub lets the pull request merge. A FAIL "F-NEW-1 CONFIRMED" means GitHub
accepted the fake: that is the finding, not a harness fault, and GH-GATEPROOF is the detection.
Any other merge state is a manual step: read the merge box yourself ("Final verdict" still
required is a pass; shown as passed with only other rules blocking is confirmed). Expect D17 to
need ERROR for PR-01-CA and PR-06; watch D07, D10 and D14 in a first run: the stricter judge fails a
drill whose expected id has a different outcome.

**Scheduled drills (4.0.0).** `.github/workflows/drills.yml` in the harness repo runs T3 on the 3rd
of each month (and by hand, input `only` for some drills) on every test repo in the variable
`HARNESS_DRILL_REPOS`, with the fine-grained token `HARNESS_DRILL_TOKEN` of the environment
`harness-drills` (Contents, Pull requests and Workflows write, Actions and Metadata read, on the test
repos only). Each repo must carry `.harness/drill-target.yml`. The job runs
`drills.sh --execute --scheduled --approve-for OWNER/REPO --rows FILE`: `--scheduled` leaves out every step only a
person can judge (D13, D19, the D11 minutes step, R1 to R4), and `--rows FILE` writes one row per
drill (`drill_judge.py record`), sent to Azure as `DRILL-<id>` rows; a drill that was not blocked
turns the run red and raises SI-5. `--estate-repo OWNER/HARNESS` adds the read-only estate drills
E01 to E03 (the newest `estate-github`, `estate-azure` and `estate-watch` runs;
`drill_judge.py estate`). The rows and logs are kept in the artifacts `harness-drills-<run id>-<attempt>` and
`harness-run-drills-<run id>-<attempt>`. A run stopped by its 240-minute limit can leave drill pull
requests open: close them by hand.

**T4 in detail (3.4.0).** `azure.sh` is read only with `--read-only` (az show, list and query). It
needs Reader on the group and the subscription and the az extension `resource-graph`.
`--workspace` takes the workspace name, not its id (a GUID or resource id is refused with that
message). It checks per part: without `--expect-estate` a missing Azure and Entra part is a note,
not a failure (a team may not install it).
- A1 checks every repo in the deployed missed-run rules' expected list (and every repo with rows)
  against its own limit: `repo-nightly` 26 hours, `repo-watch` 10 hours, 30 hours for a daily-watch
  repo, and the three estate jobs of the repo named by `--estate-repo`.
- A2 needs the newest collector marker per repo and source to be PASS.
- A3 reads the rule lists from `harness/azure/setup-questions.json` and the deployment parameters,
  checks every rule of each part (core and notify, github, Azure and Entra, the VPN kit when
  `harness-estate-vpn` exists), the escalation rule, its run-failed alert and its Logic App receiver
  when escalation is installed, that every action group has a receiver, drift against the
  `harness-<step>-drift` records, and that W-4c is an Activity Log alert.
- A5 opens the four dashboards (Azure and Entra only with the estate part);
  `harness/validate/live/panel_queries.py` runs every panel query, the Resource Graph panels too.
- A7 sends planted rows through the alert rules: `rules_kql.py` reads each rule from its part's
  template (`--print` shows them all) and plants the estate jobs rule, W-4 (a Tags API write never
  pages) and page-not-acknowledged; `vpn_kql.py` runs planted sign-ins through every VPN rule and
  made-up FortiGate and Entra rows through each parser (when `harness-estate-vpn` exists).
- A8 (3.4.0): every harness resource carries the `harness-part` tag (else FAIL: an install from
  before 3.4.0, install fresh), the deployments are `harness-<step>`, and the four dashboards exist.
- The EST-08 check reads the exports the same way the `estate-azure` job does.
- Self-improvement (4.0.0): `rules_kql.py` plants rows through SI-1 to SI-5 (P-SI1 to P-SI5 and the
  week rule P-SI3w, each with its control C-SI1 to C-SI5 and C-SI3w that must not fire), and
  `panel_queries.py --si-plants` runs the "Self-improvement" health panel queries against planted
  rows (`--print-si` prints them and runs nothing). Both need results table schema 4.
- `--execute` with `--drill-config` adds the fire drills (A6) and the split drill (A9: plan all,
  upgrade never writes the Azure and Entra part, teardown github keeps it) on a throwaway group.
  Every setup run there pages the drill contact once through W-4.

Each live runner has three modes: `--dry-run` (the default: prints every step), `--read-only`
(runs only steps that change nothing) and `--execute` (asks the owner to type yes on the
terminal before each step that changes GitHub or Azure or posts anything).

## T2 in detail

`harness/validate/plants/`:

| File | Suite | What it plants | Needs |
|---|---|---|---|
| `gate.py` | gate | pull requests through the pr-gate jobs: scanner ignores and inline markers, forged results and seals, workflow changes, rollout values the lock table refuses, analyser silencing, Semgrep blind spots, draft mode, comment injection | Docker, the scanner images, `mcr.microsoft.com/dotnet/sdk:10.0` |
| `wfrun.py`, `shims/`, `bashenv.sh` | gate | runs the tree's own `pr-gate.yml` steps locally with a fake harness image | as above |
| `baseline.py`, `fakegh/`, `fixtures/baseline/` | baseline | repo-baseline verify and apply against a recorded repo: ruleset conditions, the floor, approvals, the status check source app, CODEOWNERS ownership | nothing |
| `watch1.py`, `watch2.py`, `watch3.py` | watch | advisory watch and nightly: KEV on a baseline run, lost state, redirects, oversize feeds, revised advisories, KEV spelling, overdue and unreadable alerts; `watch3.py` (3.4.0): the repo nightly's fixes (dismissed alerts, code scanning pages, heartbeat branch, TFM, EST-04 records) and the watch clock | nothing |
| `states.py`, `gateproof_n.py` | states | the BASELINE state: who may report it, that it never hides a FAIL, and the GH-ACCESS baseline marker; `gateproof_n.py` (3.4.0): the GH-GATEPROOF scenarios (a merge with no real gate run, fake checks, the quiet night) | nothing |
| `pipeline.py` | pipeline | result files and file names with line separators, `app.yml` values that reach the job environment, the archive digest, alert routes, the key allowlist, NuGet listing problems, a missing stack manifest, probe rows sent as PASS | nothing |
| `guards.py` | guards | WF-01 top-level permissions, the harness pin of a caller, `run-local.sh` app values and stale reports, analyser silencing the audit cannot read, slot basic auth | nothing (command stubs) |
| `release.py` | release | the release flow: verify and preflight, pins in the release commit, image tag order, verify before the tag push | nothing (a fake GitHub API) |
| `notify.py` | notify | notify delivery per channel and its retries, routes, the advisory watch to Azure chain, estate checks EST-01 and EST-04, the heartbeat, package read rights | nothing (fake posters) |
| `azsetup.py` | azsetup | `azure/setup.sh` and its teardown never touch a repo's own `AZURE_*` variables (4.0.0: the harness writes `HARNESS_AZURE_*`); the 3.4.0 split: an upgrade with the Azure and Entra part installed writes nothing of it (P-U1), `teardown github` keeps its rules (P-T1) | nothing (the stub `az` and `gh` of the unit tests) |
| `collect.py` | collect | a forged pr-gate run archive read by the collector: unsafe members, rows that could raise alerts, a forged PASS | nothing |
| `run.py`, `manifest.yml`, `manifest.d/*.yml` | all | runs the suites, compares with the manifest, prints the summary. `run.py` merges every `manifest.d/*.yml` (one file per build group, 4.0.0) into `manifest.yml`; a suite or scenario named twice is refused | |

4.0.0 suites (all offline and in process, so a `--quick` run includes them; scenario counts as
built):

| Script | Suite | Scenarios | What it plants |
|---|---|---|---|
| `si_foundation.py` | si-foundation | 6 | the self-improvement switch read before every write, the fake GitHub it is tested against |
| `si_injection.py` | injection | 9 | untrusted text (Dependabot bodies, commit messages, issue text, tool output) trying to steer an AI role, unlock a task or publish hidden text |
| `si_runner.py` | runner | 9 | engine `runner`: patches the push job must refuse (locked paths, binaries, symlinks, secrets, size) and a code job that sees a write credential |
| `si_cloud_agent.py` | cloud-agent | 8 | engine `cloud-agent` against a fake Copilot API: held runs approved only after the guard, a token owner who approves |
| `si_limits.py` | si-limits | 16 | the start policy, the go-ahead (who may give it, an edited issue), the per-issue and global limits, the raise labels |
| `si_loop.py` | si-loop | 12 | iterate until green: the same failure twice, infrastructure after one re-run, the AI review rounds, the final run on the ready pull request |
| `c2_issues.py` | c2-issues | 12 | one issue per root cause, snooze and dismiss (who may, the locked classes), finding issues |
| `d1_coverage.py` | coverage | 9 | synthetic repos that gain something their gate does not look at (for example Go source or Terraform files), each with a control where the coverage is on |
| `si_signals.py` | si-signals | 15 | a failing Dependabot pull request (fixable, vulnerable, flaky, infrastructure, red main), flaky tests, deprecations |
| `g1_botpr.py` | botpr | 30 | HX-BOTPR: agent pull requests that touch a locked path, step outside their category, weaken a check, have no go-ahead or no task; the exact revert |
| `w1_workflow.py` | si-workflow | 14 | the self-improvement workflow and its caller as WF-01 judges them (permissions, secrets only in the environment, `pull_request_target` only there) |
| `jsgate.py` | jsgate | 27 | PR-01-JS on recorded audit output: runtime and build-only packages, suppressions by GHSA id, a registry that answers nothing, yarn settings that run repo code or hide packages (any YAML spelling), a proxy in the repo settings |
| `startup_smoke.py` | startup | 17 | PR-10 and EST-10: `run_on` from the event payload only, a skip is "not run", a host that does not start |
| `licgate.py` | licences | 21 | PR-11 from synthetic SBOMs and a synthetic NuGet packages folder: copyleft, denied, unknown, suppressions |
| `n4_policy.py` | n4-policy | 13 | PR-04 findings by fingerprint, the PR-02 per-finding exception, `gates.<id>.enabled: false` (refused for the locked classes, counted from the base commit) |
| `fx1_si_off.py` | si-off-watch | 11 | HX-SELFIMPROVE in the nightly while self-improvement is off: an agent pull request opened or pushed to, a task issue opened or worked, a label added by the harness App (plants); a repo with no settings, a person's snooze, a finding issue, a team's own Copilot pull request (controls) |
| `fx1_coverage_image.py` | coverage-image | 3 | HX-COVERAGE in a product repo reads the harness workflows the image ships; an image without them is ERROR `harness_workflows_unreadable` |
| `rb_release_beta.py` | release-beta | 15 | beta releases: the tag form, the branch it is cut from, a beta pin on the stable channel |
| `sf1_flow.py` | sf1-flow | 8 | the self-improvement flow: the pull request marked ready by the App (not the workflow token), a failed code call that must hand the task to a person, no plan no start, a second start before any pull request, an AI plan line that widens a `harness-fix` scope, secret files sent or readable by the Claude tools. One scenario runs the real commands (`sf1_world.py`: a local git origin, the fake GitHub, the fake provider scripted from a file) |

The simulated product repo is built from this tree every run: `fixture-app/`, the settings
templates as `.harness/`, the caller templates pinned to a placeholder, the Dependabot template.
Dates in a scenario's `.harness` files move with the run date (UTC), in the base commit and the
pull request alike, so windows and suppression caps stay valid and a pull request changes only what
its plant changes. A scenario that cannot run is ERROR and fails the suite; a scenario the manifest does
not list fails it too.

Only the product's own `.harness` dates move. Dates in the tree's own settings (for example the
switch date in `harness/config/locked-rules.yml` that the PR-02 scenarios depend on) do not: when
such a date passes, a scenario can change outcome for that reason alone. Read a new WRONG or
UNEXPECTED row with that in mind, and move the scenario with the setting.

Each plant names the exact outcome and reason it tests (3.4.0): a plant stopped for another reason
(a scanner that crashed, a different check, a configuration error) is not BLOCKED, and every listed
expectation must hold, not one of them. `gate.py` expectations are `BLOCK:CID:STATUS:REASON`,
`RESULT:CID:STATUS:REASON`, `CONTROL-FINDS:CID:REASON`, `CTRL-RESULT:CID:STATUS:REASON`,
`ANY:a|b`, `TODAY:offset` and `ROW-WARN:CID`, besides the whole-run forms; a bare check id is
refused. A plant found inside a dated warn window (its row WARN, `ROW-WARN:CID`) prints WARNED, not
BLOCKED, and the summary counts it apart: it still merges until the date (3.4.0; a twin scenario with
the date in the past expects BLOCK). The scanner
controls (`semgrep-control`, `checkov-control`, `nuget-control`, `ca-control-finding`) need FAIL
with at least one finding and report OK or WRONG. Check that a control cannot pass on a dead
scanner: `gate.py --tree . --work DIR --stub-scanner semgrep --only semgrep-control` (likewise
`checkov`, and `dotnet` for `nuget-control` and `ca-control-finding`) must print WRONG. Pull
request scenarios run with their base commit (`wfrun.py --base-sha`, the commit before the
plant), because the gate reads its scope from it. No plant counts an exception as BLOCKED, and a
test scans every plant file for it. `run.py --source` names the approved harness source for the
gate plants when the pinned image reference is not available. `wfrun.py` also takes `--base-ref`
(the pull request's base branch, default `main`), `--default-branch` (default `main`) and
`--var KEY=value` (a repo variable, for example `HARNESS_GATE_BRANCHES`); `gate.py` runs the Gate mode
job before any job that needs it (`NO_MODE` lists the only scenario that leaves it out).

## T1 test files added in 4.0.0

`harness/tests/test_400_*.py`, by build group: `a1` providers, roles and the sanitiser; `a2` engine
runner; `a3` engine cloud-agent; `c1` the go-ahead, the limits, the loop and the health check; `c2`
issues, routing, the backlog report, snooze and dismiss; `d1` coverage and the tool capabilities;
`d2` Dependabot, errors and deprecations, flaky tests; `e1` the examples; `fx1` HX-COVERAGE from the image and HX-SELFIMPROVE in the nightly; `g1` agent-locked paths,
HX-BOTPR, the agent hooks and the weakening detector; `i1` the agent instructions block; `inta` the
integration fixes (the controller, the judge, rollback, the switch, the finding issues switch, the
trust of HX-BOTPR from the base, release); `l1` outcomes and lessons; `n1` to `n4` the new checks and
policy; `r1` the scheduled drills; `rb` beta releases; `w1` and `w2` the workflows and the gate;
`z1` Azure; `z2` setup. `test_400_contracts.py` checks the names every group shares (labels,
variables, secrets, check ids, row fields) in one place.

## Workflow lint (local)

CI (HX-ACTIONLINT) lints every workflow and caller template with the pinned actionlint image. The same run locally, from the repo root:

```bash
docker run --rm -v "$PWD:/repo" -w /repo "$(grep -m1 '^FROM' harness/images/actionlint/Dockerfile | cut -d' ' -f2)" \
  -ignore 'unknown permission scope "vulnerability-alerts"' \
  -ignore 'property "workflow_(repository|sha)" is not defined' \
  -ignore 'unknown permission scope "copilot-requests"' \
  .github/workflows/*.yml harness/templates/caller/*.yml
```

The three ignores are the same as the gate's: GitHub accepts these permission scopes and context
properties, but actionlint does not know them yet.

## Shell script scan (local)

CI (HX-SHELLCHECK, harness repo only) runs ShellCheck from the same pinned actionlint image on every shell
script HX-COVERAGE counts as shell, at `--severity=info` (unquoted variables, SC2086, included). Findings the pull request's base commit
already has are backlog and warn; new ones block (rollout.yml `block-new`). A ShellCheck directive line with a `disable=`
key (in any position) that the pull request adds or changes counts as a new finding. The same run locally, from the repo root:

```bash
ACTIONLINT_IMAGE="$(grep -m1 '^FROM' harness/images/actionlint/Dockerfile | cut -d' ' -f2)" HARNESS_CENTRAL=1 \
  PYTHONPATH=harness/lib python -m harnesslib shellcheck --base-ref "$(git merge-base origin/main HEAD)"
```

## Self-test duration

The harness self-test and T1 grew with 4.0.0. The owner decided not to optimise them in 4.0.0:
measure the real gate and self-test durations once 4.0.0 runs on the test app, then decide. The
selftest job's limit is 40 minutes (4.0.0-beta.5): on 24 Dec 2026 the job took 18 to 23 minutes, too
close to the earlier 30. Its Docker tests run the pinned Gitleaks image that the job pulled from the
ghcr.io mirror (`--pull never`; skipped when the image is not on the machine), never Docker Hub.

Add a scenario with every security fix: the plant in the right suite, its name in `manifest.yml`,
and a run that shows it BYPASSED before the fix and BLOCKED after.

Known issues (allowed another status, each with the TODO row that closes it) are listed under
`known_issues` in `manifest.yml`.
