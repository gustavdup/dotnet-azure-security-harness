# Testing the harness: the release test suite

One set of tests, run the same way after every change and before every release. It proves that
the harness still stops what it was built to stop (planted attacks end BLOCKED, never BYPASSED),
that good code still passes, and that the live parts on GitHub and Azure still work on a test
install. Tiers T1, T2 and T7 are offline and scripted; T3 to T6 run against a test product repo
and a test Azure install, and ask the owner before every step that changes or posts anything.

Never point a live tier at a real product repo or a production install: the drills push
throwaway secrets and keys, and the Azure drills create and delete resources.

## The tiers

| Tier | What it proves | How to run | Pass | Time | Cost | When |
|---|---|---|---|---|---|---|
| T1 unit suites | Every harness module, the workflows' wiring, the docs tables and the public-content rules behave as tested | `harness/validate/release-suite.sh --tier T1` (the three pytest suites HX-SELFTEST runs) | 0 failed in all three suites | about 7 min | none | every pull request (HX-SELFTEST), every release |
| T2 planted scenarios | Each attack the harness was fixed for is still stopped, and each control still passes | `harness/validate/release-suite.sh --tier T2 --jobs 3`; quick form `--quick` | every scenario in `harness/validate/plants/manifest.yml` ran; plants BLOCKED, controls OK, 0 BYPASSED; only the listed known issues may differ; the tree is unchanged afterwards | quick: 1 min; full: about 1 hour with 3 workers | none (local Docker) | quick: every pull request that touches `harness/` or `.github/`; full: before every release and after a scanner image or workflow change |
| T3 GitHub drills | The released gate on a real pull request: secrets, keys, injection, packages, NuGet Audit switched off, a missing authorization attribute, unsafe infra, a broken build, tampering, workflow changes, draft and ready, a fake "Final verdict", the code scanning rule, a public key control; the ruleset, Dependabot, the comment and GH-ACCESS | `harness/validate/live/drills.sh --repo OWNER/TEST-APP --execute` (`--preview` plants locally first) | every drill row PASS (a FAIL drill fails with the expected check named; a control passes) | about 1 hour (18 drills), mostly waiting | Actions minutes on the test repo (free on a public repo) | every release, after T5, on the test app moved to it |
| T4 Azure checks | Rows arrive, the dashboards run and show data, the alert rules are deployed and on, notify records each delivery; fire drills on a throwaway install | `harness/validate/live/azure.sh ... --read-only`; fire drills `--execute --drill-config FILE` | A1 to A5 and A7 PASS; each fire drill alert seen | read-only: 2 min; drills: 1 to 2 days of waiting | read-only: none; drills: about USD 0.25 a day while the throwaway group exists | read-only: every release and after an Azure change; drills: each release that changes alert rules or the results schema |
| T5 release | The release is the reviewed main commit plus the image pins, built by the release workflow, attested, verifiable by anyone | `harness/validate/live/release.sh --repo OWNER/HARNESS --version X.Y.Z --execute` | R0 to R6 PASS (`releasecheck verify` exits 0, `gh attestation verify` passes) | about 30 min with the approvals | none | every release |
| T6 upgrade and fresh install | A product repo moves from the last release by the CHANGELOG steps alone; a new install from SETUP-GUIDE alone works; both tear down cleanly | `harness/validate/live/upgrade.sh upgrade ...` and `... fresh ...` | U2 and U6 PASS, smoke checks green; fresh install: F1 PASS, smoke green, teardown done | upgrade: 1 hour; fresh: half a day | fresh: a throwaway resource group for a day | upgrade: every release; fresh: every minor release, and after a SETUP-GUIDE or `setup.sh` change |
| T7 docs | Every relative link and anchor in every Markdown file opens; no em or en dash; no denied name in public text | `harness/validate/release-suite.sh --tier T7`; set `HARNESS_DOCS_DENYLIST` to a names file kept outside the repo | links, dashes and denylist PASS | seconds | none | every pull request with docs, every release |

`release-suite.sh` with no `--tier` runs T1, T2 (full) and T7 and prints one summary; it exits 0
only when all three pass. A `--quick` run is never a release pass.

## Release checklist

In this order. Record each result (the summaries and logs) in the release pull request.

1. On the release commit on `main`: `harness/validate/release-suite.sh --jobs 3`. T1, T2 (full)
   and T7 PASS. Keep `summary.txt`.
2. T5 steps R0 to R2 with `--read-only` (VERSION, CHANGELOG, preflight).
3. T5 R3 to R6 with `--execute`: build, the owner's tag, publish, verify.
4. T6 upgrade on the test app to the new release (U1 to U7), with Azure.
5. T3 drills on the upgraded test app, then T4 `--read-only` on its install.
6. T4 fire drills and T6 fresh install, when the release changes alert rules, the results
   schema, `setup.sh` or SETUP-GUIDE.
7. Close every drill pull request, delete the drill branches, tear down throwaway groups and
   repos. Update `harness/docs/TO-TEST.md` with what the release proved live.

## Automated and manual

| Part | Automated | Manual (a person) |
|---|---|---|
| T1, T2, T7 | all | none |
| T3 | planting, pushing, opening, waiting, reading the verdict and the comment, verify, close and delete | each push, pull request and close is confirmed by the owner; reading comments in full (R3); billed minutes of draft runs; the collaborator change for GH-ACCESS |
| T4 | A1 to A5 queries and rule lists; A7 planted rows through the alert rules | Grafana filters and header links; the fire drills' waiting and alert history; Teams once connected |
| T5 | preflight, verify, attestation, starting the runs | approving each run in the `harness-release` environment; the tag (repo admin) |
| T6 | ruleset plan, verify, the caller pins, the pull request | the code and settings changes the CHANGELOG lists; merging; a fresh install by the guide; deleting a throwaway repo |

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
| `watch1.py`, `watch2.py` | watch | advisory watch and nightly: KEV on a baseline run, lost state, redirects, oversize feeds, revised advisories, KEV spelling, overdue and unreadable alerts | nothing |
| `states.py` | states | the BASELINE state: who may report it, that it never hides a FAIL, and the GH-ACCESS baseline marker | nothing |
| `pipeline.py` | pipeline | result files and file names with line separators, `app.yml` values that reach the job environment, the archive digest, alert routes, the key allowlist, NuGet listing problems, a missing stack manifest, probe rows sent as PASS | nothing |
| `guards.py` | guards | WF-01 top-level permissions, the harness pin of a caller, `run-local.sh` app values and stale reports, analyser silencing the audit cannot read, slot basic auth | nothing (command stubs) |
| `release.py` | release | the release flow: verify and preflight, pins in the release commit, image tag order, verify before the tag push | nothing (a fake GitHub API) |
| `notify.py` | notify | notify delivery per channel and its retries, routes, the advisory watch to Azure chain, estate checks EST-01 and EST-04, the heartbeat, package read rights | nothing (fake posters) |
| `azsetup.py` | azsetup | `azure/setup.sh` and its teardown keep a repo's own `AZURE_*` variables | nothing (the stub `az` and `gh` of the unit tests) |
| `collect.py` | collect | a forged pr-gate run archive read by the collector: unsafe members, rows that could raise alerts, a forged PASS | nothing |
| `run.py`, `manifest.yml` | all | runs the suites, compares with the manifest, prints the summary | |

The simulated product repo is built from this tree every run: `fixture-app/`, the settings
templates as `.harness/`, the caller templates pinned to a placeholder, the Dependabot template.
Dates in a scenario's `.harness` files move with the run date, so windows and suppression caps
stay valid. A scenario that cannot run is ERROR and fails the suite; a scenario the manifest does
not list fails it too.

Only the product's own `.harness` dates move. Dates in the tree's own settings (for example the
switch date in `harness/config/locked-rules.yml` that the PR-02 scenarios depend on) do not: when
such a date passes, a scenario can change outcome for that reason alone. Read a new WRONG or
UNEXPECTED row with that in mind, and move the scenario with the setting.

Add a scenario with every security fix: the plant in the right suite, its name in `manifest.yml`,
and a run that shows it BYPASSED before the fix and BLOCKED after.

Known issues (allowed another status, each with the TODO row that closes it) are listed under
`known_issues` in `manifest.yml`.
