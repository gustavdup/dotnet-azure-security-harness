# CLAUDE.md

## What this repo is

The central security harness for .NET apps on GitHub and Azure. Product repos call its reusable
GitHub Actions workflows at a pinned release (pull request gate, nightly estate check, advisory
watch, CodeQL, Dependabot auto-merge, manual full scan). The harness code (Python package
`harnesslib`) runs from a container image pinned by digest. The repo also holds the Azure
templates and `setup.sh`, the `repo-baseline` tool, the settings templates a product repo copies,
and all the docs. The version is one line in `harness/VERSION`; every change gets a
`harness/CHANGELOG.md` entry.

## Layout

- `.github/workflows/`: reusable workflows (`pr-gate`, `nightly-estate`, `advisory-watch`,
  `codeql`, `dependabot-auto-merge`, `full-scan`), this repo's own callers (`gate`,
  `full-scan-harness`), `release`, `ghcr-cleanup`, `mirror-scanners`. `.github/CODEOWNERS` guards the gate.
- `harness/lib/harnesslib/`: the code (`__main__.py` is the CLI, one subcommand per gate step;
  `policy.py` lock table; `estate.py`, `gateproof.py`, `guards.py`, `scanners.py`, `notify.py`).
- `harness/config/`: defaults and `checks.yml` (every check, owner, job). `harness/templates/`:
  what a product repo copies (`caller/`, `settings/`, `dependabot/`, `githooks/`).
- `harness/bin/`: job scripts. `setup-job.sh` exports the scanner image pins; `mirror-images.sh`
  copies them to ghcr.io. `harness/images/<tool>/Dockerfile`: one digest pin per scanner.
- `harness/github/pr-gate/<ID>-<slug>/`: files one check owns. `harness/github/advisory-watch/`
  and `harness/github/repo-baseline/`: vendored tools, each with its own `tests/`.
- `harness/azure/`: `setup.sh`, `lib/` (shared helpers), `steps/` (one file per setup command), `core/` (results table and DCR), `notify/` (action groups, Logic Apps), `github/` (harness rules and the GitHub dashboards), `estate/` (Azure and Entra starter kit, team-owned), `dashboards/` (dashboard generator and JSON).
- `harness/tests/`: pytest suite. `harness/validate/`: `release-suite.sh`, `docs_check.py`,
  `plants/` (planted scenarios), `live/` (drills against test repos), `run-local.sh`.
- `harness/docs/`: SETUP-GUIDE, CHECKS, TESTING, TO-CONFIGURE, TO-TEST, SELF-IMPROVEMENT,
  BUILD-NOTES (history), TODO and roadmaps. `fixture-app/`: tiny app the gate runs against here.
  `examples/security-tests/`: model tests, not compiled. `.harness/`: this repo's own settings.

## Running the tests

Python 3.12. Once: `python3.12 -m venv .venv && . .venv/bin/activate && pip install --require-hashes -r harness/requirements.txt -r harness/requirements-dev.txt`.

- Unit suites (the three that HX-SELFTEST runs):
  `(cd harness && python -m pytest -q)`,
  `(cd harness/github/advisory-watch && python -m pytest -q)`,
  `(cd harness/github/repo-baseline && python -m pytest -q tests)`.
- Docs: `python harness/validate/docs_check.py --denylist <names file>` (links, anchors, dashes,
  denied names). No names file fails; `--skip-names` is for development only.
- All offline tiers: `harness/validate/release-suite.sh [--quick] [--jobs 3] [--tier T1,T2,T7] [--out DIR]`.
  T1 = the three suites, T2 = planted scenarios (`harness/validate/plants/run.py`; needs Docker and
  the scanner images unless `--quick`), T7 = docs check. Variables: `PYTHON` (interpreter with the
  dev requirements) and `HARNESS_DOCS_DENYLIST` (names file kept outside the repo). A `--quick`
  run is never a release pass. T3 to T6 (`validate/live/*.sh`) change real GitHub or Azure test
  installs: test repos only, the owner confirms each step, exit 4 means incomplete, not pass.
  The one exception: `drills.sh --execute --approve-for OWNER/REPO` approves the printed drill plan
  without a terminal, only for a repo whose default branch has `.harness/drill-target.yml` naming it
  (`disposable_test_repo: true`). Any step outside the plan is refused; manual steps are never
  approved. Never add that marker file to a repo yourself; the owner does.
  How to run the drills: `harness/docs/TESTING.md`.
- Generated files, never edit by hand: the check tables (`python -m harnesslib.checktable`, with
  `PYTHONPATH=harness/lib`), the dashboard JSON (`harness/azure/dashboards/build_dashboard.py`), the
  repo-baseline samples (`python3.12 harness/github/repo-baseline/make_samples.py`; `--check` to compare).

## Release flow

1. Merge a pull request that sets `harness/VERSION` and adds the CHANGELOG entry. Call the merge
   commit X.
2. On X run `HARNESS_DOCS_DENYLIST=<file> harness/validate/release-suite.sh --jobs 3`. T1, full T2
   and T7 must pass on the release commit; keep `summary.txt` (`release.sh --suite-summary`).
3. Run the `release` workflow with step `build` (waits for approval in the `harness-release`
   environment; preflight checks X, VERSION, CHANGELOG, tag and image are free; the "Scanner mirror"
   step stops if a scanner pin has no ghcr.io copy: run `mirror-scanners` on `main`, then build again).
4. A repo admin runs the tag command from the build summary (pins the image, tags, verifies, pushes
   the tag only). Tags are permanent; a bad release means the next patch version.
5. Run `release` with step `publish`. Then the live tiers per `harness/docs/TESTING.md`.
Details: `harness/README.md` "Releasing the harness".

## House rules

- No em dashes or en dashes in any tracked file (a unit test and `docs_check.py` enforce it). Use a
  colon, a comma or two sentences.
- Plain English. Messages to people say what is wrong, where, and what to write instead. Docs avoid
  jargon; dates in docs are local time.
- Public content has no personal names, company or client names, contact details or location hints
  (example phone country code `1`, region `eastus`, time zone UTC). The denylist is kept outside the repo.
- No secrets, real addresses or real connection strings anywhere. Setup answers stay in the
  gitignored `harness/azure/setup.env`.
- Every check change needs a test, and every security fix needs a plant: the scenario in the right
  `validate/plants/` file, its name in `manifest.yml`, a run that was BYPASSED before the fix and
  BLOCKED after. Each plant names the exact outcome and reason; an exception never counts as BLOCKED.
- A new check or reason updates `harness/config/checks.yml` and `fix-hints.yml`, then regenerate
  `docs/CHECKS.md`; the docs, README and rollout lock table must match the code in the same change.
- A new job that runs `setup-job.sh` must be added to `versions.JOB_IMAGES`, or the scanner mirror
  test fails. A new scanner image gets its `harness/images/<tool>/Dockerfile` pin and a mirror copy.
- Every change adds a CHANGELOG entry, newest first. Version numbers follow the README, "Versions
  and updates" (`harness/README.md#versions-and-updates`): patch for a fix, minor for a new check or
  option, major when a team must change something to keep the harness working. The rule that
  governs until the hand-over is the next one: a release can still carry breaking changes (3.3.1 is
  a patch with a new check and settings changes), and its entry says so at the top and lists them
  under "Breaking changes" and "Upgrading from".
- Breaking changes are allowed until the harness is handed over: no compatibility shims. Refuse
  the old shape with a message that says what to write instead, and list it under "Breaking changes".
- Changes reach `main` through a pull request that passes this repo's own gate and code owner review.
- Do not point live tests, drills or `setup.sh` at a real product repo or a production install.
