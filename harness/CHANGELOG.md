# Harness changelog

The harness version is the one line in `harness/VERSION` (semver). Every job summary, verdict,
history record and dashboard shows it. Add an entry here with every change, newest first.

- **Patch** (1.0.x): a fix that changes no setting and no check result on a clean repo.
- **Minor** (1.x.0): a new check, option or dashboard page. Existing settings keep working.
- **Major** (x.0.0): the team must change a setting, a secret or a repo setting to keep it working.

Until the first hand-over to a product team these rules are relaxed: a release may carry breaking
changes in any position (3.4.0 does), and each one is listed under its "Breaking changes" heading.

## 4.0.0-beta.7 (31 Dec 2026)

The beta group of checks, parts A to E: what a self-improvement agent builds is a beta check that runs
in its own run, only warns and feeds no verdict, until a person graduates it. The D14 registry
(`harness/config/agent-added.yml`, 4.0.0-beta.4) is retired.

### Added
- **The check registry (part A).** `checks.yml` entries gain `mode` (`light` or `full`; pull request
  gate checks declare it, and a test keeps it in step with the jobs the light gate runs), `stage`
  (`core`; the folder decides it) and, on core checks, `warn_until` with `added`. An unlisted check with
  `warn_until` warns until the date, at most 90 days after `added`; a `rollout.yml` line wins, and the
  lock table wins over both.
- Two add-only fragment folders, one check per file named after its id: `harness/config/checks.d/<id>.yml`
  (core, with `workflow`) and `harness/beta/checks.d/<id>.yml` (beta: `stage: beta`, `mode: full`,
  `added`, `issue`, `runner`). A fragment never redefines an id, and a `stage` that does not match its
  folder is a configuration error. A beta check never feeds a verdict: no gate expects it, and its result
  in a gate artifact is refused (HX-RESULTS).
- **The beta run (part B).** `beta.yml` runs the beta checks in a sandbox (no network, no token,
  read-only tree) after the gate passed, on ready pull requests. It is skipped when there is none to run,
  and always in a product repo on the stable channel. It never changes a verdict.
- `pr-gate.yml` output `beta-count`; caller job `beta` (core part `parts/beta.yml`, optional companion).
  Companion fragments may say `optional: true`.
- repo-baseline verify row `ruleset.branch.beta_not_required`; the floor refuses the beta check in
  `baseline.toml`. WF-01 reserves the check name "Beta checks (beta)".
- **Graduation (part D).** `python -m harnesslib.graduate <ID>` (a person's command) moves a beta check
  into core in one change: a module check to `harnesslib` with a core fragment marked `planned: true`
  (a person wires its job), Semgrep rules and Checkov checks into the owning check's rules folder with a
  rule window in `harness/config/rules.d/<ID>.yml`, plants and tests into core folders. It refuses, and
  changes nothing, without an attack plant and a control plant, for a rule id of the wrong shape or one
  core already uses, a target that exists, or a date past the caps. The default warn window is `added`
  plus 56 days. For a Checkov check it says to extend the PR-07 canary.
- `harness/config/rules.d/` (agent-locked, integrity-locked): before its `warn_until`, a graduated
  rule's finding in code the pull request does not change warns (result reason `rule_window`, "(new
  rule, blocks from <date>)"), even in a locked check; a new finding blocks at once.
- **Beta reports (part E).** The nightly notices and the weekly backlog report list each beta check: its
  age, its new findings in 30 days, "ready for a graduation decision" from 56 days after it was added,
  and "no result in 30 days". With no beta check there is nothing.

### Changed
- **An agent's new check is a beta check (part C).** The prompts, the agent instructions and the task
  issue send a new check or rule to new files under `harness/beta/` (`checks.d/<ID>.yml` with
  `stage: beta` and `mode: full`, its module, rules, plants and tests). Open task issues keep their old
  acceptance line until the harness writes them again. HX-BOTPR and the push guard refuse an agent change
  to an existing beta file, or a beta check with another stage or mode or a `warn_until`.
- HX-BOTPR and the push guard (harness repo) refuse an agent change outside `harness/beta/` that adds a
  `checks.yml` entry, a Semgrep rule id in a core rule file, any new file in a core rules folder or the
  Checkov custom-checks folder, a new class in an existing custom check file, or a licence list entry.
- `harness/config/checks.d/`, `harness/config/rules.d/`, `betarun.py` and `graduate.py` are agent-locked.
- New weakening rules: `stage_lowered`, `warn_until_extended` (a date added, moved later, or `added`
  moved later), `full_to_light` and `light_removed`. Removing a beta check (`beta_removed`) is a notice
  only.
- The self-improvement prompts no longer carry the agent-added dates.
- PR-04 declares `mode: light`. Releases from 4.0.0-beta.7 pin 9 workflows (adds `beta.yml`).
- Self-improvement never reads the beta job's conclusion. The judge of an agent's attempt, its ready
  check and the Dependabot route treat a gate run that is red only because of "Beta checks / Beta checks
  (beta)" as green. This applies only when every other job is green and the verdict job succeeded.
- A code scanning job an agent adds gets no hold: its alerts count for EST-07 from its first run. The
  one live hold (the extra python scan of the harness repo, ending 2027-02-17) moved to
  `harness/config/scan-holds.yml` as an exact category with the new key `where: harness`.

### Fixed
- **The baseline plant no longer expires with the calendar**: its recorded CodeQL analysis was dated
  15 Dec 2026, so from 31 Dec the control's `security.code_scanning_recent` row (at most 15 days) failed
  and every Integrity sentinel base run stopped with "the base is not clean". The applied state now dates
  that analysis one day before the run.
- **Self-improvement secret rules catch current token shapes**: the rules that stop a secret from
  leaving the self-improvement runner now find GitHub's current token formats (including the long
  installation token), signed tokens written after a prefix, and Azure keys in connection-string,
  JSON, YAML and command-line form (shared access, account, identifiable and Functions keys, Entra ID
  client secrets), without flagging long names or public signatures. Each match covers the whole
  token, and every rule runs in linear time on large input.

### Breaking changes
- `harness/config/agent-added.yml` (D14, 4.0.0-beta.4) is removed, with no read-only release. A harness
  copy that still has it gets a configuration error naming where each entry goes: a check's date to
  `warn_until` in `harness/config/checks.d/<ID>.yml`, a rule's date to `harness/config/rules.d/<ID>.yml`,
  a scan's hold to `harness/config/scan-holds.yml`.
- An agent's new check or rule never blocks until a person graduates it.
- The result reason `agent_rule_window` is now `rule_window`.

### Upgrading from 4.0.0-beta.6
Follow USING.md, "Upgrading from 4.0.0-beta.6 to 4.0.0-beta.7". In short:
- `install-callers --version 4.0.0-beta.7 --apply` in a person's own pull request. No ruleset change.
- With self-improvement in use in a product repo, run `python -m harnesslib agents-md --write` and merge
  it (new locked paths and the beta rule line); HX-SELFIMPROVE reports `agent_instructions_stale` until
  then.
- A harness copy: delete `harness/config/agent-added.yml` if it is still there, and move each entry a
  person added as above. Re-plan (`/replan`) open self-improvement tasks whose plan writes an
  `agent-added.yml` entry.

## 4.0.0-beta.6 (31 Dec 2026)

### Fixed

- **The harness repo's gate builds and checks its image in a step without the packages token**
  (review b5 A-S4): `gate.yml` ran the pull request's `harness/bin/image-tree-check.sh` inside the step
  that held the packages-write token, and `env -u` kept the token only from the script itself, not from
  the step. The job "Build the harness image (this repo only)" now has two steps: "Build and check the
  image (no token)" builds the image and runs the check with no token in its environment, and "Push the
  checked image" holds the token and runs no file of the checkout (with a fixed shell and `PATH` as
  defense in depth). Both steps still run on one runner, so this is not a job boundary. Job and check names are
  unchanged. Harness repo only; product repos are not affected.
- **Integrity: long pull requests are read in full** for the hidden-character and phrase checks (250
  commits or more).
- **Integrity: a dated warn entry made weaker counts as weakening**: moving it later, removing it, or
  changing it after its definition. Removing a rollout entry is compared with the real default for
  checks the file does not list.
- **The pin check's Dependabot hint** says to open your own pull request from the default branch (with
  `install-callers --version X --apply`) and close the Dependabot one, instead of pushing onto
  Dependabot's branch. Upgrade step 13 of beta.5 below says the same.
- **Self-improvement off**: the nightly health check no longer counts a plain `github-actions[bot]` pull
  request as self-improvement activity; `status` and `doctor` print "credentials: not needed while
  off"; the default install no longer adds the self-improvement callers; the setup guide is updated for
  beta.5.
- **Release notes of 4.0.0-beta.5 corrected** (review b5 C): the beta.5 "Fixed" and "Breaking changes"
  entries say what was wrong and what the fix does, without the inputs that showed each weakness, and
  the limits still open in this release are stated at effect level here and in USING. The upgrade list from beta.4 (here
  and in USING section 11) puts the public-repo `pull_request_target` policy and `unicode-report` before
  the first `repo-baseline plan --apply`, which makes the pin check and the Integrity verdict required at
  once (old steps 15 and 18 are merged into the new step 15, so the list has 18 steps); step 7 gives the
  dashboard revisions this release ships (GitHub dashboards 8 to 12, Azure and Entra dashboard "this
  release 7") and names PR-07-DOCKER as the second new check name; the Copilot cloud agent engine is
  set up with `roles.code.provider: copilot` and a top-level `provider` that is not Copilot.
- **A pull request can no longer loosen a rollout mode for itself** (product repos with their settings
  folder in the repo): on a pull request, every failing check is decided with the base commit's
  `rollout.yml` and with the pull request's, both resolved by the running harness, and it blocks if
  either blocks. A loosening (a later date, `warn`, `block-new` instead of `block`, an entry removed)
  counts from the next pull request after it merges; a stricter mode applies at once. A pull request that
  changes only `.harness/rollout.yml` is judged with its own modes. A base `rollout.yml` that cannot be
  read, or a base entry that does not parse, is judged `block`. The PR comment, the run report and the
  policy job name every mode a pull request loosens; `verdict.json` has `mode_changes` and
  `base_rollout_error`. The base side resolves an agent-added check as `block-new` with its registry
  date, as the head does. The harness repo and team copies of it are not covered: there the modes come
  from the harness's own `harness/config/rollout.yml`, and code-owner review and the Integrity add-on
  are the controls.
- **The vendored Gitleaks defaults no longer hold literal Google API keys**: upstream's 16 test values in
  `PR-04-gitleaks/default/gitleaks.toml` (and, through `install-hooks.sh`, each product repo's
  `.githooks/gitleaks.toml`) opened a secret scanning alert each, and EST-07 then failed. They are now
  TOML strings with the first letter escaped: the same allowlist, no literal key. EST-07 does not count a
  `google_api_key` alert resolved as false positive or used in tests whose first location is one of
  those two files and whose value is one of the 16 upstream test values; one notice names them.
- **HX-COVERAGE #310**: `code-scan-extra.yml` runs CodeQL `actions` on the harness repo's workflows and
  composite actions. Its first run found no alerts, so its alerts count for EST-07 at once.
- **HX-COVERAGE #308** (harness repo only): PR-07 also runs Checkov on `harness/azure` and the
  PR-07-BASICAUTH snippet. Until 2027-02-20 a finding, or a file Checkov cannot parse, in a file the pull
  request does not change warns, and the gate lists the date under "Blocks soon"; one in a file the pull
  request adds or changes blocks; a missing or unknown report is PR-07 ERROR. In this release the scan
  reads every file and reports no finding (next entry).
- **The harness's own Bicep is at zero under PR-07** (harness repo only; follow-up to #308). The
  pinned Checkov (3.4.15) could not parse four templates, so no Checkov check read them: `github/alerts.bicep`
  (comment runs longer than its parser allows), `estate/vpn.bicep` and `estate/alerts.bicep` (`map()`
  lambdas; the deployed-rules output also had an argument starting on a new line with `(`) and
  `estate/vpn-function.bicep` (a string that ends in a backslash, now written `'\u{5C}'`). The
  rewrites deploy the same thing: `github/alerts.bicep` and `estate/vpn-function.bicep` compile to the
  same ARM JSON byte for byte, and the `map()` calls became `for` variables that give the same
  arrays. The steps github-alerts, estate-alerts and estate-vpn get a new revision (5, 6 and 7) because
  their files changed; no Azure redeploy is needed for this release.
  CKV_AZURE_134 (public network access on the optional self-improvement Foundry account) stays: the
  self-improvement jobs call that account from GitHub-hosted runners, which have no private path, so
  `.harness/suppressions.yml` holds it as EX-HARNESS-001 (that one resource, medium, until
  2027-03-27; key auth is off, the workflow identity signs in through OIDC and holds only Cognitive
  Services User, and 4.0.0 only plans the account, it does not deploy it). The entry needs a decision
  before it ends: see the harness repo upgrade steps below. A new test checks that the Bicep avoids the
  syntax the pinned Checkov cannot parse; the gate's own scan runs the real Checkov on every harness
  pull request.
- **Coverage exclusions name their areas** (harness repo only, `harness/config/coverage-exclusions.yml`:
  build-scope, ecosystem, infrastructure, entry-point; default the first two). HX-BOTPR refuses an
  agent's new infrastructure file or source file under an entry that hides it.
- **Self-improvement, coverage tasks close themselves**: when the coverage detector ran cleanly, triage
  closes each open coverage task issue the harness opened whose gap the scan no longer reports (not while
  `harness-working`; at most 10 per run; self-improvement on only). A run whose `app.yml` or solution
  does not load, or that hits the file cut-off, closes nothing.
- **Results redaction masks provider tokens whole**: test assertions, PR comment details and the
  app-start log tail now mask signed tokens, GitHub's long installation tokens and Entra ID client
  secrets as a whole, a value followed by a full stop is masked like any other, and the text is
  masked before it is cut to length.

### Added

- A test fails when any tracked file, or any file `install-hooks.sh` writes, holds a Google, GitHub,
  AWS, Slack or Stripe key format or a private key block, and also Azure key formats (account,
  shared access, identifiable and Functions keys, SAS signatures, Entra ID client secrets), Stripe test keys,
  NuGet and npm tokens, private keys inside JSON strings and GitHub's longer token formats.

### Breaking changes

- None so far. A pull request that adds one lists it here.

### Upgrading from 4.0.0-beta.5

1. Bump the pin with `install-callers --version 4.0.0-beta.6 --apply` (USING section 11).
2. Put a relaxation of a rollout mode, or a renewed date, in a pull request that changes only
   `.harness/rollout.yml`. A loosening mixed with other changes (the upgrade pull request included) is
   judged with the old mode until it merges. If your `rollout.yml` does not list the template's
   `warn-until` lines for PR-01-JS, PR-11 and PR-10 yet, add them in a rollout-only pull request before
   or after the pin bump, not in the same one.
3. After the bump, from the root of the harness clone at the new tag, re-run
   `harness/bin/install-hooks.sh --target ../APP` and commit `.githooks/gitleaks.toml`. Then, in
   Security > Secret scanning, close each of the 16 `google_api_key` alerts on that file as "Used in
   tests". They are upstream Gitleaks test values, not keys, and the next nightly EST-07 lists them in
   one notice. Before the repo runs beta.6 they fail EST-07 open or closed; a repo that cannot wait
   closes them and adds one `secret-scanning:<n>` suppression per alert.

### Upgrading from 4.0.0-beta.5: the harness repo itself

For the repo that holds the harness (and a team's own copy of it). Each step is by hand, by a person
with admin rights.

1. Once this release is on the default branch, close each of the 16 `google_api_key` secret scanning
   alerts on `harness/github/pr-gate/PR-04-gitleaks/default/gitleaks.toml` as "Used in tests"
   (Security > Secret scanning). Until then the nightly EST-07 fails on them, open or closed.
2. Nothing to clear in the harness's own Bicep: PR-07 reads every file and reports no finding. One
   dated exception stays, EX-HARNESS-001 in `.harness/suppressions.yml`: public network access on the
   optional self-improvement Foundry account (CKV_AZURE_134). It ends on 2027-03-27. Before that date,
   decide: renew it in a reviewed pull request (new `created` and `expires`, at most 90 days apart), or
   give the account a private path, set public network access to `Disabled` and remove the entry. From
   2027-03-28 an entry left as it is fails HX-POLICY, and PR-07 reports the finding again, so every pull
   request in the harness repo fails until one of the two is done. A team's own copy of the harness
   carries the same entry and the same date.

## 4.0.0-beta.5 (25 Dec 2026)

### Added

- **HX-SHELLCHECK: ShellCheck on the harness repo's shell scripts** (harness repo only). The selftest
  job and the Full security scan run ShellCheck from the pinned actionlint image (it ships ShellCheck; no
  new image) on every file HX-COVERAGE counts as shell, at `--severity=info` (unquoted variables, SC2086, included). Rollout mode `block-new`:
  a finding the pull request adds blocks; findings the base commit already has warn. A ShellCheck
  directive with a `disable=` key (in any position, such as `# shellcheck shell=bash disable=SC2046`)
  that the pull request adds, changes or moves above other code counts as a new finding. HX-SHELLCHECK's
  own code (`shellscan.py`) is agent-locked. Local run: TESTING.md,
  "Shell script scan (local)". `tool-capabilities.yml` knows ShellCheck, so HX-COVERAGE counts it as a
  code scan that reads shell.
- **Dependabot covers the harness image**: a `docker-harness` entry for `/harness` in
  `.github/dependabot.yml` and its job in `harness/config/updates.yml`. `harness/Dockerfile` is
  `FROM scratch` today, so the job has nothing to update until the image gains a base image. HX-VERSIONS
  shows a docker job whose Dockerfiles are all `FROM scratch` as "nothing to update" (not tracked)
  instead of failing it for having no run; a run that exists and failed still fails.
- **Re-planning** (SI-13, SELF-IMPROVEMENT.md "Re-planning"): every plan the harness publishes is
  recorded with the harness version and the commit it was made for. A person's go-ahead makes a new
  plan, before any code runs, when the plan was made for another harness version, the task stopped on
  it because the AI changed nothing or the guard refused the change, the plan is older than
  `plan_max_age_days`, the detector's latest scan names another scope, or there is no plan. The old
  plan stays on the issue in a collapsed "Earlier plans" block that the code role does not follow, the
  scope the detector saw last is applied, and the go-ahead is taken off (it was for the old plan).
  Only the plan role runs, in the go-ahead's own run.
- **`/replan`**: a comment on a task issue asks for a new plan at any time, also for a plan a person
  wrote. The same people who may give the go-ahead may ask; anyone else gets a reply (one a day each)
  and a misuse row. Each comment counts once, so a re-run of an old run does nothing.
- **Re-planning keeps the counts and the gates**: a task that had started resumes on its new plan
  (attempts, review rounds, spend and minutes count on from the first start; wall time counts from
  the resume only when a person's go-ahead after the published new plan starts it and the plan text
  changed, so a re-plan that gives the same plan back, a policy start or a plain retry resets
  nothing); only a go-ahead given
  after the new plan was published starts it; a scope record comment edited after the harness wrote
  it is not used; a go-ahead with the task pull request open carries on there with the current plan.
  `si-triage` now holds `pull-requests: read` (the re-plan step reads the task pull request).
- **A stop is lifted only by what lifts it**: the stop record decides, not the `harness-needs-human`
  label, so taking the label off no longer lets a go-ahead start a stopped task afresh.
- **The plan role gets the issue's scope and the agent-added registry rules**: the `May change:` line
  the guard holds the change to (not only the detector's paths), and the registry's file, sections,
  keys and dates, with whether the scope includes the registry. A plan for a new scan or rule now
  plans its registry entry, or says that the registry is outside the scope.
- **The self-improvement AI jobs run in a container with one way out**: si-roles, si-code and si-review run
  the AI command line, and every command it runs, in a container whose only way out is an allowlist
  proxy. The proxy allows only the configured AI provider's hosts (`api.anthropic.com` for `claude` and
  `claude-subscription`; the Foundry resource and Microsoft sign-in for `foundry`), never GitHub.
  Checkout, push and comments stay in harness steps outside the container, and each run's job summary
  lists the outbound connections. Packages are fetched before the AI call;
  `egress.package_mirrors` in `.harness/self-improve.yml` lets a person allow a package registry for code
  tasks that add packages. USING, "Outbound limit of the AI jobs".
- **Repo variable `HARNESS_AGENT_RUNNER`** chooses the runner of those three jobs: `ubuntu-latest` (the
  default), `ubuntu-26.04` (the agent image's Ubuntu release) or a `harness-agent-*` label (never on a
  pull request event). Any other value stops the run before an AI call. It prepares the move to
  self-hosted runners in 4.1.
- **Code owners in `repo-baseline`**: `repo-baseline init` asks for the code owners (at least one GitHub
  login with write access, never a bot or an agent), records them and the single-owner fallback in
  `[code_owners]` of `baseline.toml`, and writes a generated block at the end of `.github/CODEOWNERS` for
  the settings folder, `baseline.toml`, `.github/workflows/` and CODEOWNERS itself. Lines outside the
  block are never changed. `repo-baseline code-owners` does the same in a repo set up before (upgrade
  step 15), and `repo-baseline owners-block` writes or checks the block in the harness repo.
- **Two default-branch rulesets**: `repo-baseline plan` keeps the required checks in
  `baseline-default-branch`, which never has a bypass, and puts the approvals, code-owner review and
  last-push approval in a new ruleset `baseline-code-owner-review` (a bypass covers a whole ruleset, so
  the two are apart). With a single code owner and the bypass fallback, that owner is the review
  ruleset's only bypass actor, through a pull request, and the plan warns.
- **GH-BASELINE checks the code owners**: the recorded owners, the generated CODEOWNERS block, no agent
  or bot anywhere in CODEOWNERS, the review ruleset, and every use of its bypass in the last month
  (listed, never a pass).
- **`setup.sh self-improve identity`** (read only) fails when the self-improvement App has the Workflows
  or Administration permission, is a code owner or is a ruleset bypass actor, and when a `copilot*`
  login is a code owner.
- **A second required check, "Integrity verdict (base checked)"** (the Integrity add-on, INTEGRITY.md): after the gate,
  the caller's `integrity-verdict` job reports whether the pull request made the harness or the repo's
  protection weaker. The checks run from the base branch's code, never the pull request's. When the gate
  did not pass it fails with "not run: fix the gate first"; it is never skipped. Drafts report "Draft
  integrity verdict (base checked)", and pull requests into other branches "Branch integrity verdict
  (base checked)". In the harness repo it first checks that the base is the default branch or a branch
  named in `HARNESS_INTEGRITY_BASES`. First checks:
  INT-LOCKS (an agent pull request changes no agent-locked file) and INT-WORKFLOW (the integrity wiring
  of the workflows is intact).
- **INT-UNICODE** blocks hidden bidi controls and tag characters everywhere. It also blocks zero-width
  and other invisible characters in code and agent-read files, and warns on them elsewhere. Zero-width
  joiners and direction marks inside Arabic, Hebrew or Persian text, and inside emoji, only warn. Only
  characters the change adds count.
- **INT-PHRASES** checks added text, new paths, commit messages and the pull request title and body for
  text that addresses an AI. It blocks agent pull requests and warns on a person's.
- **Self-improvement stops a task for a person** (stop record `injection_suspected`) when outside
  content it would give an AI holds hidden characters or AI-addressing text.
- **`python -m harnesslib.integrity unicode-report --tree DIR`** lists what INT-UNICODE would flag in a
  whole tree (upgrade step 14).
- **INT-SETTINGS** (ready pull requests) compares the repo's harness settings, CODEOWNERS and
  `baseline.toml` with the base. An agent pull request that makes any of them weaker is blocked, and so
  is any settings change by Dependabot. A person's gets a notice, and code-owner review applies.
- **INT-BASETESTS** (ready pull requests) blocks an agent pull request that deletes, skips, hides or
  reduces a base test. It is a source check; running the tests stays PR-06's job.
- **PR-07-DOCKER (Container files)**: every product repo's Dockerfiles and docker-compose or compose
  files are scanned, across the whole repo and not only `infra_dir`.
  - Dockerfiles and Containerfiles (names in any case) are scanned by Checkov's `dockerfile` framework
    with the pinned Checkov image. A file it does not read is a finding.
  - Compose files (found by name or content, YAML merge keys resolved) are judged by harness rules:
    privileged containers, host namespaces, the Docker socket, dangerous capabilities, seccomp or
    AppArmor off, host system folders and floating images.
  - It warns until 2027-02-18, also in a repo whose `rollout.yml` does not list it, then blocks.
    Exceptions go in `suppressions.yml` with `check: PR-07-DOCKER`. A repo with no container files
    records NOT_CONFIGURED.
- **The sentinel (INT-SENTINEL)** runs on the harness repo, on ready pull requests only. It runs the base
  branch's quick plant suites twice: once against the pull request's harness and once against the base.
  It runs with no network and no secrets, and it blocks when a planted attack that the base stops gets
  through on the pull request. It also runs the pinned Gitleaks, Semgrep and Checkov images twice over a
  fixed corpus, once with the base's rule files and once with the pull request's. It blocks when a finding
  disappears. A person can accept an intentional loosening with the label `harness-integrity-loosen`.
  Docs-only pull requests (paths on a fixed list) skip the sentinel runs.
- **Release suite tier T8**: three canary weakenings that the sentinel must report. It runs only where
  the Integrity add-on is installed.
- **`run.py --rows-out FILE`** writes one row per scenario as TSV (`-`: to standard output, each line
  prefixed `ROW<TAB>`).
- **CodeQL analyses JavaScript and TypeScript** (`javascript-typescript`, build-mode none) when the repo
  holds any `.js`, `.ts` or `.vue` file that CodeQL reads (not in `node_modules` or
  `bower_components`, not minified). Repos without one skip the job. Script blocks inside `.cshtml` views
  are not analysed. A product repo gets the job with its caller bump; the caller needs nothing new.
- **Two new weakening rules**, used by INT-SETTINGS and HX-BOTPR: `ruleset_floor_lowered` (a
  `baseline.toml` ruleset floor lowered: a required check removed, fewer approvals, code-owner review
  off, a bypass added, fewer code owners) and `codeowners_weaker` (a CODEOWNERS line or owner removed, or
  a line with no owner added).
- **The Integrity lock** (harness repo only): the check "Integrity files unchanged (base checked)" runs
  on `pull_request_target`, so GitHub runs it from the default branch's workflow and code, whatever the
  pull request's base; it starts only once a release that holds it is on the default branch. It fails on any change to a workflow, a local action, the plant corpus or an
  integrity file, unless a person with write access adds the label `harness-integrity-change` after the
  newest gate run for the head commit. A later push needs the label again.
- **The pin check also checks the add-on's jobs**: with the add-on installed, the caller must run them at
  the same pin as the gate, with the template's job shape. `install-callers` adds them (from the add-on's
  caller part) when the add-on is installed. Without the add-on nothing changes.
- **WF-01 refuses a job that reuses a reserved check name** ("Final verdict", the integrity check names,
  and names an add-on registers), and a gate caller with keys other than `name`, `run-name`, `on`,
  `permissions`, `concurrency` and `jobs` at the top.
- **The pin check holds the gate caller to the release's shape**: the job `harness` must be the pinned
  `pr-gate.yml` call with no `if:`, the `verdict` job must equal the pinned release's template, and the
  gate's `settings-dir` must equal the base commit's. No label excuses these. INT-WORKFLOW checks the same.

### Fixed

- **PR-06 and PR-06-SEC record their result again on a push**: a run with no base commit (a push to the
  default branch or a listed branch) recorded ERROR harness_error (`AttributeError: 'set' object has no
  attribute 'items'`) for both checks whenever tests ran, so every such run's verdict was ERROR. The
  list of base tests that must still run is now empty on a push, as it was before beta.5. The gate's
  planted scenarios (T2) now give the pull request event the repository's full name and the head
  branch, and list each scenario's own commits in the fake GitHub, as GitHub does; HX-BOTPR and PR-06's
  agent-PR rule fail closed without them.
- **Alert rules no longer page twice for one row, and a late or skipped run no longer loses one**: W-4
  paged twice after `setup.sh core` (and the escalation then paged the backup) because its query looked
  back 20 minutes on a 15-minute schedule (3.3.0 M29), and the same overlap was only 5 minutes of
  tolerance for a run that starts late. Every event rule is now stateful with a key: each run reads the
  last 120 minutes of ingestion time (240 for the hourly rules) and Azure fires each key once. Keys:
  `Slot`, the ingestion period of a row, for the row rules (github part: W-6, verdict failed on main,
  finding opened, SI-1, SI-2, SI-3, SI-5; estate starter rules W-1, W-2, W-3, N-4, N-5, N-6, N-8, which at
  the default 5-minute period alerted twice for every row; VPN V-1, V-3b, V-4, V-5, V-6, V-6b; the team
  rule example); the change for W-4 (CorrelationId, operation, caller and, for a delete, the resource or,
  for a write, the resource type: every delete pages, a deploy of many rules of one type pages once,
  and a later change under the same CorrelationId still pages; the alert lists each resource with its
  row count); the alert for
  page-not-acknowledged (one backup page per page); the item for the overdue and KEV overdue rules and
  the run for main-verdict-missing. A run that is late, retried or skipped loses nothing while some run
  happens within about 1.5 hours (3 hours for the hourly rules). A key resolves by itself about 2 to 3
  periods after the hold, and e-mail and SMS receivers then get a Resolved notice (the Teams and
  escalation Logic Apps skip it); the hold is longer than the escalation wait, so a page never resolves
  before its backup page. Past 250 keys in one run, the newer keys share one overflow key per period
  of their first row (Azure evaluates at most 300 alerts per run of a stateful rule), so a new item
  still alerts within a period. A run of `setup.sh core` now pages W-4 once per resource type it writes
  (the data collection rule and the results table: two pages). VPN V-2 and V-3 read every row
  ingested 5 minutes ago or earlier, so a spray or two-country sign-ins still going on alert, once per
  address or user while the pattern lasts; V-2 alerts again when the user signs in from another
  country (its key is the user and the set of countries). Run `harness/azure/setup.sh upgrade` (github-alerts
  and notify), then `estate-alerts --rule NAME[,NAME]` and `estate-vpn` where installed; their revisions
  rose (upgrade step 7).
- **SI-4 (weekly run missed) parses**: the rule shipped `extend last = ...`, which Kusto refuses
  (SYN0002 at `last`), so it could never fire. The offline KQL lint now reads every alert rule query
  (not only the dashboards), so CI fails on a reserved word such as `last` used as a column; it reads
  `//` comments and strings in one pass (an apostrophe in a comment is no longer an unclosed string)
  and accepts `$left`/`$right` of a join. It no longer refuses valid KQL it read as a reserved word:
  `title` as an assigned name (`project title = "a"`, `datatable(title: string)`,
  `render ... with (title="x")`) and `time` as a column type (`datatable(d: time)`), each parsed live
  (review of PR 314, R4). `nulls last`, `where kind =~` and `let u = union kind=` were already accepted.
- **A pull request can no longer pin the harness back to an older release** (FR12-3). The gate of a
  pull request runs from the pull request's own caller, so a pull request that moved the
  harness pin of `pr-gate.yml` back to an older release was judged by that release's whole gate, WF-01
  included, so the fixes made since did not apply to it. Two parts:
  - **The pin check** (new caller `pin-check.yml`, reusable workflow `pin-check.yml`): it runs on
    `pull_request_target` only (it refuses any other event), so GitHub takes its caller and pin from the
    default branch, which the pull request cannot change. It judges the pull request's merge commit (what
    its gate runs on, so a branch that only lags behind an upgrade passes) and reads the workflow files as
    data through the git database API (never a checkout; no listing cap: a tree GitHub cannot list in full,
    or a symlink or submodule where a workflow file is, is an error, never a pass). It fails when a
    harness pin there is not a published release or calls the harness by a tag, branch or short commit;
    when the pull request no longer calls the harness `pr-gate.yml` on `pull_request`; when another job
    has a name that could report the pin check's own required check; and, unless the rollback is
    intentional, when a pin is older in release order (4.0.0-beta.10 after -beta.9, a beta before its
    final) than the default branch's pin of the same harness workflow (matched by the workflow it calls,
    not the caller's file name), or when the pin check caller is removed, moved off
    `pull_request_target`, made conditional or renamed (`wf-pin-check-caller`, also in WF-01). Its check
    "Harness pin check / Pin not older than the base" must be required in the default branch ruleset
    (upgrade step 15).
  - **WF-01 `wf-harness-downgrade`**: the gate refuses the same downgrade against the base commit, from
    this release on (an older release's gate cannot know the rule, which is why the pin check exists).
  - An intentional rollback passes both: a pull request opened by a person (not a bot or agent login) with the label `harness-pin-rollback`, whose latest commit someone other than the author with write access or more approved (an approval of an earlier commit does not count; Triage can add labels, so the label alone is no approval). The approver is a person too (not a bot or an agent
    login). An approval does not start the check: a person must then re-run the failed pin check (a new
    push needs a new approval). A rollback to a release before 4.0.0-beta.5 also removes `pin-check.yml` (the
    older gate refuses its `pull_request_target`). A pin that is no release is never excused.
    `repo-baseline` now creates that label in every repo (the harness's own labels, besides the
    self-improvement ones).
  - GH-GATEPROOF names, as a warning in its detail (no status change), a harness pin on the default
    branch older than before the night's window. A repo that uses a merge queue cannot keep the pin
    check required (`pull_request_target` does not run on `merge_group`): leave the merge queue off.
  - The pin check's code (`pincheck.py`) is agent-locked, as `guards.py` is (the agent instructions
    block and the agent guard hooks list it).
- **Harness repo only: its own empty Semgrep and Checkov baselines now expire 15 Mar 2027** (owner decision; was Jan 2027). Both baseline files are empty; only the two `expires` dates in `harness/config/rollout.yml` changed.
- **An agent's pull request may not switch unit tests off, in any form** (FR12-1, review of #325): an
  agent pull request that starts with no person (missing-test, dependency-fix) could stop existing unit
  tests from being discovered or run without deleting them, and HX-BOTPR and PR-06 did not notice.
  **The run is now the judge:** on an agent's pull request PR-06 applies PR-06-SEC's rule to the unit
  tests. Every unit test (`Class.Method`) of the base commit must still be in the source and must have
  run, or PR-06 fails `tests_fewer` naming the tests (a person's unit test may still come and go). The
  PR-06 step gets the author, its type and the head branch from the event through its `env:` block, plus
  `HARNESS_AGENT_LOGINS`. HX-BOTPR keeps static rules as early refusals and reads .NET sources as the
  compiler does: comments gone, strings emptied, Unicode escapes decoded, the verbatim `@` dropped. In
  test sources it refuses an added using alias, global alias, VB `Imports` alias, F# type abbreviation,
  `extern alias`, assembly-level attribute or type named like a test attribute (`test_alias_added`), an
  added `#if`, `#elif`, `#else`, `#define` or `#undef` (`conditional_added`), and a test attribute of
  another namespace (`test_attribute_changed`). In project, `Directory.Build.props`/`.targets` and
  `.slnf` files, read with XML comments removed and entities decoded, it refuses an added
  `DefineConstants`, `Compile Remove/Update`, `Exclude=`, `<Using ... Alias=>`, test filter, `Target`,
  `Import` or `Exec`, and an `EnableDefault*Items` or `IsTestProject` element with any value but `true`.
  Any change to `.runsettings`, `testconfig.json` or `xunit.runner.json` is refused too
  (`test_build_changed`). More skip forms count: `pytestmark`, `importorskip`, `SkipTest`, `mark.skip`
  through any alias, an empty `parametrize` list, `__test__ = False`, `[Skip...]`, `Skippable` tests,
  `SkipUnless=`/`SkipWhen=` and `Assert.Skip`/`Ignore`/`Inconclusive`. The test count is the tests a
  runner would discover: Python by its syntax tree, .NET by its test attributes outside `#if` blocks in
  public, concrete, non-generic classes (a test commented out, or a class made abstract, internal,
  static or generic, is one fewer). It is compared per file and over the changed test files only, and
  the message names the files. SELF-IMPROVEMENT.md, USING.md, CHECKS.md, the code and plan prompts and
  the AGENTS.md block say so.
- **new-gate never changes an existing harness code file** (FR12-2, review of #325): the "may only add"
  rule could accept a change that altered what an existing check does, and no rule over added code can
  prove that an existing check keeps its behaviour. A new-gate task now adds new files (a new
  module, run as `python -m harnesslib.<module>`; a person wires it into a workflow) and entries in
  the declared extension points, judged add-only on the parsed data: `harness/config/checks.yml`, the
  new `harness/config/job-images.yml` (the scanner images of a new job, read by `versions.job_images`;
  a job `versions.JOB_IMAGES` lists, or an image with no folder, is refused), `agent-added.yml`,
  `tool-capabilities.yml`, `fix-hints.yml` and rule files. Any change to an existing Python, shell or
  other code file is `check_weakened`. A new module may not store into, mutate or `global` a name it
  imports, or call `setattr`, `exec` or `globals`. That rule follows names, not aliases, so it cannot
  be complete. SELF-IMPROVEMENT.md says what the rule proves and that the run, the AI review and the
  person who merges are the backstop. repo-config changes to an existing code file keep the add-only
  code rule: a Python syntax tree compare, and shell functions at the end only.
- **new-gate adds new entries only, and new Python only where nothing runs it by itself** (recheck of
  #325). A new-gate change to an existing entry of an extension point file passed HX-BOTPR, so an
  existing check could be made optional and its failure would no longer count. An extension point file
  is now compared on the parsed data with a
  fixed list of the sections that hold entries (checks.yml `workflows.*.checks`, job-images.yml `jobs`,
  agent-added.yml, the tool-capabilities.yml language, ecosystem, infrastructure, pipeline and tool
  tables, the fix-hints.yml sections, a rule file's `rules`): an existing entry stays exactly as it is
  (no key added, changed or removed), a list of plain values such as `skip_paths` gains nothing, and a
  new entry has an id no entry of the file has (case ignored), nor a fix hint for a check the file
  already has one for. Any other existing harness file (not a doc or a test) is not changed by
  new-gate. HX-BOTPR's weakening rules report any change to `requires`, `events` or `job` of an
  existing check as `registry_check_optional`. Python start-up files were not protected: in every
  category an agent may not add or change `sitecustomize.py`, `usercustomize.py`, a `*.pth` file, an
  `__init__.py` outside a
  test folder, compiled or native modules (`__pycache__`, `.pyc`, `.so`, `.pyd`) or a `conftest.py`
  outside a test folder (`protected_path`). A new-gate Python file goes only in
  `harness/lib/harnesslib/` or the Checkov custom-checks folder, and a new module may not name or
  reach `setattr`, `exec` and the like through `getattr`, `builtins`, `operator` or `functools`. A
  Checkov custom check file (Checkov imports every file in the folder) has a fixed shape: imports of
  the check base classes and enums, one class of plain methods whose `__init__` is one
  `super().__init__(...)` of plain values, and `check = X()`. These syntax rules are early warnings; the
  sentinel (INT-SENTINEL, from this release) is the backstop, as SELF-IMPROVEMENT.md says. A file with a `#!`
  first line counts as code (`harness/bin/install-callers` is Python with no extension).
- **PR-06 matches an agent's base unit tests as `Class.Method`** (recheck of #325). It matched the
  method name only, so a base test that no longer ran could still count as run. The class now comes from
  the TRX `TestMethod className`; a test declared in a class that is
  abstract on the base counts when a derived class ran it. A base test inside an `#if` block is not
  one that must run (the gate builds Release, so a `#if DEBUG` test never ran on the base either, and
  every agent pull request failed); the failure detail says what to do when a test does not run on the
  base either. HX-BOTPR refuses an MSBuild property that names a test settings file or filters the run
  (`RunSettingsFilePath`, `RunSettings`, `VSTest*`, `TestingPlatform*`) added to a project, props or
  targets file, and any change to a `Directory.Build.rsp` (`test_build_changed`).
- **`req-check.sh` and HX-BOTPR read requirements files as pip does** (FR12-9): pip joins a line ending
  in a backslash with the next one before it reads options, and `req-check.sh` did not, so it could miss
  an option that pip applies. Both now join continuation lines first (then drop
  comments, in pip's order), and `req-check.sh` also refuses any option after a requirement other than
  `--hash=sha256:<64 hex>`.

- **A file whose name Gitleaks dir mode skips is scanned for secrets** (review of #320, N1): Gitleaks
  dir mode does not read a file whose name looks like an archive name to it, whatever the file holds,
  and every scan-prep copy kept the file's name, so some text files were scanned by none of the git,
  dir and encoded runs. The copy of such a file now gets a name dir mode reads (mapped back to the
  file's own path; every other copy keeps its path), and a plain text tree file with such a name gets a
  copy too. Git mode reads every name (it reads patches), so a plain text secret is found when a commit
  adds it. The copy of a file whose name is not plain ASCII is renamed too, a UTF-16 text file with such
  a name already in the tree gets a copy, and a very long or clashing copy name is shortened instead of
  failing scan-prep. **Product teams**: files the dir scan never read before (text files with names the
  dir scan skipped, some of them ordinary .NET file names, and the stored members of an uncompressed
  `.tar` or `.zip`) are read from this release, so an old secret in one blocks the first pull request
  after the upgrade; the upgrade pre-check (step 1) lists them.
- **The strict YAML reader fails closed without a crash** (review of #320, M1): `!!map` on a scalar or
  a list, nesting past the recursion limit and an integer over Python's digit limit are "not valid
  YAML" in the guard and the loaders, `rollout.yml` and the other settings files and `release.yml`
  included (before: a ValueError, TypeError or RecursionError, which stopped
  the guard with a crash, still a refusal). Android `dex`/`dey` files are in the sniff list (M2). A
  changed Python file saved with a UTF-8 byte order mark is no longer refused as not parsing (M3).
- **An edited harness record comment is not trusted** (R2; SELF-IMPROVEMENT.md section 7): a harness record
  comment changed after the harness wrote it was still read as the harness's record, so it could lift a
  limit stop or reset the counted spend and wall time. A record comment
  edited after the harness wrote it now never lowers a limit or lifts a stop: an edited start, resume,
  re-plan, ready, plan or Dependabot record resets and unlocks nothing, an edited stop stays a stop, and
  the task stops with the new reason `record_edited` (the stop links each edited comment, the push job
  pushes nothing). No go-ahead, raise label or `/replan` lifts it, and no stop before it comes back: a
  person takes the task over, or closes the issue as completed so that the detector opens a new one.
  "Edited" is GitHub's GraphQL `lastEditedAt`; `updated_at` is only the hint to ask, since hiding a
  comment (Triage access) moves it too, and a hidden record is not an edit. When GitHub gives no answer,
  the step does nothing and writes nothing (`record_unverified`) and the next run asks again. An edited start still counts as an
  automatic start in the global counters, and an edited outcome record does not count. A re-plan
  because a started task's plan section was emptied (`no_plan`) never resets the wall time, and the
  wall reset compares the new plan with the last `plan` record's hash. The Harness health dashboard
  knows the new reason (the dashboard redeploy of upgrade step 7 carries it).
- **A deleted harness record comment is found from the label timeline** (R2): when the harness put
  `harness-needs-human` on and no stop record is there for it, or put `harness-working` on more often
  than there are start and resume records, the task stops with the new reason `record_missing` (no
  label lifts it). Usage records now carry running totals of spend and minutes (`cum=`, `cmin=`) and
  review rounds count the `round=` each review record carries, the largest winning, so deleting older
  usage or review comments no longer zeroes spend or rounds; stop and resume records carry all three
  too. The harness writes each stop, start and resume record before its label, so a failed write
  between them is not read as a deleted record. The push job refuses a `harness-working` label that
  someone other than the harness put on, and says so once on the issue. SELF-IMPROVEMENT.md now notes
  that `github-actions[bot]` counts as a harness identity, and what follows from that.
- **The self-improve permissions test follows every pull request read**: it now walks the calls of each
  self-improve command across the harness modules it calls into (and the detectors), and reads the
  `bin/si-*.sh` scripts a job runs, so a job that reads `/pulls` with its job token without
  `pull-requests: read` fails the test. Every job holds the permission today.
- **HX-BOTPR refuses an agent YAML change it cannot read strictly** (review 11 SEC11-1): when the strict
  reader failed with an error other than "written twice", the YAML guard reported no problem, so the
  rule against a key written twice did not hold for that file. Any
  YAML error in an agent-changed file (not a test file) is now a `check_weakened` problem, and an
  add-only change to a base the strict reader cannot read is refused. The advisory watch's config and
  manifest loaders, `fix-hints.yml`, `checks.yml`, `agent-added.yml`, `agent-actions.yml`, the code
  scanning workflow exception and the estate's stack-manifest reader now use the reader that refuses a
  key written twice. **Product teams**: a `.harness/stack-manifest.yml` with a key written twice now
  stops the advisory watch with a configuration error (before, the last copy silently won); remove the
  repeated key. An agent change to a YAML file that the safe YAML reader cannot read (a custom tag
  such as `!Ref`, a template with `{{ }}` that is not YAML) is refused. A changed Python file the guard
  cannot parse is `unreadable` (before, the repeated-definition rule did not judge it).
- **Text files that dir mode skipped by their content are scanned for secrets** (review 11 SEC11-2):
  Gitleaks dir mode skips some files by their first bytes, so a secret in such a text file was not found
  in the tree. scan-prep now writes such a file to the
  encoded folder too (with the 64 KiB blank first line); a secret both scans find counts once. The
  README says which scan covers what: git mode finds a text secret when a commit adds it, dir mode
  and the copies one already in the tree.
- **A binary with NUL bytes is scanned without them** (recheck of review 10 FR10-1): scan-prep writes a copy without its NUL bytes of every tree file and range blob left as binary, as the pre-commit hook does, so text that the encoding check did not recognise as text, and a binary file added then deleted in the pull request, are scanned by PR-04 too. Real binaries give no finding. Over 16 MiB only the printable runs are scanned; a binary whose printable text alone is over 16 MiB is ERROR. Copies in the encoded folder start with a blank line of 64 KiB, so Gitleaks no longer skips a copy whose own bytes look like a binary signature, and a copy of a file whose name dir mode skips gets a name it reads; a file-name finding (a `.pfx`) counts once across the scans and copies.
- **The harness repo's comment job no longer runs pull request code** (SEC10-5): it holds
  `pull-requests: write`, so in the harness repo it now runs the harness of the pull request's base
  commit (copied to `$RUNNER_TEMP`), never the pull request's tree or the image the gate built from
  it, and posts nothing for a pull request into a branch other than the default branch. Every other
  job a harness repo pull request reaches with a write token was checked: none runs harness code
  from the pull request (the gate's image build runs only the agent-locked image check; in beta.5 it
  still ran in the step that holds the packages token, and beta.6 moves it to a step without it).
- **Requirements files say versions, not sources** (SEC10-6): an agent change to a pip requirements
  file may hold only `name==version` and `--hash=sha256:` lines (no index, find-links, trusted host,
  include, editable, URL or path line); an unchanged version keeps its hashes; only `new-gate` and
  `harness-fix` (a person's go-ahead) may add a package. The file must be plain ASCII with no coding
  comment (pip re-reads a file in the encoding a coding comment names) and no comment line ending in
  a backslash. The new `harness/bin/req-check.sh` applies the same rules before every `pip install -r`
  in the harness workflows and in `setup-job.sh`.
- **What ships in the harness image is checked** (SEC10-2): `.dockerignore`, `*.dockerignore` and the
  harness's Dockerfiles are agent-locked (in the harness repo every Dockerfile). The release and the
  gate's image build compare the built image with the source tree (`harness/bin/image-tree-check.sh`):
  exactly the tracked `harness/` files, `SOURCE` and the workflows, and every rule folder with as many
  rule files as the source, so an ignore line that empties a rule folder fails the build. Files are
  compared with the blobs of the checked-out commit, not the working tree.
- **Cloud agent run approval judges the commit it approves** (SEC10-1): the files come from the compare
  of the base with that commit (GitHub lists at most 300 files there; a larger change is refused), a
  pull request into another branch is refused, nothing is approved when the head moved while it was
  judged, and only the held runs GitHub lists for that pull request are approved.
- **app.yml scope keys left at their default** (SEC10-3): adding `infra_dir`, `root`, `solution`,
  `test_globs` or `security_test_projects` with a narrower value than the default is a narrowed scope.
- **A key written twice** (SEC10-4): refused in any YAML file an agent changes (outside test folders),
  by the settings loader (`policy.load_yaml`, which reads the settings folder) and by the release
  config reader (`harness/config/release.yml`); a second `<<:` merge key in one mapping counts too; add-only changes (`new-gate`, `repo-config`) are
  judged on the parsed YAML. `harness/config/release.yml` and every `estate.yml` are agent-locked.
- **Files in other text encodings are scanned** (review 10 FR10-1): Gitleaks (PR-04) and Semgrep
  (PR-02, PR-02-HX, PR-05) read bytes, so some text files were not scanned as text. A new step, `python -m harnesslib scan-prep`, runs first in the
  gate's secrets and Semgrep jobs, the Full security scan and `validate/run-local.sh`: it rewrites
  every UTF-16 or UTF-32 file as UTF-8 in the scanner's throwaway checkout, and writes a UTF-8 copy of
  every such blob the commits in the range add or change, which Gitleaks scans in a third run
  (`encoded`). PR-04, PR-02, PR-02-HX and PR-05 are ERROR without its manifest, and ERROR naming the
  file when a text or source file the pull request changes holds NUL bytes and is no text encoding
  (`file_not_scannable`: save it as UTF-8). The local pre-commit hook also scans staged files git
  shows as binary, with their NUL bytes removed.
- **No `.gitattributes` hides content from the scans** (FR10-2): content attributes in a committed
  `.gitattributes` could keep a file's content from Gitleaks git mode or change the bytes the checkout
  wrote. scan-prep writes `.git/info/attributes` with every content
  attribute unset (git reads it before any committed `.gitattributes`) and writes those files again,
  the way the job already removes `.gitleaksignore`. Git mode now reads every file whatever its
  attributes say. The Full security scan now also removes `.gitleaksignore` files before it scans.
- **Every `.gitattributes`, at any depth, is agent-locked** (FR10-2, FR10-6): `**/.gitattributes`
  and `**/.git/**` in the agent-locked list, the agent hook and the Claude Code deny rules;
  `repo-baseline verify` probes a nested one in CODEOWNERS. The coverage inventory reads only the root
  `.gitattributes` (a nested `linguist-generated` never shrank it; a test now holds that).
- **scan-prep reads what the review of the first version found it missed** (review of #307): a UTF-16
  or UTF-32 file with a byte order mark is read whatever its name, with bad sequences replaced (some
  such files were not read before); BOM-less UTF-16 or UTF-32 is found by where its NULs sit, with
  letters that are not ASCII, in a text or source file, and in any other file when most of its letters
  are ASCII (a PDF that reads as CJK stays binary); a history blob is checked for NUL bytes as a whole;
  a file a merge commit itself adds is in the range, and since Gitleaks git mode reads no patch for a
  merge commit, a plain text file that only a merge commit adds is scanned from a copy; a file whose
  name is not a text or source extension keeps its bytes in the checkout (PR-04-KEYS reads them) and is
  scanned through its UTF-8 copy.
- **A file name cannot write a workflow command into the log** (review of #307): scan-prep and the
  Full security scan print file names with line breaks and `%` escaped.
- **The pre-commit hook reads file names exactly** (`git diff -z`), so a staged file whose name has a
  quote, a tab or a backslash is scanned too, and its message says when the secret is in a file git
  shows as binary.
- **The `file_not_scannable` message and fix hint** say to give a binary file a name that is not a
  text or source extension, not only to save it as UTF-8. The README notes a known limit of scan-prep's
  encoding detection.
- **Two Issues panels failed to parse** on the Harness health dashboard: "Issues that need a person, and
  why" and "Open harness issues (oldest first)" read the column `title`, a Kusto reserved word. The
  column is now `issue_title`, and the offline dashboard check (`build_dashboard.lint`, run on every panel
  query by the tests) refuses the Kusto words that do not parse as a column, as probed on a workspace (`RESERVED_WORDS`:
  `title`, `accumulate`, `time`, `first`, `last`, `flags`, `set`, `sample` used as a reference, also
  after a dot; `kind` as an assigned column name).
- **`panel_queries.py --si-plants`** compared the text `"50"` that `az` returns with the number 50 in
  "Tasks per category", so that panel was reported WRONG; every check now compares as `az` returns
  cells. The planted checks now cover all nine Issues panels: "Issues opened and closed per week",
  "Agent pull request outcomes per week" and "Open harness issues (oldest first)" were not checked, and
  the two title panels check the title.
- **`setup.sh status`** shows each step's deployed revision beside this release's (core and notify record
  it; the GitHub part is redeployed by every upgrade), and names `setup.sh upgrade` when core or notify
  is behind.
- **USING section 11, beta.3 to beta.4 step 4** said no core redeploy is needed; that holds only for an
  estate already at schema 4. It now says an estate on the 3.x core runs `setup.sh core` first (or the
  Issues and Self-improvement panels error), that `setup.sh upgrade` also redeploys `github-alerts`, and
  `core` or `notify` when their revision rose, and that `setup.sh github-dashboards` alone is the narrow
  path.
- **HX-COVERAGE no longer reports the harness repo's templates, fixture app and test fixtures as build
  or Dependabot gaps**: `harness/config/coverage-exclusions.yml` lists them, each with why,
  and applies to the build-scope and ecosystem areas in the harness repo only. The file is read from the
  harness tree and is agent-locked, so a self-improvement task cannot add to it. The fixture entries name
  the test input folders that exist (no `harness/**/fixtures/**` wildcard), and HX-BOTPR refuses an agent
  change that adds a project, solution or package manifest under any listed path.
- **A step that runs only in the harness repo is no coverage for a product repo**: HX-COVERAGE skipped
  no `if:`, so a central-only step in a reusable workflow counted for every repo that called it.
- **The full scan pulls the actionlint image for HX-SHELLCHECK in the harness repo only**:
  `versions.CENTRAL_JOB_IMAGES` holds images a job pulls only there; product repos pull none for the
  `repo` job.
- **An added Dependabot entry with its job passes the harness's own tests**: `test_updates.py` and
  `test_versions.py` compared the files with a fixed job count, which made a repo-config fix such as
  a new Dependabot entry impossible for an agent. They now check that `dependabot.yml` and `updates.yml` agree.
- **No file is skipped by the secret scan for its name** (review of #316). `[extend] useDefault = true`
  brought Gitleaks' default path allowlist into every PR-04 scan, so secrets in the files it lists were
  not reported, and the NUL-free copies of such files were written, then skipped. The harness config now
  extends `PR-04-gitleaks/default/gitleaks.toml`, a vendored copy of
  Gitleaks v8.30.1's default config (source and sha256 in its header, a test rebuilds the upstream bytes)
  whose path allowlist keeps only `.git`, in the gate's git, dir and encoded scans, the Full security
  scan, the self-improvement secret-alert match, `run-local.sh` and the local hook. False positives
  measured on real files (about 3,200 binaries, 503 npm packages with their `package-lock.json`, real
  `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Pipfile.lock` and `go.sum` files, the fixture app, the
  harness repo and its history) are allowlisted for one rule each, by the exact shape of
  the whole line or match, never by path alone: a Gitleaks config's own rule lines (in `gitleaks.toml`),
  go.sum checksum lines (in `go.sum`), Babel's `name = _refN.name;` temporaries (no quoted value,
  identifiers of up to 40), and an npm dependency whose name holds "passwd" with a semver version (in
  `package.json` or `package-lock.json`). Both config files are agent-locked; HX-BOTPR also flags a
  changed or removed `extend.path` and a Gitleaks rule changed under the same id.
- **A label change never moves a stopped task on** (FR12-4; SELF-IMPROVEMENT.md "Re-planning" and
  section 7): the judge read a task's state from its labels, so a label change could take a stopped task
  (a limit or `record_edited` stop included) on through the AI review, past the spend limit, to ready
  and done. A task's state now comes from the harness's records: a stop in
  effect is needs-human whatever the labels say, and work is going on when the newest start, resume, stop
  or re-plan record is a start or resume. Every step that moves a task on (the judge, apply-review,
  marking ready, done, the push, the code role, the cloud-agent hand-off and its run approval) first asks
  the same check, and refuses while a stop stands with no start, resume or re-plan written after it for a
  person allowed to give it, after a re-plan until work starts again, or while `harness-working` was put
  on by someone other than the harness. A refusal writes no comment (a misuse row when the labels say
  working). The review's usage is still recorded. Taking `harness-working` off a running task no longer
  frees a slot in the open-work count, lets decide start it a second time, or lets `/replan` replace the
  plan under running work; the judge, the code role and the push all go on by the records then (the
  code role asks the push job's rule before its AI call, so no paid call is thrown away). A
  `harness-working` label a person put on stops the task with the new reason `working_label_not_harness`,
  naming who and when, and a go-ahead or `/replan` lifts it. A task pull request closed without merging
  stops a working or done task with the new reason `pr_closed`, so a go-ahead or `/replan` starts it again
  (before, it held its slot with no way forward). `si-approve-runs` gets `issues: read` for the stop
  check's reads in a private repo. The Harness health dashboard knows both new reasons.
- **A start comment deleted after a stranded-run recovery is found** (FR12-5): after a recovery the label
  timeline check did not notice a deleted start record, and the next decide then wrote a fresh start, so
  every limit counted from zero. A resume, attempt, review, ready, confirm or done record with no start
  before it now
  stops the task as `record_missing`, and the counts stay.
- **One reply a day to a refused `/replan`, however busy the issue** (FR12-10): the check read only the
  first page of the last day's comments, so on a busy issue the same person could get more than one
  reply. It now reads every page (up to 3,000 comments a day; more than that, it stays quiet).
- **Advisory watch: no false critical KEV page for .NET Framework**: the `dotnet-runtime` KEV pattern
  matched a .NET Framework entry that lists other products (CVE-2020-1147 paged as critical on a
  reseed). A KEV product pattern is now tried on each product the entry lists, so a stack manifest copied
  from an older template stops this page without an edit; the template's new pattern also covers KEV
  "Multiple Products" entries (upgrade step 11). The `kev_canary` still matches and still pages once on
  a first seed or reseed, by design.
- **Advisory watch: a vendor-managed item closes only on the vendor's No**: an unknown answer (MSRC could
  not be read, or the item predates 3.3.1) keeps the item open, and the run is ERROR while MSRC cannot be
  read. Before, an unknown answer closed it as "no customer action".
- **EST-01 `advisory_watch_state_missing` names the cause**: the watch saves its state only once every
  alert is delivered, so the usual cause is that no alert channel delivers. The fix: connect Teams or
  Azure, then run the watch again. It no longer says "restore it from the cache".
- **GH-GATEPROOF counts only the merged pull request's own head** (TODO 41): a gate run counts only when
  it ran on that pull request's head branch and repository, and other pull requests from the same head
  are taken into account.
- **GH-GATEPROOF: no false FAIL on a hotfix head** (TODO 42) whose pull request into another branch was
  opened after the merged pull request's gate run. When both are open at the same time it still FAILs:
  open the second pull request after the merge.
- **HX-SELFIMPROVE: no `activity_while_off` on the first nightly after a switch-off**: the nightly's job
  token cannot read the variables API, so the check looked back the full 26 hours and counted work done
  while the switch was still on. It now takes the switch-off time from the end of the newest
  self-improvement run that saw the switch on.
- **HX-SELFIMPROVE: a person's own pull request that names a task issue** (`Fixes #n`) is no longer
  activity while off, when none of its commits shows a harness, agent or bot login.
- **HX-SELFIMPROVE `merge_by_harness` looks back 8 days**, so one old merge no longer fails every
  nightly.
- **`python -m harnesslib self-improve doctor` exits 0 while self-improvement is off** and not enabled in
  the settings (a switch it cannot read still counts). While off, its status and the HX-SELFIMPROVE detail
  count the tasks still labelled `harness-working` and the open task issues. SELF-IMPROVEMENT.md has a
  switch-off checklist.
- **The VPN rule plants run on an estate that has the saved function `HarnessSignin`**
  (`validate/live/vpn_kql.py`): they plant rows as `PlantedSignin()` and call it in place of
  `HarnessSignin()`, the only change to the deployed rule text. Before, every plant returned SEM0001 or
  SEM0104.
- **EST-07 holds new JavaScript and TypeScript alerts of the harness's own analysis until 2027-02-22.**
  The hold covers only alerts with the category `harness-codeql/javascript-typescript` (the harness
  `codeql.yml` uploads under it) that were first seen on or after 2026-12-28. Alerts from GitHub default
  setup or a team's own CodeQL, and any alert created before that date, keep their normal deadlines. A
  `/language:` category in `harness/config/scan-holds.yml` is a configuration error. New alerts in
  changed code are held at once by GitHub's code scanning merge protection.
- **The sentinel reports an error when the base run is not whole**: a row the base manifest expects is
  missing (`INT-SENTINEL/base-rows-missing`) or the base run fails (`INT-SENTINEL/base-run-failed`).
  Before, it compared only the rows that were there.
- **The baseline plant suite no longer writes into the tree under test.** The sentinel reads that tree
  read-only, so the suite had run none of its 44 rows on either side, and the sentinel had not compared
  them. It now runs them again.
- **The sentinel reads its scanner images through the locked `integrity/images.py`**, and only the
  image pull and the decision steps hold the token. The three scanner image folders
  (`harness/images/{gitleaks,semgrep,checkov}/`) are lock paths and in the generated CODEOWNERS block.
- **The sentinel's kept report cannot hold up the run**: it is opened so that a file that is not a
  regular file is never waited on.
- **Both sentinel venvs install hash-pinned wheels only**, and a head venv that fails to build is an
  ERROR.
- **`install-callers` now writes the release template's `verdict` job** in every gate caller (it gained
  `shell: bash` in beta.5). A pin-only bump (Dependabot) keeps the old job, so WF-01 and the pin check
  fail it. Their message now names the fix: run `install-callers --version X --apply` and push, before
  the bump merges (review r13 C1, upgrade step 13; beta.6 changes this hint to a person's own pull
  request, never a push onto Dependabot's branch).
- **Shell code no longer pipes a list into `grep -q` under `pipefail`**, which could report a present
  item as missing (exit 141). This affected `setup.sh github-alerts` ("rules missing after the
  deployment"), `status`, `core-reader` and the VPN country check (review r13 I1).
- **`req-check.sh` refuses every file that is not plain ASCII**, and a file it cannot read. Before, the
  same `pipefail` problem could let such a file pass (review r13 I1).
- **`agents-md --check` gives its fix command with `HARNESS_REPO_ROOT`** (review r13 M4).
- **`setup.sh --help` lists `self-improve identity`** (review r13 M5).
- **`build_dashboard.py --check` is a read-only staleness check** (exit 1 on drift); before, it rewrote
  the dashboards (review r13 M6).
- **The settings template's PR-07-BASICAUTH warn window runs to 2027-01-21**, in line with the other
  4.0.0 windows (was 2026-12-28) (review r13 M7).
- **The hidden-character set is part of the core.** Without the add-on, self-improvement refuses to
  send any text to a model, so the injection stop never fails open.
- **The default AI provider for self-improvement is now `claude-subscription`** (was `copilot`, which
  beta.5 refuses for the AI roles). Engine `cloud-agent` still needs Copilot for the code role only:
  `roles.code.provider: copilot`, with the top-level `provider` left out or set to another provider. A
  top-level `provider: copilot` is refused, because the text roles take it.
- **The harness's requirements files are locked**: `harness/requirements.txt` and
  `harness/requirements-dev.txt` are Integrity lock paths, agent-locked and in the generated CODEOWNERS
  block. The Integrity lock, light, sentinel and pin check installs take hash-pinned wheels only
  (`--require-hashes --only-binary :all:`), and `harness/requirements.txt` is fully hash-pinned.
- **HX-BOTPR no longer fails a person's pull request with more than 250 commits.** GitHub lists only
  250, so the rest are read through the compare API, and an agent's commit past the 250th is still
  found. A list that still falls short is a clear ERROR, never a judgement on part of it (GATE-9, SI-off
  G3).
- **INT-UNICODE also reads UTF-32 text without a BOM.** A code or text file that reads as no text
  also counts as binary, and blocks an agent's pull request.
- **INT-BASETESTS reads more test-run settings**: a `pytest_plugins` assignment added or changed in any
  Python file, an edit to a plugin module the base loads, `.pytest.ini`, a `setup.cfg` or
  `pyproject.toml` `pytest11` entry point, and tox `[testenv]` commands count as changes to the test run.
- **INT-SETTINGS: a change to a CODEOWNERS line with an escaped space is a hit** (GitHub does not support
  escaped spaces in a path).
- **Weakening check: under Gitleaks `[extend]`, a new rule that reuses a default rule id is a hit**: it
  replaces the default rule.
- **A draft pull request never reports a required integrity name**: the name is "Draft integrity verdict
  (base checked)" whenever the pull request is a draft, and a required name passes only after the full
  integrity suite ran.
- **Removing `condition = "AND"` from a Gitleaks allowlist is a weakening** (`allowlist_added`; review
  of #318, N1): it widens what the allowlist lets through.
- **A person's pull request that carries an agent's commits is judged as an agent's** by HX-BOTPR and
  PR-06 (author or committer of any commit not yet on the default branch).

### Breaking changes

- **A harness pin older than the base commit's is refused** (FR12-3): WF-01 `wf-harness-downgrade`, and
  the new required check "Harness pin check / Pin not older than the base". A planned rollback needs a
  person's pull request with the label `harness-pin-rollback` and an approval of its latest commit by
  someone else with write access. A
  product repo adds the caller `pin-check.yml` (`install-callers` does) and makes its check required
  (upgrade step 15). In a public repo GitHub blocks `pull_request_target` by default: allow it for
  `pin-check.yml` only (Settings > Actions > Policies) before that step (upgrade step 14), or the
  required check never starts and no pull request can merge.
- **`estate.yml` `github_alerts`: `code_scanning` and `secret_scanning` are refused** (FIX10-5). Neither
  key was ever read: EST-07 reads code scanning alerts when `HARNESS_CODE_SECURITY` is true and secret
  scanning alerts when `HARNESS_SECRET_PROTECTION` is true. Delete both lines from `.harness/estate.yml`
  (a copy of the 4.0.0-beta.4 template has them); until then EST-07 in the nightly is ERROR
  `configuration_error` with that message (no pull request check reads these keys). Any other unknown key under `github_alerts` is refused the same way.
- **PR-04, PR-02, PR-02-HX and PR-05 need the scan-prep manifest** (FR10-1): without it they are
  ERROR `scan_prep_missing`, and a text or source file that holds NUL bytes but is no text encoding
  is ERROR `file_not_scannable` (in the pull request's own commits; anywhere on a push to the default
  branch and in the Full security scan). The reusable workflows run the step; nothing to change in a
  caller. Gitleaks git mode now reads files whatever their `.gitattributes` say, so an old secret it
  did not see before now fails PR-04.
- **A settings file with a key written twice no longer loads** (SEC10-4): the settings loader now
  refuses a repeated key in one mapping (before, the last copy silently won). The check that reads
  the file reports ERROR until the repeated key is removed.
- **PR-04 reads every file name** (review of #316): the files Gitleaks' default path allowlist skipped,
  committed dependency folders included, are scanned now, in the tree on every pull request, not only
  in its commits. A secret there now fails PR-04, and a third-party file in a committed dependency
  folder can give a finding of its own (upgrade step 10).
- **The local hook needs Gitleaks 8.25 or later** (was 8.19): its rules use `[[allowlists]]` and the
  vendored default rules ask for 8.25. An older Gitleaks prints the loud "not checked" warning and lets
  the commit through, as before for a version the hook cannot drive.
- **A go-ahead on a stale plan makes a new plan instead of starting work** (SI-13). Before, a go-ahead
  after a `no_change` stop ran the code role again on the same plan, which the AI could not follow.
  Now the plan is made again first, and a person gives the go-ahead again for the new plan (start
  policy `never`). A plan a person wrote is still retried as it is.
- **The Copilot CLI provider is refused for the AI roles**: it needs `api.github.com`, which the agent
  container never reaches. Use `claude`, `claude-subscription` (the new central default) or `foundry` (upgrade
  step 12). The Copilot cloud agent engine is not the Copilot CLI, but it still needs Copilot for the
  code role: a repo that uses it sets `roles.code.provider: copilot` and keeps the top-level `provider`
  off Copilot (the text roles take the top-level provider).
- **Self-improvement code tasks cannot add packages without a mirror**: a code task that adds a NuGet or
  npm package fails to restore unless a person lists a package mirror. An AI patch that changes
  `.gitattributes` or `.gitmodules` is refused; a person makes that change.
- **The Copilot cloud agent engine is refused while the repo has a single code owner** (`self-improve
  on` and `self-improve identity`): its pull requests need a second owner to approve them.
- **`repo-baseline init` no longer rebuilds an existing `baseline.toml`**: it refuses and points to
  `repo-baseline code-owners`; `--rebuild` starts again from the template on purpose.
- **Hidden characters in code block from the bump on**: with the Integrity add-on, a zero-width or
  direction character that a pull request adds to code or an agent-read file, outside RTL text or
  emoji, fails INT-UNICODE (upgrade step 14).
- **Self-improvement tasks cannot add plant rows or plant scripts**: `harness/validate/plants/**` is
  agent-locked and under the Integrity lock. A person adds the plant row for an agent's new check.
- **Dependabot pull requests that touch `.github/workflows/` are no longer auto-merged**: a person
  reviews them (in the harness repo, the Integrity lock also asks for `harness-integrity-change`). The
  same holds in the harness repo for a change to `harness/requirements*.txt`.
- **Agents can no longer change `harness/requirements.txt` or `harness/requirements-dev.txt`** (the
  dependency-fix, harness-fix and new-gate roles included): a person makes those changes.
- **The gate caller's shape is fixed**: a workflow-level `env` or `defaults` in `pr-gate.yml` fails WF-01
  and the pin check, the `verdict` step names `shell: bash`, the gate job's id must be `harness`, and an
  edited `verdict` job fails the pin check. `install-callers` writes the new `verdict` job; a
  Dependabot pin bump does not, so it fails: a person runs `install-callers` on a new branch from the
  default branch, opens their own pull request and closes the Dependabot one. `install-callers` refuses
  a caller whose gate job has another id and says what to rename (upgrade step 13).

### Since beta.4

- Harness repo only: its CODEOWNERS integrity block owns the Integrity lock paths, and the
  `repo-baseline` plants follow the review ruleset and the single owner's bypass (the control is clean
  again, and the escape and CODEOWNERS plants plant their weakness again).
- **Round 11 release review fixes** (FIX11):
  - `harness/bin/req-check.sh` no longer has a ShellCheck finding (SC2020) that counted as new against
    `main`, so the release pull request's HX-SHELLCHECK is not blocked (0 new against beta.4).
  - Full security scan: a binary too large to scan for secrets now fails the run, is named under "Not
    checked" ("secrets in large binaries") and is no longer a count in the headline, as README says. A
    secret found only in a UTF-8 copy of a file in the current tree (UTF-16 with a name that is not a
    text or source extension, or a NUL-stripped binary) is shown as still in the current code (rotate
    now), no longer as history only.
  - The upgrade list from beta.4 is the same in this file and in USING section 11 (a test keeps them
    equal). It gains a step before the bump that lists the UTF-16 and unreadable files the gate now reads,
    the `install-hooks.sh --target ../APP` re-run for the new pre-commit hook and the Issues tables redeploy; the
    `agents-md` step uses `HARNESS_REPO_ROOT` (run as written before, it checked the harness clone, not the
    product repo); the dashboard step no longer tells you to redeploy `estate-dashboard` (refused on an
    installed estate; `--replace` throws away the team's edits). The `agent_instructions_stale` fix hint,
    USING, SETUP-GUIDE 1.15 step 7 and TO-CONFIGURE give the `HARNESS_REPO_ROOT` form too.
  - Harness repo only: the selftest and selftest-added jobs pull the pinned Gitleaks image from the ghcr.io mirror, and the
    Docker tests run it with `--pull never` (skipped when the image is not there; a Gitleaks run that
    fails is a failed test, never a missing report). The job's limit is 40 minutes (it took 18 to 23 of 30).
  - Harness repo only: the agent guard hook and the generated agent instructions list the harness repo's
    Dockerfile and Containerfile lock, which HX-BOTPR already applied.
- **No test of the harness depends on the day it runs** (FIX10-1). HX-SELFTEST would have gone red in the
  harness repo on 11 and 12 Jan 2027 with no change by anyone: a fixed quarantine date and three tests
  that judged the shipped baselines' expiry with the real clock. The tests now freeze their clock or set
  the baselines' `expires` from the day they judge by (the shipped dates are unchanged), and a new test
  (`tests/test_400_fxr10_clock.py`) runs, with the clock 60 and 400 days ahead, every test file and quick
  planted suite whose code reads the clock (found by searching for `date.today()`, `datetime.now(`,
  `utcnow(` and `time.time()`) plus the listed ones whose clock is read inside harnesslib, so a new fixed
  date fails on the pull request that adds it.
- **SETUP-GUIDE 1.6 step 2 names the baselines' `expires`** (FIX10-2): every date in the template is an
  example to set, and an expired baseline is a configuration error that blocks every pull request.
- **`setup.sh self-improve` names the real python problem** (FIX10-3): a `python3` older than 3.11 (a
  stock macOS has 3.9) is named with its version and path and the virtual environment of SETUP-GUIDE 0.4,
  instead of "pip install pyyaml", which could never help; a `python3` without PyYAML is told to install
  it into that Python. `setup.sh doctor` and `status` show the version and path of the `python3` they
  use. The guide's `agents-md` lines use the Python of 0.4.
- **`HARNESS_RELEASE_TOKEN` in every private harness list** (FIX10-4): USING "Private harness checklist"
  step 5, the README "Private harness repo" paragraph, SETUP-GUIDE 0.4 and Appendix B. Set it in each
  product repo, as an Actions and a Dependabot secret, before the harness repo goes private.
- **Weekly self-improve scan: no red "Artifact not found"** (FIX10-6) when `missed_secrets.enabled:
  false` or `si-secret-alerts` failed: si-detect downloads the facts only when that job succeeded. The
  `not_enabled` and `no_app` notices name `missed_secrets.enabled: false` as the way to switch the detector off.
- **PR-09, EST-02 and HX-VERSIONS read `global.json` as the .NET SDK does** (FIX10-7): a UTF-8 byte order
  mark ("UTF-8 with signature" in Visual Studio) and `//` or `/* */` comments are fine. A file that is
  still unreadable gets a fix hint (`global_json_unreadable`).
- **The annotation next to the red X names the job** (FIX10-8): "Open the Build, vulnerable packages
  and unit tests job log ...", no longer "Open the  log".
- Test hygiene (FIX10-9): `test_no_hardcoded_repo` takes the repo from a github.com remote only, so a clone
  of a local mirror no longer fails it.
### Stricter

- Code-owner review on the settings and integrity paths (the generated CODEOWNERS block), the agent
  identity floor (`setup.sh self-improve identity`), and two code owners for the Copilot cloud agent
  engine. Sentinel cases: none.
- The self-improvement AI jobs reach only the AI provider (the agent container and its proxy).
  Sentinel cases: none.
- PR-07-DOCKER scans Dockerfiles and compose files; it warns until 2027-02-18, then blocks. Sentinel
  cases: none.
- The Integrity verdict and, in the harness repo, the Integrity lock; the pin check holds the gate caller
  to the release's shape; INT-UNICODE, INT-PHRASES and the stop on injected outside content. Sentinel
  cases: none.

### Loosened

- With a single code owner, that owner may bypass the review ruleset through a pull request. Each use is
  listed by GH-BASELINE, and the required checks are never bypassed. Sentinel cases: none.
- A pull request from a ruleset-protected branch of the same repo (a promotion, such as an integration
  branch into the default branch) is a person's pull request, even with agent commits or 250 commits or
  more. Sentinel cases: none.

### Upgrading from 4.0.0-beta.4

1. Before the bump, find the files that the gate reads for the first time. From a harness clone at the
   new tag, with the product repo's clone (APP) on its default branch: `cd dotnet-azure-security-harness/harness/lib`,
   then `t=$(mktemp -d); ~/.venvs/harness/bin/python -m harnesslib scan-prep --dir ../../../APP --scope-all
   --copies-out "$t/copies" --attributes-out "$t/attrs" --manifest "$t/prep.json"` (it changes nothing in
   APP; no output means nothing to do). A line "is utf-16-le: scanned as UTF-8" (or another UTF-16 or UTF-32 form) names a file that
   PR-04 now reads on every pull request, whether the pull request touches it or not: an old secret in it blocks every pull request from the bump on, and secrets
   have no exception route. Look in each one for a password, key or connection string; rotate and remove
   it, or save the file as UTF-8. A line "file not scannable" names a file with a text or source name
   that holds NUL bytes and no text: the bump pull request can be green, but the first push run on the
   default branch is ERROR for PR-02, PR-02-HX and PR-05 until it is fixed (step 4). A line "was skipped by the Gitleaks dir scan before 4.0.0-beta.5" names
   a file PR-04 reads for the first time: a text file whose name the dir scan skipped (some ordinary .NET
   file names among them), a text file that starts like a binary, or an archive whose stored
   (uncompressed) `.tar` or `.zip` members are now read.
   An old secret in one blocks the first pull request after the bump: check it the same way.
2. Delete `code_scanning: auto` and `secret_scanning: auto` under `github_alerts` in
   `.harness/estate.yml` (beta.4 never read them, so deleting them first changes nothing). From beta.5
   they are refused: the nightly EST-07 is ERROR `configuration_error` until they are gone. No pull
   request check reads them.
3. With self-improvement in use, write the agent instructions again and merge the change by a person's
   pull request ([Agent instructions](docs/USING.md#agent-instructions-agents-md)): from `harness/lib` of a
   harness clone at the new tag, `HARNESS_REPO_ROOT=../../../APP ~/.venvs/harness/bin/python -m harnesslib
   agents-md --write` (SETUP-GUIDE 1.13 step 2). Without `HARNESS_REPO_ROOT` the command checks the folder
   it runs in, not the product repo. The locked path list grew: every `.gitattributes`, `.dockerignore`
   and `estate.yml`, and anything in a `.git` folder. Without it the nightly HX-SELFIMPROVE fails
   `agent_instructions_stale`.
4. A file the gate names as `file_not_scannable`: if it is text, save it as UTF-8; if it is binary (a
   test fixture), give it a name that is not a text or source extension.
5. The local pre-commit hook now also blocks a commit that stages a secret in a file git shows as
   binary, a key container file (`.pfx`, `.p12`) with a private key marker included, as PR-04 already
   did at the pull request. The hook is a copy in the product repo's `.githooks/`: from the root of the harness clone at
   the new tag, re-run `harness/bin/install-hooks.sh --target ../APP` and commit the
   changed `.githooks/` files (step 10 says what else this brings), or developers keep the beta.4 hook.
   To pass it, remove the file from the commit, or keep it out of the repo.
6. A settings file in your settings folder that writes a key twice no longer loads: remove the
   repeated key (beta.4 reads the file the same way without it, so this can come first too).
7. Redeploy the harness's Azure part from a clone of the release: `setup.sh plan upgrade`, then
   `setup.sh upgrade`. It redeploys the harness alert rules (`github-alerts`, revision 3 to 4: every
   event rule is now stateful, so one row pages once), `notify` (revision 3 to 4) and the GitHub
   dashboards (revision 8 to 12: it fixes the two Issues tables that list titles, which keep failing
   without it, and adds the new check names to the check names table). `setup.sh github-dashboards` alone is
   no longer enough. An estate still on the 3.x core (`HARNESS_AZURE_SCHEMA` 3) runs `setup.sh core`
   first, or `setup.sh upgrade`, which redeploys core because its revision rose. `setup.sh upgrade`
   pages W-4 once for each resource type it writes (it redeploys the alert rules). The Azure and Entra
   part is the team's, and `upgrade` never touches it: where it is installed, redeploy its starter rules
   with `setup.sh estate-alerts --rule NAME[,NAME]` (revision 4 to 5; a bare `setup.sh estate-alerts` is
   refused and lists the names; `--rule` replaces that rule, a portal edit to it included), and run
   `setup.sh estate-vpn` again where the VPN kit is installed (revision 5 to 6). Until then those rules
   can page twice for one row. The Azure and Entra dashboard can stay as it is: `setup.sh status` shows
   its revision as 5, "this release 7", but the shipped copy only gained two check names, HX-SHELLCHECK
   (harness repo only) and PR-07-DOCKER. Without the redeploy a PR-07-DOCKER row shows its check id in
   place of its title, nothing more, and `setup.sh estate-dashboard --replace` would throw away the
   team's own edits to it.
8. Every plan written before this release counts as made for another harness version, so the next
   go-ahead on a task that has not finished makes its plan again. For a task the detector opened
   before this release, run the workflow once by hand (`task: scan`) before that go-ahead: the scan
   records the scope the detector names now (for a new scan workflow, with its agent-added registry
   entry), and the re-plan applies it. Without it the new plan keeps the old scope.
9. Optional: `limits.plan_max_age_days` (default 14, 1 to 365) in `self-improve.yml` sets how old a
   plan may be.
10. The `install-hooks.sh` re-run of step 5 also makes `.githooks/gitleaks.toml` one merged file (the old
   copy extends the default rules with their path skips); commit `.githooks/`. Developers update
   Gitleaks to 8.25 or later. Then check the first pull request for PR-04 findings in files that were
   skipped by name before: remove a committed `node_modules` from git (`npm ci` restores it), and move
   a real secret out; a false positive in a library or lock file goes to the harness owner.
11. By hand, in the product repo's own `stack-manifest.yml` in the settings folder (a seed file the
   upgrade never rewrites). Needed when the `dotnet-runtime` line `kev_product_patterns` still holds
   `(?! Framework$)`. Replace that line with the template's:
   `kev_product_patterns: ['(?<![\w.])\.NET\b(?!\s*Framework\b)', '\bASP\.NET Core\b', '\bKestrel\b']`.
   The new release already stops the false critical KEV page for a .NET Framework entry that lists
   other products (CVE-2020-1147); the new pattern also stops it for a KEV "Multiple Products" entry,
   whose name and description are matched as free text. Safe on beta.4.
12. With self-improvement on, check the provider before the bump. The central default is now
   `claude-subscription` (it was `copilot`).
   - A role with `provider: copilot` in `.harness/self-improve.yml` (other than the code role of the
     cloud agent engine, next bullet): set `provider: claude-subscription`, `claude` or `foundry`. From beta.5 the AI roles run in a container that never reaches GitHub, and
     the Copilot CLI needs `api.github.com`, so the switch stops with exit 3 on `copilot`.
   - The Copilot cloud agent engine (`code_engine: cloud-agent`) is not the Copilot CLI and still needs
     Copilot, for the code role only: set `roles.code.provider: copilot`, and leave the top-level
     `provider` out (`claude-subscription`) or set it to `claude` or `foundry`. The text roles take the
     top-level provider, so a top-level `provider: copilot` stops the switch with exit 3, and with no
     Copilot provider for the code role the settings do not load. This holds also for a repo that used
     the engine with no `provider` of its own (the old default). It also needs two code owners (step 15).
   - No `provider` and engine `runner`: the AI roles now use `claude-subscription`; set up its
     credential (SELF-IMPROVEMENT.md) or name another provider.
   Safe on beta.4.
13. Re-pin: from the root of the harness clone at the new tag, `python3.12 harness/bin/install-callers
   --repo-dir ../APP --version 4.0.0-beta.5`, check the dry run, then the same with `--apply` (USING
   section 11). Steps 1, 2, 6, 11 and 12 are safe on beta.4, so they can come first. It also adds the new caller `.github/workflows/pin-check.yml`.
   With the Integrity add-on in the harness clone it also adds the add-on's `integrity` and
   `integrity-verdict` jobs to `pr-gate.yml`, at the same release; from beta.5 the pin check fails a
   caller without them, or with jobs that differ from that release's part (a hand-copied or earlier
   part included: run `install-callers` again, never edit them). `install-callers --apply` also writes
   the release's `verdict` job (it gained `shell: bash`); do not edit it. A Dependabot pin bump from
   beta.4 moves only the pin, so it fails WF-01 (`verdict differs from the template job`) and the pin
   check. Never push onto the Dependabot branch: a person makes a new branch from the default branch,
   runs `install-callers --version 4.0.0-beta.5 --apply` there, opens their own pull request and closes
   the Dependabot one. A gate caller with a workflow-level `env` or
   `defaults` fails WF-01 and the pin check: take them out. The gate job must keep the id `harness`:
   `install-callers` refuses another id and says what to rename.
   Before that pull request merges, create the label `harness-pin-rollback` by hand (GH-BASELINE requires
   it from beta.5 on): `gh label create harness-pin-rollback --repo OWNER/APP --color b60205`. Do not run
   `repo-baseline plan --apply` for it yet: on a beta.4 `baseline.toml` it would also apply step 15's
   ruleset change before the code owners are recorded. From the bump until step 15's plan is applied,
   the nightly GH-BASELINE FAILs `code_owners.recorded` and `codeowners.integrity_block`, so do steps 14
   and 15 right after this pull request merges.
14. Before the first `repo-baseline plan --apply` after the bump (step 15). That apply makes the pin
   check required at once, and with the Integrity add-on the Integrity verdict too, so these come first:
   - In a public repo, allow `pull_request_target` for `pin-check.yml` only (Settings > Actions >
     Policies), as for `self-improve-pr.yml`. GitHub blocks it by default, and a required pin check that
     never starts holds every pull request.
   - With the Integrity add-on: from `harness/lib` of a harness clone at the new tag, run
     `~/.venvs/harness/bin/python -m harnesslib.integrity unicode-report --tree ../../../APP` (read only;
     it lists what INT-UNICODE would flag in the whole tree). Fix each line it lists as blocking (no label
     accepts INT-UNICODE; a line you cannot fix, such as one in a vendored library, needs the break glass
     of INTEGRITY.md, so plan it first): from the bump on, a zero-width or direction character that a
     pull request adds to code outside RTL text or emoji blocks.
15. Code owners and the required checks, after the pull request of step 13 is merged and step 14 is
   done. Code owners are needed when `.harness/baseline.toml` has no `[code_owners]` table, or GH-BASELINE
   fails `code_owners.recorded` or `codeowners.integrity_block`. In APP, the product repo's clone on a
   new branch, with `RB=../dotnet-azure-security-harness/harness/github/repo-baseline/repo-baseline`
   (the harness clone at the new tag), run `python3.12 $RB code-owners --owners LOGIN[,LOGIN] --repo
   OWNER/APP`. Each login must be a person with write access, never a bot or
   an agent. With one owner, `--fallback` is `owner_bypass_review_ruleset` (the default: that owner may
   bypass the review through a pull request, and GH-BASELINE lists each use) or a second reviewer's
   login. It adds only `[code_owners]` to `baseline.toml` and a generated block at the end of
   `.github/CODEOWNERS`; every other line stays. Merge that change by a person's pull request. Then, also
   when no code owners change was needed, in APP on the default branch, run
   `python3.12 $RB --config .harness/baseline.toml plan --repo OWNER/APP --resolve` (a dry run that
   reads the repo) and apply the printed ruleset changes with the same command, `--apply` in place of
   `--resolve`: the approvals, code-owner review and
   last-push approval move from `baseline-default-branch` into the new `baseline-code-owner-review`.
   With one owner and the bypass fallback the plan lists that move as weaker, and `plan --apply` needs
   `--allow-weaker`. The same apply adds "Harness pin check / Pin not older than the base" and, with
   the Integrity add-on, "Integrity verdict (base checked)" to the required checks of
   `baseline-default-branch`, each only once the default branch's caller has it (`pin-check.yml`, the
   `integrity-verdict` job of `pr-gate.yml`): a required check that never reports would hold every pull
   request. If one was not there yet, run the plan and the apply again once it is. Do not list either
   check in `.harness/baseline.toml`. A ruleset that already requires the short name "Pin not older
   than the base" never gets it reported: replace it with the full name. A private harness repo: the
   pin check caller passes `HARNESS_RELEASE_TOKEN` as the gate caller does. `repo-baseline init` no
   longer rebuilds an existing `baseline.toml`; `--rebuild` starts again from the template.
16. By hand, with self-improvement on: open the self-improvement App's settings and remove the
   Workflows and Administration permissions if it has them. Then run `harness/azure/setup.sh
   self-improve identity` (read only; for an App on a personal account, first set
   `HARNESS_SI_APP_KEY_FILE` to your local copy of the App's key). It fails when the App has either permission, is a code owner or is a ruleset bypass actor, and when a
   `copilot*` login is a code owner.
17. With `HARNESS_CODE_SECURITY` set to `true` and JavaScript or TypeScript in the repo (an ASP.NET Zero
   MVC app has many files under `wwwroot`): from the bump on, CodeQL analyses them too, under the
   category `harness-codeql/javascript-typescript`. Expect a first backlog in the Security tab. EST-07
   holds those alerts until 2027-02-22 and then counts them with the normal deadlines, so a repo that
   upgrades later has less time. New alerts in the code a pull request changes are blocked at once by
   the code scanning rule. Alerts of a repo's own `/language:javascript-typescript` analysis keep their
   normal deadlines. An old `/language:javascript-typescript` analysis that no longer uploads shows as
   stale in the Security tab and can be deleted there.
18. Optional, self-improvement: `HARNESS_AGENT_RUNNER` (repo variable) pins the runner of the AI jobs:
   `ubuntu-latest` (the default, nothing to set) or `ubuntu-26.04`. A code task that adds a NuGet or npm
   package fails to restore unless a person lists a package mirror under `egress.package_mirrors` in
   `.harness/self-improve.yml`. An AI patch that changes `.gitattributes` or `.gitmodules` is refused: a
   person makes that change.

### Upgrading from 4.0.0-beta.4: the harness repo itself

For the repo that holds the harness (and a team's own copy of it). Each step is by hand, by a person
with admin rights.

1. Run `repo-baseline plan --resolve` and apply it: it creates `baseline-code-owner-review` (with the
   single owner's bypass through a pull request) and updates `baseline-default-branch`. Until then the
   nightly GH-BASELINE fails. If `codeowners.integrity_block` reports "differs", run
   `repo-baseline --config .harness/baseline.toml owners-block --codeowners .github/CODEOWNERS` and
   commit the change.
2. In a public repo, allow `pull_request_target` for `.github/workflows/addon-integrity-lock.yml`
   (Settings > Actions > Policies, beside `pin-check.yml`), or the Integrity lock never starts.
3. Set the repo variable `HARNESS_INTEGRITY_BASES` to the long-lived branches pull requests go into
   besides the default branch (exact names, comma separated, no globs). Until then a pull request into
   any other branch fails the Integrity lock and the integrity verdict.
4. Turn on "Restrict creations" in the ruleset for `feature/*` and `release/*`, with no bypass for the
   self-improvement App, so that only people create those branches.
5. Require the integrity checks only once they report, under their "(base checked)" names (older names
   are reported by nothing):
   - "Branch integrity verdict (base checked)" in the `feature/*` and `release/*` ruleset, after step 3,
     once a pull request into such a branch shows it;
   - "Integrity verdict (base checked)" on the default branch, once a pull request into it shows it;
   - "Integrity files unchanged (base checked)" only after a release that carries the lock is on the
     default branch, then on every branch. The lock runs from the default branch's copy, so before that
     it never reports: never require it on an integration branch earlier, or every pull request there
     waits for ever.

   A required check that never reports holds every pull request. Once the default branch holds the
   lock, a change its no-label rules refuse (for example renaming a check name or a canonical job the
   lock judges) cannot pass on any pull request, the release pull request included: it needs the
   break-glass step (INTEGRITY.md).

## 4.0.0-beta.4 (23 Dec 2026)

**The fourth beta of 4.0.0**: what an agent adds starts as block-new (owner decision 23 Dec 2026,
DECISIONS-4.0 D14), a missed-secret detector that compares GitHub secret scanning with the gate's own
Gitleaks scan, an **Issues** report on the Harness health dashboard, self-improvement stop and audit
fixes, and review fixes that keep an agent's 56-day warn window to what the agent really adds. Like the earlier betas, only a product repo with `harness_channel: beta` in `.harness/updates.yml`
takes it. The upgrade needs a person: a new App permission, `agents-md --write` and a dashboard redeploy
(below).

### Breaking changes

- **What an agent adds starts as block-new** (D14): a check, rule or code scanning job added by a
  self-improvement task blocks new findings at once; findings in code that was already there warn for 56
  days, then block like any other check of its kind. The dates are in `harness/config/agent-added.yml`;
  the push guard and HX-BOTPR refuse an agent change without its own new entry, with another date than
  added + 56 days, with an entry for something it does not add (`window_added`) or a change to an existing
  entry (`window_changed`). A person may set any date; a date later than added + 56 days needs an `owner:`.
- **A check your rollout.yml does not list** is block-new until its date when an agent added it (before:
  block). List the id in `.harness/rollout.yml` to choose another mode.
- **Agents may not add or change secret detection rules**: the Gitleaks configuration (`gitleaks.toml`,
  `.gitleaks.toml`) is agent-locked in every category, and an agent may not add to a licence list.
  `UNLISTED_4_0` (the modes of unlisted 4.0.0 checks) is part of the lock table: an agent may not change it.
- **EST-07** holds the open alerts of an agent-added code scanning job until its date.
  `code-scan-extra.yml` (added 23 Dec 2026): its alerts fail EST-07 from 17 Feb 2027 (before: 23 Jan 2027).
- **New result key `WINDOW_FINDINGS`** and reason `agent_rule_window`: findings of an agent-added rule in
  code the pull request does not change, before the rule's date. A FAIL with only these warns, even in a
  locked check; the report says "(new rule, blocks from <date>)" and "Blocks soon" lists the rule.
  `parse-checkov` reads the pull request's changed files from its base commit (`--base-ref` or
  `HARNESS_BASE_REF`) for this.
- **New result key `NOTICE`** and a **Notices** list in every verdict report: lines a check asks to show on
  every run, also when it passes. From 14 days before an agent-added check's, rule's or scan's date the
  nightly's Notices list names it and the date (HX-SELFIMPROVE; EST-07 counts a scan's held alerts in the
  harness repo; the gate's Blocks soon list counts a check's or rule's findings), and every entry whose
  date is later than added + 56 days is listed with its date and owner, so a postponed check is never
  silent. Before, these lines sat in a passing row's detail, which no summary shows. A product repo's
  nightly names checks and rules only (an agent-added scan is a harness repo workflow).
- The self-improvement prompts give the agent the two dates (`$window_added`, `$window_date`); the
  coverage route for a code scanning gap may change `harness/config/agent-added.yml`.

### Upgrading from 4.0.0-beta.3

In this order; the same list, with the reasons, is in USING section 11 ("Upgrading from 4.0.0-beta.3
to 4.0.0-beta.4").

1. Re-pin the callers: `install-callers --version 4.0.0-beta.4 --apply`. No caller gains a line.
2. With self-improvement in use, run `python -m harnesslib agents-md --write` (the locked path list
   changed: `agentadded.py` and the Gitleaks configuration) and merge the change by a person's pull
   request. Without it the nightly HX-SELFIMPROVE fails `agent_instructions_stale` while
   self-improvement is on.
3. Give the harness GitHub App the repository permission **"Secret scanning alerts: Read"** and accept
   the changed permissions on each installation. Without it the weekly scan shows a notice and a red step
   annotation every week and the missed-secret detector does not run; everything else works.
4. Redeploy the dashboards: `setup.sh upgrade` (or `setup.sh github-dashboards`, revision 7 to 8), from a
   clone of the release. Without it the Harness health dashboard has no Issues row. No other Azure
   template changed: the issue rows use columns the results table already has (no step `core`).
5. The missed-secret detector is on by default (new setting `missed_secrets` in `self-improve.yml`:
   `enabled: true`, `issues_per_scan: 5`): issues for a person start with the first weekly scan after
   step 3, nothing to opt in.
6. `HARNESS_SI_WRITER_LOGINS` must hold the App's bot login (`<app-slug>[bot]`), as the gate already
   requires: the nightly status step now reads it.
7. A repo that wants another mode for an agent-added check lists the id in `.harness/rollout.yml`.
8. For the stop and audit fixes: nothing. A task left `harness-working` by a switch-off in beta.3 is
   handed over (or resumed by a new go-ahead) at the next decision on its issue.

### Since beta.3

**Added**

- **Missed-secret detector (self-improvement).** The weekly scan compares GitHub secret scanning
  alerts (open, or resolved as revoked in the last 30 days) with what the gate's own Gitleaks scan
  reports at the same commit, path and line. An alert Gitleaks does not report becomes an issue for a
  person (issue only, `harness-needs-human`, locked class `secrets`, no AI role, no agent task; the
  Security owner assigned; `repo-config` in a product repo, `harness-fix` in the harness repo). One issue
  per alert at a time: closed as not planned it is not raised again; closed as completed it is raised
  once more if the alert is still open 30 days later. The issue says to rotate the secret first, then
  have a person decide whether Gitleaks needs a rule, and never holds the secret or any part of it. In a
  private or internal repo it names the path, line, commit and whether push protection was bypassed; in
  a public repo (or when the visibility cannot be read) only the alert number, link and type. Alerts a
  person resolved as a false positive, used in tests or won't fix are not raised. Missed secrets are
  raised first and count only against their own cap (new setting `missed_secrets`: `enabled: true`,
  `issues_per_scan: 5`), never against `issues_per_run`, so a run of new alerts cannot push the other
  signals back; a switched-off category does not silence them. The alerts are read in the new job
  `si-secret-alerts` (environment `harness-self-improve`, no AI) with the harness GitHub App's token
  scoped to Secret scanning alerts: read only; `missed_secrets.enabled: false` skips that job (no App
  token minted, no alert read; `si-switch` output `missed_secrets`).
- **An "Issues" report on the Harness health dashboard** (a new row): the harness's own issues as of
  each repo's nightly listing, by state (new, waiting for go-ahead, working, ready for review, stopped,
  needs a person) and category; per repo the open count, the oldest and how many need a person; the
  issues that need a person with the wait or stop reason in plain words; issues opened and closed per
  week; agent pull request outcomes (merged, rejected with the `si-reject` reason, rolled back); attempts,
  AI review rounds and spend per task; and issue-only items routed to a person by detector, with a line
  reserved for missed secrets. Issue and pull request numbers link to GitHub. Redeploy step
  `github-dashboards` (`setup.sh upgrade` does).
- **The nightly status sends one `self_improve_issue` row per task issue** (open, or closed in the last
  8 days) and a marker row per listing, and the audit row of a new issue names its detector (`source`).
  They use columns the results table already has: no new schema, no step `core` redeploy. The repo
  nightly's status step now reads `HARNESS_SI_WRITER_LOGINS`, so issues the harness App opened are
  counted.
- **The weekly backlog report issue** has a section "Agent-added checks: blocking soon or postponed"
  (30 days ahead, and every stretched date with its owner).
- **The planted suites run on every pull request of the harness repo**: every quick T2 suite except
  `baseline` runs in HX-SELFTEST (in parallel, about 30 seconds), so a stale plant or control fails the
  pull request that makes it stale.

**Fixed**

- **A task stopped by the live switch-off is no longer stranded.** The next decision on its issue
  (a go-ahead, or a scan that triages it) sees that the run which last started work on it ended with
  nothing after it, and writes the stop that run could not write (`switched_off`, with the run's id).
  This frees the open agent work slot. A go-ahead given since resumes the task at once. Otherwise
  the task goes to a person, and a go-ahead added after the stop retries it. A run cancelled or
  failed before it wrote anything is recovered the same way. Runs still in progress, unreadable runs
  and the cloud-agent engine are left alone.
- **AI review audit rows** now carry provider, model, effort, effort honoured, prompt hash and size,
  and spend. The rows of the judge and apply-review steps name the pull request head commit they
  judged, not the default branch head.
- **si-code, si-push and si-assign** look up their artifact first. When nothing started for an
  issue, they do nothing without a red "artifact not found" annotation. A lookup that finds nothing is
  asked once more after 10 seconds, and a leg that does nothing says so in a notice on the run page.
- **The AI review no longer asks to move an agent-added entry to today**: the review prompt accepts an
  `added` date written on an earlier attempt (HX-BOTPR checks the exact range), and the plan prompt no
  longer bakes in literal dates, which the code step read days later.
- **Two planted controls were stale** (red on the beta.3 release commit): `botpr-codescan-value-goahead`
  (no May change line, a language outside the allowlist, a base workflow WF-01 refuses) and
  `botpr-additive-new-workflow-ok` (a job name the base fixture already used). Both pass again, so the
  D5 value addition and the D13 new workflow are proven end to end.
- `test_start_policy_table_for_every_category` no longer depends on the directory pytest starts in.
- **An agent can no longer give an existing rule or check a warn window** (review round 7, SEC7-1). A
  rule or check id counts as added only when it is nowhere in the base tree: every Semgrep rule file,
  every custom Checkov check (ids read from the Python code, never a comment) and every locked rule,
  compared on the name Semgrep reports. A repeated or colliding id, a Semgrep id that is not
  `harness-<name>`, a custom check id that is not `HX_<NAME>` or sits in a subfolder, and an entry for a
  locked rule are refused (`window_added`); a locked rule's finding is never windowed.
- **An agent-added code scanning job must scan what its alert category says** (SEC7-2): one init step
  with `languages: ${{ matrix.language }}`, a matrix with the single key `language`, no `category`
  input, and only languages no base workflow scans. EST-07 can no longer hold an existing scan's alerts.
- **PR-07 with `infra_dir: .`** compares paths in one form (SEC7-3): a new finding of an agent-added
  Checkov check in a changed file at the repo root blocks again instead of warning.
- **Stranded-task recovery** never fires while a run on the task branch is queued or in progress (a
  person's re-run of the gate keeps its id and creation time), and judges a gate run by its latest
  attempt (SEC7-4).
- **An `agent-added.yml` entry's `added` never changes** (FIX7-4): the pull request gate in the harness
  repo refuses a changed `added` (a configuration error) and an `added` later than tomorrow, so a
  postponed date is always "stretched" (needs an `owner:`, listed every nightly).
- **An agent-added code scanning job must name its languages** (review round 8, SEC8-1): an init step
  with an empty or blank `languages` (CodeQL then detects the languages itself), or none, is refused;
  every input an added workflow step sets must hold a value, and a `need:` input of
  `agent-workflow-actions.yml` must be set and not empty. EST-07 holds no agent-added scan's alerts while
  any workflow has a scan whose languages cannot be read.
- **CodeQL language aliases count as one language** (SEC8-2): `javascript`, `typescript` and
  `javascript-typescript` (also `c`/`cpp`/`c-cpp`, `java`/`kotlin`/`java-kotlin`, `csharp`/`c#`) are
  compared as one when an agent adds a scan and when EST-07 holds alerts, so a second alias never gets a
  fresh 56-day window.
- **A list input of a scan step is read as CodeQL reads it** (review round 9, SEC9-1): `languages` and
  `queries` are split on commas only, so an agent change that writes `security-extended
  security-and-quality`, one value per line, a leading or trailing comma or a repeated value (which
  would stop the scan at its init step) is refused, on a new step and on the init step of a scan that
  exists. An existing step may only gain well-formed values.
- **Two aliases of one CodeQL extractor added in one change are refused** (SEC9-2), such as a
  `javascript` and a `typescript` job: the run-time rule would hold neither.
- **EST-07 says why an agent-added scan's hold does not apply** (SEC9-3): a notice names the cause (a
  workflow that does not read, a scan whose languages are not named, another workflow scanning the same
  language), and the nightly and the weekly backlog report list the entry as "hold suspended" instead
  of a date still ahead.
- **EST-07 applies the guard's job shape at run time** (SEC9-4): a registered workflow with a code
  scanning job whose matrix and `languages` differ, or that sets a `category`, holds none of its alerts
  (a notice says so). A `languages` of only a byte order mark counts as not named.

## 4.0.0-beta.3 (23 Dec 2026)

**The third beta of 4.0.0**: fixes from the beta.2 release review, a stricter WF-02, and agents that
may add to workflows that are not locked (owner decision 23 Dec 2026, DECISIONS-4.0 D13: the harness
repo only, additive only). Like the earlier betas, only a product repo with `harness_channel: beta` in
`.harness/updates.yml` takes it. No Azure template changed since beta.2 (no redeploy). The agent
instructions block text changed: run `agents-md --write` where self-improvement is in use.

### Breaking changes

- **WF-02 blocks GitHub Actions expression injection**: an untrusted event value expanded with
  `${{ }}` into a `run:` script or `github-script`, also through `env:` (`wf-expression-injection`).
  It also catches values passed through two env entries, `}}` inside string literals, and label,
  milestone and release text; a pure comparison is no longer reported (SEC5-9).
- **New optional caller secret `HARNESS_SI_VARS_TOKEN`.** Every self-improvement job that spends AI or
  pushes reads `HARNESS_SELF_IMPROVE` when it starts, through this secret; without it, off acts from
  the next run and the job prints the `gh run cancel` command.
- **New stop reason `push_blocked`**: the default branch moved and changed the patch's files, a branch
  moved, or the checkout did not match. No SI-1 alert, and a go-ahead given after the stop retries.
  Before, these stopped as `patch_refused` and raised SI-1.

### Upgrading from 4.0.0-beta.2

- Before upgrading, search your own workflows for `${{ github.event...` or `${{ github.head_ref }}` inside `run:`. Move them to `env:`, or record them with `harnesslib wf-baseline` (WF-02 `wf-expression-injection` blocks new findings).
- Run `install-callers --version 4.0.0-beta.3 --apply`. It re-pins the callers and adds the HARNESS_SI_VARS_TOKEN line to both self-improvement callers (`install-callers` adds missing by-name secret lines to existing self-improvement callers; doctor and HX-SELFIMPROVE name a caller that lacks one). Add the line by hand to a caller you maintain yourself.
- Optional: store a fine-grained token with Variables: read as an environment secret of `harness-self-improve`, never at repo level.
- With self-improvement in use, run `python -m harnesslib agents-md --write` and merge it.
- Open issues follow the detector on the next scan while no work has started. Stopped beta.2 drafts are not migrated.

### Since beta.2

**Added**

- **Extra code scanning for the harness repo, added by the harness's own agent** (issue #270, PR #293: the first change the harness found, planned and built for itself under the additive rule). The new `.github/workflows/code-scan-extra.yml` scans the harness repo's own Python with CodeQL (build mode none, `security-extended` queries). It runs on pull requests, on pushes to `main` and on Mondays at 05:23 UTC, and only when the repo variable `HARNESS_CODE_SECURITY` is `true`. It reports to code scanning, not to the verdict. Before this, no code scan read the harness's Python files (coverage signal `coverage:language:python:code-scanning`).
- **Agents may add to workflows (D13).** Agents may add a workflow, or add jobs and steps to one that is not locked, in the harness repo (kind `additive`). Only with a person's go-ahead on a new-gate or harness-fix task whose May change line names the file. Added steps use only pinned actions listed in `harness/config/agent-workflow-actions.yml`; no `run:` step, no secrets, nothing removed. The runner's guard refuses anything else before it is pushed; HX-BOTPR checks again from the base commit. The code prompt spells out the additive workflow rule in full.
- **Coverage.** A harness-repo code scanning gap that a listed, pinned action can read without a build is now a normal harness-fix task (May change `.github/workflows/code-scan-extra.yml` and `harness/CHANGELOG.md`), not a person's issue. A Dependabot coverage issue names both `.github/dependabot.yml` and the update settings file the gate compares it with; `repo-config` may add to `harness/config/updates.yml` in the harness repo. A coverage issue whose fix only a person can make (a locked workflow, a repository setting) is opened for a person: `harness-needs-human`, no AI roles, no go-ahead asked for; a go-ahead on it is removed with the reason. Open issues that have not started are handed over on the next scan.
- **Audit rows and reports.** Audit rows carry provider, model, effort, effort honoured, prompt hash and size, and spend on the text-role and code-attempt rows. Code-attempt rows also carry run, commit, category and dedup_key. Triage writes `detect` rows (SI-6). `task=report` outside days 1 to 7 writes this month's lessons so far, and the job says so; a scan on those days names the next date (SI-9). When a task resumes, the resume record names any counted attempt commit that no attempt record names, with its author (D23b).
- **Self-improvement diagnostics.** A manual request that is not taken says why in the run summary and the detect log. A Claude call that fails (expired token, model not allowed, usage limit) shows the reason, for example "API Error: 401", in the stop record and in `doctor --live`. The first scan that finds something creates every self-improvement label, `harness-go-ahead` included; doctor and status list any that are missing. Docs say which self-improvement jobs read the switch live and which act on the run's start value.
- **`missing-test`** may add plain test data files in test folders. Runner, build and package settings files stay refused, and so does a test file that registers pytest plugins or hooks, or calls exit.
- **HX-SELFTEST** fails `tests_not_run` when a base-commit test still in the source did not run; `base_tests_unreadable` is ERROR. New reasons `added_tests_missing` and `added_results_mismatch` (SEC5-4, FIX5-3).
- **PR-01-JS** audits more carefully: the npm audit's clean copy holds every workspace package.json the lock file names, wherever it is (also under vendor or wwwroot/lib, or committed as a link); a missing one is ERROR instead of a quiet build-only result. A lock entry marked `"dev": true` that runtime dependencies reach is audited as runtime. A Yarn 1 `.yarnrc` is read as yarn reads it: proxy and certificate settings in any spelling, and `--` flags for `yarn audit` (`--audit.level`, `--audit.summary`, `--audit.groups`), are findings; an audit summary that counts High or Critical advisories it does not list is ERROR. Corepack runs with `COREPACK_ENV_FILE=0`, the public registry and its signature check on; a `.corepack.env` beside a yarn lock is a finding and yarn is not run.

**Changed**

- The harness self-test job timeout is now 30 minutes.
- **Tokens and limits.** The App token that marks an agent pull request ready, or puts it back to draft, now also holds Contents write (GitHub refuses both calls without it). The draft call uses that token too, and a refused draft call no longer leaves a stop half written. The job token still never holds Contents write (WF-01). No new App permission. The code job can read pull requests and Actions runs, so a private repo no longer fails before the AI is called; the callers already grant both, so there is no upgrade step. The text roles job may run 100 minutes (was 60) and the code call 70 minutes (was 30). The App token steps use `client-id`, so the deprecation warning is gone; the App ID variable is unchanged.
- **The code role** keeps its edits as the attempt when it reaches its turn or time limit; roles with a structured answer get 6 turns. Its build and test commands no longer see the Claude credential (`CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1` for providers claude, claude-subscription and foundry). The code job sets up the app's .NET SDK (`global.json`) and keeps build and test by-products (bin, obj, TestResults, .trx, .binlog, .vs) out of the patch.
- **Push guard and tasks.** On a later attempt, the push guard lets a task edit the files its own earlier attempts added (judged against the default branch commit the task started from, as HX-BOTPR judges them). A file a person or any other commit put on the task branch stays protected (SI-10). A first attempt is no longer thrown away when something unrelated merges to the default branch while the AI works: it is pushed onto the new head, or the task stops with the files that clash. A re-run of an old run no longer stops a task that a newer run works on; its AI usage is still counted, once. A push that loses a race shows a warning instead of a silent green job. When an agent pull request is merged, the task's state labels are removed. Stops raised by the push job now do the full hand-over (status comment, pull request comment, assignment, audit rows).
- **Stops and the judge.** An attempt that changes no file stops as `no_change`, with the AI's answer quoted; a go-ahead given after the stop retries it, and it raises no guard alert. A refused mark-ready or draft call, also after a red final gate, stops the task as `ready_refused` instead of exiting 2 or failing the job. An issue with no plan no longer stops with `provider_error`: while it has AI budget left nobody is called (a status line; the next scan asks the roles again), and with the budget used up it stops with the new reason `no_plan`, which clears by itself once the issue has a plan. A role job that cannot build its task file retries the GitHub read once, is red with the cause, and records `task_file_unreadable` for its three roles (SI-8). The judge treats a gate that passed with warnings as green, so warnings no longer send the AI to "fix" them. The harness's own edits of an issue no longer cancel a person's go-ahead. AI text keeps `<` and `>` inside code; a raise label that does not lift the stop is answered and removed.
- **Routing and issues.** An open issue that has not started follows the detector when its route changes: the scope, summary, acceptance criteria and title are written again, the plan is reset and asked for again, and a go-ahead given for the old scope is removed. A person's own `May change:` edit is kept while the detector says the same. A started task is never touched. Issue-only issues opened by beta.2 move to the person's state on the next scan. Signals an agent task can act on take the `issues_per_run` slots first. A harness-repo category found in a product repo opens as a person's issue: needs a person, no plan placeholder (SI-7).
- **Self-improvement health.** The health job (`task: health` and the weekly scan) reports the credentials as not checked in that job instead of a false `credentials_missing`. `self-improve health` and `status` take `--no-credentials`. The message about a missing AGENTS.md block, and `install-callers --self-improve`, say how to write it.
- **PR comment.** PR-01-JS rows no longer show version `?`; a removed security test row names the test; PR-11 licence findings show their licence message, not "known vulnerability" (G-4).
- **HX-BOTPR.** An agent commit already on the default branch no longer makes a person's pull request (for example one that merges the default branch into a feature branch) an agent pull request. The code scanning exception (D5) never applies to a reusable (`workflow_call`) workflow.
- **Callers.** `install-callers`: a renamed caller with its own triggers (for example the full scan on a schedule) again stands in for its template; only the self-improvement pair is split by trigger.
- **Docs.** The release walk-through uses X.Y.Z throughout.

**Fixed**

- Self-improvement: the code job installs bubblewrap and checks that it starts before the code call (live finding, #290).
- HX-SELFTEST: test files a pull request adds stay on disk but are not collected in the recording run, so tests that read the whole tree see them (live finding).
- Self-improvement: the code job installs bubblewrap and checks that it starts before the code call. Claude Code needs it for the environment scrub the code call turns on; without it the first live code call stopped with `provider_error`.
- The harness repo's own agent instructions blocks are current again, so HX-SELFIMPROVE no longer fails with `agent_instructions_stale`. A test now fails when the locked paths change without `agents-md --write`.
- A branch with a newer harness attempt gives a job warning, not a red job, and the task is not stopped (correction to the beta.2 entry).
- With the reader token, a switch kept as an organisation or environment variable now stops the job with "not a repository variable" instead of reading as off (SEC5-8).

**Security**

- HX-SELFTEST: every other added file under a tests folder, and pytest's own settings, rootdir, `conftest.py` and `__init__.py` files in and above the suite folder, are removed before the pull request's code runs. Plugins are no longer loaded automatically from installed packages (SEC6-1).
- Agent guard: no task adds or changes an `__init__.py` in a test folder, a pytest settings file, or a pytest section in `pyproject.toml`/`setup.cfg`. missing-test adds only `test_*.py`/`*_test.py` as Python files, and no `test*.txt` (SEC6-1).
- Agent guard: exit, signal and start-up hooks in changed test files and harness Python files are refused, and so are names of the result files in existing test files. SELF-IMPROVEMENT.md states that HX-SELFTEST is not proof for a pull request that changes harness code or existing tests (SEC6-2).
- Agent workflow rule: values must use one YAML spelling (`true:` for `on:`, `3_0` and `True` are refused), and the forms GitHub refuses are refused too. A harness-fix or new-gate pull request that changes a workflow is marked ready only after that workflow's own run on the head commit succeeds; otherwise the task stops with `workflow_not_green` (SEC6-3).
- Agent workflow rule: an added job's name holds no expression except `<text> ${{ matrix.language }}`; names are compared as GitHub renders them (SEC6-4).
- Runner: a commit counts as the task's own only with GitHub's web-flow committer address, checked live on a real push-job commit (SEC6-5).
- WF-02 flags a fork's description and homepage, and the committer of a `workflow_run` head commit (SEC6-6).
- An agent's workflow change always passes the additive rule (May change line, input allowlist). The code scanning kind no longer lets new inputs, other repositories or compiled languages through (SEC5-1).
- The pins an agent-added workflow step may use come from the default branch commit's step `uses:` values, never from comments or the task branch (SEC5-2).
- Agent-added code scanning covers interpreted languages only, with `languages` set explicitly. Compiled languages, whose extraction can run build logic even with build mode none, stay a person's change (SEC5-3).
- Test files a pull request adds run in their own job (`selftest-added`), never in the job that records HX-SELFTEST. The base test list is collected before the pull request's code runs and read from the head commit (SEC5-4, FIX5-3).
- An agent-added workflow part GitHub would refuse (unknown `needs`, duplicate ids, a bad cron, unknown event types or filters, a free `if:`), or one with a reserved or already used check name, is refused before push (SEC5-5, SEC5-6).
- An earlier attempt's commit counts as the task's own only when GitHub signed it and its author is the App (SEC5-7).

## 4.0.0-beta.2 (23 Dec 2026)

**The second beta of 4.0.0**: fixes from three release review rounds of beta.1. Like beta.1, only a
product repo with `harness_channel: beta` in `.harness/updates.yml` takes it. A repo still on 3.4.x
follows "Upgrading from 3.4.x" under 4.0.0-beta.1 below, then the steps here. No Azure template
changed since beta.1 (no redeploy) and no agent block text changed (no `agents-md --write`).

### Breaking changes

- **`pull_request_target` has its own caller, `self-improve-pr.yml`.** WF-01 refuses the trigger
  beside other triggers (`wf-si-prt-split`), so a beta.1 `self-improve.yml` that keeps it fails WF-01.
- **PR-01-JS refuses yarn settings that run repo code or reroute the audit**: `yarnPath` or
  `plugins` in `.yarnrc.yml`, a `.yarnrc.yml` that does not read as YAML, `yarn-path` in `.yarnrc`,
  a `packageManager` that is not `name@version`, and (yarn only) a proxy or certificate setting in
  the repo's yarn or npm settings files.

### Upgrading from 4.0.0-beta.1

1. **Callers.** From the product checkout (clean), with a harness clone at the new release tag beside
   it: `python3.12 ../HARNESS/harness/bin/install-callers --repo-dir .`, read it, then again with
   `--apply`. It re-pins every caller, adds `self-improve-pr.yml` when the repo has a
   self-improvement caller (a renamed one too) and names any caller that still holds
   `pull_request_target`.
2. **Remove `pull_request_target`** (its lines under `on:`) from `self-improve.yml`, or from the
   caller you renamed. It now lives in `self-improve-pr.yml` only; WF-01 refuses it beside other
   triggers.
3. **A public repository:** add an Actions policy (Settings > Actions > Policies) whose "restrict
   events" rule allows `pull_request_target`, with its target the workflow
   `.github/workflows/self-improve-pr.yml` only, never the whole repository
   (`harness/docs/SELF-IMPROVEMENT.md`). Without it that file's runs show `startup_failure`.
   A private repository needs nothing.
4. **Yarn repos:** remove `yarnPath` and `plugins` from `.yarnrc.yml` (name the yarn version in
   `package.json`, e.g. `"packageManager": "yarn@4.5.0"`), and any proxy or certificate setting from
   the repo's `.yarnrc.yml`, `.yarnrc` and `.npmrc` (a runner that needs a proxy sets it in its own
   config). npm repos need nothing: the audit no longer reads the repo's `.npmrc`.
5. **A private harness repo:** set `HARNESS_RELEASE_TOKEN` both as an Actions secret and as a
   Dependabot secret (`gh secret set HARNESS_RELEASE_TOKEN --app dependabot -R OWNER/REPO`). A
   pr-gate caller from before 4.0.0 needs the one line
   `HARNESS_RELEASE_TOKEN: ${{ secrets.HARNESS_RELEASE_TOKEN }}` under `secrets:` (the template has it).
6. **Self-improvement with the harness GitHub App:** put the App's bot login in the repo variable
   `HARNESS_SI_WRITER_LOGINS` (and an agent's login in `HARNESS_AGENT_LOGINS`). A task pull request
   counts as the task's only when one of those logins opened it; without them the judge, the
   counters and the push job do not see it.

### Since beta.1

- **The harness repo's bot pull requests are judged more strictly (GATE-4).** A `dependency-fix`
  task in the harness repo may change dependency files only (requirements, lock files, project
  files), never the gate or validation code. The weakening check now also catches a gitleaks
  allowlist or a turned-off default rule, a Semgrep rule removed or narrowed by `paths`, a new or
  longer `skip_allowlist` entry, a YAML key written twice, and a Python function or class defined
  twice at the top level.
- **PR-01-JS refuses a yarn setting that runs repo code (GATE-5).** `yarn-path` in `.yarnrc`,
  `yarnPath` or `plugins` in `.yarnrc.yml`, and a `packageManager` that is a URL make the audit run
  code from the pull request: the check fails with "audit-off" and says what to write instead
  (`"packageManager": "yarn@4.5.0"`). Breaking for a Berry repo that keeps `yarnPath`. The audit
  runs with `YARN_IGNORE_PATH=1` and without the step's GitHub command files, and the steps after it
  run in a clean shell.
- **PR-10 runs on drafts too (GATE-6).** A person's draft pull request is selected like any other
  (it used to be skipped).
- **A check that the pull request itself switches off is judged with the base commit's mode
  (GATE-7)**, not always as `block`.
- **A private harness repo: optional secret `HARNESS_RELEASE_TOKEN` (DOCS-5, GATE-12).** WF-01's
  release lookup reads the harness repo with it when set; a repo the token cannot read is an error
  that names the secret, never "no such release". The caller template passes it.
- **`python3.12` in every documented command (SETUPREL2-1).** The channel command and the rest used
  `python3 -P`, which needs 3.11 or later. `install-callers` says to install PyYAML in a venv when
  it is missing, instead of a traceback.
- **`install-callers` (SETUPREL2-3, SETUPREL2-4).** A caller that calls another harness repo is
  listed as `other`, not "ok"; when no caller calls this harness the run is refused (exit 1) with
  the `--replace-source` hint and nothing is written. A caller the team renamed is re-pinned where
  it is and its template is not added beside it.
- **One harness per organisation (SETUPREL2-2, GS3-3).** USING has the tested steps: copy a stable
  release's `main` commit, the tag's parent `vX.Y.Z^` (the tag itself adds the original's image pin),
  with history and without tags, reset the original's own settings, take updates by fetching one tag
  into `refs/upstream/` and merging its parent. "Use this template" is no longer suggested (it cannot merge updates).
- **Self-improvement doctor (SETUPREL2-6).** The subscription token's 30-day notice is a warning and
  no longer fails `setup.sh self-improve doctor`.
- **Release checks (GATE-16).** `releasecheck verify` expects six pinned workflows (self-improve too).
- **Pull request comment links of a beta (SETUPREL2-5)** point into the harness at its beta tag.
- **Image push retry in the harness repo's gate.** The gate's CI image build tries `docker push` 3
  times (10 s, then 30 s apart) when ghcr.io answers "unknown blob", then checks the digest.
- **Smaller fixes.** The nightly's EST-06 and EST-10 artifacts no longer carry the run attempt, so
  "Re-run failed jobs" of the estate job finds them (GATE-10). The agent path sets follow the
  caller's `settings-dir` (GATE-14). `setup.sh doctor` with no repo in setup.env shows the soft
  self-improvement line instead of stopping (SETUP-5). `self-improve settings` removes staged
  Copilot files when the code engine is no longer cloud-agent (SETUP-11). SELF-IMPROVEMENT says
  `setup.sh self-improve` reads `.harness/` only (SETUP-10). Teardown deletes a repo's tenant and subscription
  variables only when its client id or DCR id is this install's (SETUP-7). Setup's self-improvement
  report no longer shows a snoozed count it did not read, and `doctor --live` does not count a key
  that is only missing from the operator's shell (SETUP-9).
- **Upgrade order (DOCS-4).** "Upgrading from 3.4.x" now starts with Azure, then the harness repo,
  then the product repos.
- **pull_request_target has its own caller, `self-improve-pr.yml`.** GitHub blocks that event in
  public repositories by default and a blocked run fails to start as a whole (`startup_failure`),
  which stopped every self-improvement route. Copy the new template
  `harness/templates/caller/self-improve-pr.yml` and remove `pull_request_target` from your
  `self-improve.yml` caller: WF-01 now refuses it beside other triggers (`wf-si-prt-split`).
  `self-improve doctor` says when GitHub blocked a run; an owner allows the event with an Actions
  policy (SELF-IMPROVEMENT.md).
- HX-BOTPR and the cloud agent's run approval read the same task facts. A pull request counts as a
  task's only from its own repository, on a reserved branch, by a harness or agent identity. The
  category counts only when the harness put the label on, and a policy start needs the harness's
  start record.
- A missing-test change may add only test source and test project files in test projects. A
  dependency fix in the harness repo may touch only dependency files (requirements, package, lock
  and project files), never tests. A task whose fix lands in the harness repo is never
  started in a product repo; it becomes an issue only.
- A dependency fix supersedes its Dependabot pull request and says so on it.
- Detectors with no input (no history, no drill rows) say "not run: no input" instead of "nothing
  found". The scan restores the gate and nightly history first.
- Issue bodies with CRLF line ends keep their evidence sections. A body that lost the headings is
  written again, never half-replaced. Long manual requests are quoted in full, wrapped.
- The base for HX-BOTPR's diff and settings is the merge's first parent. An event with no head commit
  is an error.
- A variable the workflow did not pass reads as unknown, never as empty.
- Push: only for a task being worked on. The branch comes from its pull request, and a push error
  hands the task over. The parent commit must be a commit id, and the facts file is checked. A crash
  is exit 2, never "no".
- Fixes after a review, and resumes, record the right attempt number. A resume gets the last
  failure. Owner teams are asked to review, and a refused review request is reported, not raised.
- `never_send` ignores case. Run approval needs every changed file to be read. An event that does
  nothing never replaces a pending run of the same issue.
- HX-BOTPR: a task issue counts only when a harness writer login opened it, and a policy start needs
  self-improvement enabled. An agent's pull request is judged without reading its commits, so a long
  one is no error.
- `self-improve doctor`: a subscription token that expires within 30 days is a warning, and `--live`
  still makes its test call. The last weekly run counts only when it succeeded.
- **Agent test changes are test files only (SI3-1).** A `missing-test` task (and a task with no
  provable category) may add test source files and test project files, never a test runner's or
  build tool's settings file in a test folder (`pytest.ini`, `Directory.Build.targets`,
  `jest.config.js`, `xunit.runner.json` and the like). HX-SELFTEST fails when one of its suites ran
  no test, also when the others did.
- **PR-01-JS reads `.yarnrc.yml` as YAML (GS3-1)**, as yarn does: `plugins`, `yarnPath`,
  `npmAuditIgnoreAdvisories` and `npmAuditExcludePackages` are found in any YAML spelling (a flow or
  JSON line, a quoted key, a byte order mark), and a file that does not read as YAML is a finding.
  Yarn 1's `.yarnrc` keys are read the same way.
- **The audit request cannot be sent another way (GS3-2).** The npm audit runs in a clean copy of
  the lock file's folder (the lock file and the package files only), so the repo's `.npmrc` (a proxy,
  `strict-ssl=false`, another certificate authority) is never read. For yarn, such a setting in
  `.yarnrc.yml`, `.yarnrc` or (yarn 1) `.npmrc` is a finding.
- **`HARNESS_RELEASE_TOKEN` is a Dependabot secret too (GS3-4).** A run that Dependabot starts gets
  Dependabot secrets only; WF-01's error names both.
- **Self-improvement push (SI3-2, SI3-3).** Every push path, the hand-overs included, acts only for
  a task being worked on. A branch whose head is a newer harness attempt (a race, or a re-run of an old
  run) is a red job, not a stop; any other commit on it still stops the task. Usage is counted once. Usage figures must be finite, not negative and believable; a
  record that is not is skipped by the limits.
- **`install-callers` and the pair of self-improvement callers (SI3-6, GS3-6).** A renamed
  self-improvement caller still gets `self-improve-pr.yml`, and a caller that still holds
  `pull_request_target` beside other triggers is named with what to remove.
  `self-improve doctor` says when `self-improve-pr.yml` is missing while self-improvement is on or
  enabled (SI3-7).
- **The GitHub App's private key** is made in the App's settings under Credentials > Key pairs > New
  key (GitHub moved it from the General page); SETUP-GUIDE and the setup guide say so.

## 4.0.0-beta.1 (22 Dec 2026)

**Self-improvement and the new checks: the harness finds its own gaps and breakages, and an AI
fixes them under people's control.** It opens one issue per root cause, has an AI review the issue
and plan the fix, writes the code, runs the full gate until it is green, has an AI review the
change and then asks people to review a ready pull request. People always approve and merge; no
harness identity can. It is off by default and switched on per repo. New checks guard agent pull
requests (HX-BOTPR), find what nothing covers (HX-COVERAGE), flaky tests (HX-FLAKY) and misuse
(HX-SELFIMPROVE), audit npm and yarn packages (PR-01-JS), prove the app starts (PR-10, EST-10) and
check package licences (PR-11). Releases can be betas. A team must change its callers, so this is a
major release. The full reference: `harness/docs/SELF-IMPROVEMENT.md`; every decision behind it,
with what the owner still has to confirm: `harness/docs/DECISIONS-4.0.md`.

**This is the first beta of 4.0.0** (a GitHub pre-release, `v4.0.0-beta.1`): only a product repo with
`harness_channel: beta` in `.harness/updates.yml` takes it, and Dependabot never offers it to a
stable pin. It carries 3.4.1, 3.4.2 and 3.4.3 (the repo rename and its fixes) too.

### What is new

- **Self-improvement** (`self-improve.yml`, a reusable workflow with a caller template;
  `harness/docs/SELF-IMPROVEMENT.md`). Detectors for coverage gaps, failing Dependabot pull
  requests, checks in ERROR, deprecations, flaky tests, drills and manual requests; an issue engine
  with one issue per root cause; five AI roles (create issue, review issue, plan, code, review)
  with a provider, model and effort each; providers GitHub Copilot, Claude Code (an Anthropic API
  key; key-less federation is not built yet), Claude Code on a Claude subscription (`claude-subscription`, below)
  and Claude in Microsoft Foundry; two code engines, `runner` (the
  default: the AI job holds no write credential and hands over a patch that a second job checks and
  pushes with the harness GitHub App) and `cloud-agent` (the Copilot cloud agent).
- **Provider `claude-subscription`** (opt-in). Claude Code signed in with a token from
  `claude setup-token` (secret `HARNESS_SI_CLAUDE_OAUTH_TOKEN`, environment `harness-self-improve`),
  passed as `CLAUDE_CODE_OAUTH_TOKEN` with no Anthropic API credential beside it. The token is tied
  to the person who made it and their plan's limits; an API key or Foundry stays the recommendation
  for shared production use. Runs without `--bare` (bare mode ignores the token) and keeps the
  isolation by other means (`--safe-mode`, `--setting-sources user` with an empty config folder,
  `--strict-mcp-config`, `--tools`, and variables that turn off `CLAUDE.md`, auto memory and
  connectors); engine `runner` only. Usage counts USD 0: turns, attempts, minutes and wall time bound
  it. The variable `HARNESS_SI_CLAUDE_OAUTH_TOKEN_CREATED` lets `doctor`, `status` and HX-SELFIMPROVE
  warn 30 days before the one-year expiry. Offered by `setup.sh self-improve settings`. Both Claude
  providers now report an API error (`is_error` with subtype `success`, such as a failed sign-in or a
  usage limit) with its message instead of "ended with success". The self-improvement jobs match the
  provider name as a word, so `claude-subscription` never receives `HARNESS_SI_ANTHROPIC_API_KEY`.
- **People stay in control.** A start policy (`never`, `low-risk`, `always`) and a person's
  go-ahead label (`harness-go-ahead`, from `go_ahead_by`); per-issue limits (attempts, AI budget,
  Actions minutes, wall time, review rounds) a person can raise once by label; global limits
  (automatic starts per day and week, open agent pull requests, spend per day and month). A master
  switch, the repo variable `HARNESS_SELF_IMPROVE`, read before every write;
  `setup.sh self-improve settings|on|off|status|doctor`. A suggestion can be snoozed (`si:snooze`, `/snooze 30d`) or
  dismissed with a reason recorded by reviewed pull request (`si:wontfix`, `/wontfix`,
  `.harness/self-improve-ignores.yml`). A merged agent change can be rolled back by label
  (`si-rollback`). Outcomes are recorded and a monthly lessons issue sums them up.
- **The self-improvement loop finishes and hands over cleanly.** The harness App (engine `runner`,
  a pull-requests-only token) or the agent token (`cloud-agent`) marks the agent pull request ready,
  so the final gate run starts and reviewers are asked (the workflow token never started it); the
  judge and publish jobs run in the environment `harness-self-improve` for it. A failed, timed-out or
  refused AI call (code, review, plan) stops the task with the reason (`harness-needs-human`, the
  stop record, the status comment) instead of leaving it stuck; no plan means no start, the next scan
  asks the text roles again, and a new go-ahead retries a task stopped after its start. The decide
  jobs of one scan run one at a time and a started task counts as open agent work, so one scan never
  passes the global limits. Each AI call's cap is what is left of the issue's budget. A `harness-fix`
  pull request may change only the paths a person (or the detector) names on the issue's `May
  change:` line, never a path the AI plan names. Known secret files (`.env`, key and certificate
  stores, SSH keys, credential files) are never sent and are denied to the Claude tools. Key-less
  federation for `claude` is not built: the doctor reports its variables.
- **HX-BOTPR** (locked, pull request policy job): an agent pull request may not touch an
  agent-locked path, step outside its category, weaken a check, start without a go-ahead or exist
  without a task issue. In the harness repo it judges with the base commit's code.
- **HX-COVERAGE** (nightly, warn): what the repo holds against what its checks look at; a gap
  becomes a self-improvement issue when switched on. **HX-FLAKY** (optional, warn): tests that pass
  and fail on the same commit, with a quarantine file `.harness/flaky-tests.yml` (at most 30 days).
  **HX-SELFIMPROVE** (optional, locked, in the repo nightly every night, also while
  self-improvement is off): a merge by a harness or agent identity always fails; while off, any
  self-improvement activity since the switch went off (task issues opened or worked, agent pull
  requests opened or pushed to, self-improvement labels added by a harness or agent identity) fails,
  and a quiet night shows as not running (`self_improve_off`), never as a pass; while on, stale agent
  instructions fail.
- **HX-COVERAGE works in product repos with a private harness repo:** the harness image ships the
  harness's reusable workflows (`/harness/workflows`) and the release checks they match the commit.
  With no readable copy (an image built before this) it is ERROR `harness_workflows_unreadable`,
  naming the fix.
- **PR-01-JS** (optional): `npm audit` or `yarn npm audit` against the public registry; High and
  Critical in runtime packages block, build-only packages warn; suppressions by GHSA id.
- **PR-10** (optional) and **EST-10**: the app starts (`app.yml` `startup_smoke`; `run_on`
  `dependency-and-agent` by default plus `also_when_changed`, or `all` or `off`), chosen from the
  event payload only; a skip is "not run", never a pass. EST-10 runs it nightly on the default
  branch. Template `harness/templates/tests/StartupSmokeTests/`; example integration tests for the
  critical paths in `examples/integration-tests/` (tests marked `critical:<name>`).
- **PR-11** (optional): package licences (copyleft, denied, unknown) from a CycloneDX SBOM of the
  build (artefact `harness-sbom-build-test`, 90 days); policy `harness/config/licences.yml`;
  suppressions by `nuget:<id>` or `npm:<name>`.
- **Policy:** PR-04 matches known findings by a content fingerprint, not the line; PR-02 takes a
  per-finding suppression by fingerprint (never a locked rule); a check can be switched off in
  `rollout.yml` with `gates.<id>.enabled: false` (owner and note; never the secrets, workflow
  hardening or build checks, a locked check or an HX-* check; counted from the base commit).
- **Finding issues and the backlog report** under their own switch `HARNESS_FINDING_ISSUES`: one
  issue per nightly finding with an owner and a due date, closed when fixed; a weekly backlog issue
  on Mondays.
- **Beta releases:** `X.Y.Z-beta.N`, tag `vX.Y.Z-beta.N`, a GitHub pre-release, cut from `main` or
  a gate branch. A repo opts in with `harness_channel: beta` in `.harness/updates.yml`
  (from `harness/lib` of a harness clone: `PYTHONPATH=. python3.12 -P -m harnesslib.channel set --repo-dir /path/to/APP --channel beta`); Dependabot never offers a beta to a
  stable pin. 4.0.0 ships first as a beta to the test app.
- **WF-01:** a caller's harness pin must be a published release whose channel matches the repo
  (`wf-harness-release`, `wf-harness-channel`); rules for the self-improvement workflow
  (`wf-si-*`). **CodeQL** analyses pull requests into the gate branches too.
- **Scheduled drills** (`drills.yml`, harness repo): the live drills monthly on the test repos in
  `HARNESS_DRILL_REPOS`, one Azure row per drill, the e-mail alert SI-5 when one is not blocked;
  read-only estate drills E01 to E03.
- **Azure:** results table schema 4 with the self-improvement columns, `collect si-send`, alert
  rules SI-1 to SI-5, a "Self-improvement" row on "Harness health".
- **Agent instructions:** `python -m harnesslib agents-md --write` keeps a harness block in
  `AGENTS.md`, `CLAUDE.md` and `.github/copilot-instructions.md`; agent hooks for Copilot and Claude
  Code refuse edits to locked paths early. The pull request template has a reviewer checklist.
- **New command `harness/bin/install-callers`**: installs or upgrades the harness callers in a product
  repo from `harness/templates/caller/`, pinned to the release commit with its `# vX.Y.Z` comment
  (the harness owner/repo from the release's `harness/SOURCE` file, the clone's `origin` remote or
  `--source`). Dry run by default, `--apply` writes; it refuses a checkout with uncommitted changes, a
  version without a release tag and a clone not at that tag. Existing callers are only re-pinned
  (team edits kept; a difference from the new template is reported); a beta also sets
  `harness_channel: beta`; it prints the `repo-baseline` command for the allowed actions. It
  replaces the hand edit of every caller (SETUP-GUIDE 1.1).
- **A manual self-improvement request on an existing issue** (label `harness-improve`, or dispatch
  with `issue`) now quotes that issue's title and body as evidence, capped and sanitised like the
  dispatch text; an issue that cannot be read, or has no title or body, is refused with a reason and
  no task is opened (SI-10).
- **Beta prep (REL).** The self-improvement workflow's `si-health` job is a preview only (log
  only, never red): it runs without credentials and without the nightly's aggregation, and
  HX-SELFIMPROVE is judged by the repo nightly. The harness repo has its own generated `AGENTS.md`
  and agent block in `CLAUDE.md`. The SBOM names its tool `security-harness` (no code names the
  harness repo, 3.4.1). USING has a new section "One harness per organisation" (each organisation
  owns its own harness repo, copied from a release tag with history and without tags, and takes
  updates by merging one release tag fetched into `refs/upstream/`), with a README pointer.
- **Agent pull requests always run the full gate**, draft or not (author type Bot, or a login in
  `HARNESS_FULL_DRAFT_AUTHORS` or `HARNESS_AGENT_LOGINS`).
- **Release review fixes (FX-R1a).** The self-improvement caller passes the five `HARNESS_SI_*`
  secrets by name (GitHub gives a called job its environment secret only then; before, every
  credential was empty in a product repo). Repo variables are read from the job's environment
  (`vars`), never through the variables API with the job token, which GitHub answers with 403 (proven
  live on a test repo); a live read that fails is a red step, never "off and green" (decision B24).
  This fixes the go-ahead never counting at HX-BOTPR, HX-SELFIMPROVE failing every night and finding
  issues silently doing nothing. The harness repo's own gate no longer blocks a pull request into a
  base that predates HX-BOTPR (B25). HX-BOTPR measures a change from the merge commit's first parent,
  so later commits on the base branch are no longer counted as the agent's. The task's scope comes
  only from a "Category and risk" section that starts with the harness's marker (B26).
  `setup.sh self-improve on` refuses a repo whose environment `harness-self-improve` is missing or
  not limited to the default branch, and `doctor` reports it; `off` tries every repo and lists the
  ones it could not switch (exit 1); `doctor` reads the Claude token date as a date. The documented
  App permissions include Actions: Read.
- **Release review fixes (FX-R1b setup).** `repo-baseline plan --apply` always plans the environment
  `harness-self-improve` (default branch only, no reviewers, the 4.0.0 template's settings) when the
  repo's `.harness/baseline.toml` does not list it, as one written by 3.4.0 does not; an explicit
  `[environments.harness-self-improve]` block still wins. It reads the live branch policies first, so
  a second apply adds nothing, and it sets the branch limit on an environment made by hand. verify is
  unchanged (`env.harness-self-improve.floor` already checks it). The beta channel command works
  from a harness clone (`cd harness/lib && PYTHONPATH=. python3.12 -P -m harnesslib.channel set
  --repo-dir /path/to/APP --channel beta`); `--source` defaults to the image's SOURCE file, else the
  clone's github.com `origin`, and stops with a clear message (exit 3) with neither. The WF-02 and
  HX-VERSIONS messages, the fix hint, the template comments, the setup question help and
  `setup.sh self-improve status` show the working form. SETUP-GUIDE 1.15, the guide and the setup
  skill run `plan --apply` (which makes the environment) before putting the secrets in it.
- **Release build retries the image push.** ghcr.io sometimes answers "unknown blob" to
  `docker push`; the build step now tries the staging push (`rc-<commit>`) up to 4 times before it
  fails. A retry cannot use up a version.

### Breaking changes

- **HX-BOTPR fails a pull request from any bot other than Dependabot that is not a harness task**
  (`no_task`; the check is locked and cannot be suppressed). A release bot, Renovate, a workflow
  that opens pull requests with the job token or a person's own coding agent is blocked after the
  upgrade. List what the repo runs before upgrading; for those changes a person opens the pull
  request (GATE-15).
- **The pr-gate caller must grant `issues: read` to the `harness` job.** HX-BOTPR (the agent pull
  request guard, in the policy job) reads the task issue, its labels and timeline; a called job
  cannot have more than its caller grants, so without it GitHub refuses the whole gate run. Copy
  the new caller template (`harness/templates/caller/pr-gate.yml`).
- **The repo-nightly caller must grant `issues: write`.** The nightly's finding-issues job opens
  and closes issues (it does nothing unless `HARNESS_FINDING_ISSUES` is `on`, but GitHub checks the
  permission before the run). Copy `harness/templates/caller/repo-nightly.yml`.
- **New checks are switched on:** PR-01-JS (npm and yarn audit), PR-10 (the app starts), PR-11
  (package licences), HX-BOTPR (agent pull requests), HX-COVERAGE, HX-FLAKY, EST-10 and
  HX-SELFIMPROVE. A repo with nothing for an optional one (no package.json, no startup smoke host,
  no packages, no test results) sees it as not configured, never blocked. A rollout.yml that does
  not list them runs HX-COVERAGE and HX-FLAKY as `warn`, PR-01-JS and PR-11 as `block-new` and PR-10
  as `block`: add the new entries from `harness/templates/settings/rollout.yml` (warn-until dates).
- **CODEOWNERS must cover the agent-locked paths** (`AGENTS.md`, `CLAUDE.md`, `**/.claude/`,
  `.gitattributes`, `.gitmodules`, `action.yml`, `action.yaml`, the scanner ignore files):
  repo-baseline `codeowners.floor` FAILs a line that is missing. `repo-baseline init` writes them
  for a new repo; add them by hand in an existing one.
- **WF-01 refuses `pull_request_target`** in every workflow except the self-improvement caller
  (rule `wf-pull-request-target`), **and a beta pin on the stable channel** (`wf-harness-channel`).
- **The repo-nightly `estate` job asks for `issues: read`** (HX-SELFIMPROVE and the
  self-improvement status read issues); the 4.0.0 repo-nightly caller already grants
  `issues: write`, which covers it.
- **The reader token (`BASELINE_TOKEN`) needs Secrets: read** (names only) for repo-baseline
  `secrets.self_improve`.
- **Azure schema 4:** setup sets `HARNESS_AZURE_SCHEMA` only once the core deployment is at schema 4
  (redeploy step core).
- **The harness's Azure repo variables are renamed** (TODO row 40, decision D9): `AZURE_CLIENT_ID`,
  `AZURE_TENANT_ID` and `AZURE_SUBSCRIPTION_ID` are now `HARNESS_AZURE_CLIENT_ID`,
  `HARNESS_AZURE_TENANT_ID` and `HARNESS_AZURE_SUBSCRIPTION_ID`, on every connected repo and on the
  harness repo's `harness-estate` environment (with `AZURE_ESTATE_CLIENT_ID`, unchanged). Every
  workflow reads only the new names: a repo without them sends no Azure rows. `AZURE_MONITOR_DCR_*`,
  `AZURE_ESTATE_CLIENT_ID` and `HARNESS_AZURE_SCHEMA` keep their names. A clean break, no alias.
  Because the names are the harness's own, setup no longer stops when a repo holds its own
  `AZURE_*` variables (3.3.0's guard): it never reads, writes or deletes them. A harness variable
  with another value is shown as changed in the plan and replaced, like `AZURE_MONITOR_DCR_*`;
  teardown still deletes a variable only when it holds this install's value.
- **The repo watch's check id is `repo-watch`** (was `advisory-watch`; TODO row 54, decision D9),
  in the result file, dedup keys, Azure rows, dashboards, alert routes and rollout. A clean break,
  no alias: old rows keep `advisory-watch` and age out of the workspace. The tool and its folder
  keep their name (`harness/github/advisory-watch/`, package `advisory_watch`). Its state file rose
  to schema 3 and its tracked-items file to schema 2, so the first 4.0.0 run of each watch
  re-seeds them (see the upgrading steps). `github.page_allowed_checks` in `alert-routes.yml` must
  name check ids that exist: `advisory-watch` there is now a configuration error, never a silent
  loss of KEV paging, and a `rollout.yml` entry for it is refused as an unknown id.

### Upgrading from 3.4.x

From 3.4.0, do the 3.4.1 steps first (the harness repo rename: callers, allowlist, Azure
credentials, images), and the 3.4.2 step (`day:` back on a weekly app entry, if you removed it).
The caller part of the rename can be done by step 5 below: add
`--replace-source OWNER/dotnet-security-harness` (the old name) to `install-callers`. Then do these
steps in this order. "OWNER/REPO" is a product repo; "OWNER/HARNESS" is the harness repo.
Self-improvement stays off throughout: switching it on is a separate step (TO-CONFIGURE).

**Azure first, from a clone of the release** (tell the on-call person first: each step pages W-4
once). The harness repo has no pin: its own workflows (estate-watch every 4 hours, estate-github,
estate-azure, repo-nightly, repo-watch, drills) read only the new `HARNESS_AZURE_*` names from the
moment 4.0.0 is on its `main`. So write the new variables before the harness repo moves, or those
jobs send no Azure rows and a KEV match on an estate component reaches Teams only, with no SMS or
voice page. Run these steps with `setup.sh` from a checkout of the commit that will be released (a beta: its
tag, e.g. `git checkout v4.0.0-beta.1` in the clone that holds your `setup.env`; a stable release,
whose tag is made only after it is on `main` in step 3: the head of the release pull request); a
3.4.x workflow ignores the new names, so this is safe while everything still runs 3.4.x.

1. **Redeploy `core`** (results table schema 4), then **`github-alerts`** (SI-1 to SI-5) and
   **`github-dashboards`** (the "Self-improvement" row; the check id `repo-watch`):
   `harness/azure/setup.sh core`, then `setup.sh github-alerts` and `setup.sh github-dashboards` (or
   `setup.sh upgrade`, which includes `core` when its revision rose). The "Azure and Entra" dashboard
   (step `estate-dashboard`, the team's once installed) also names the check `repo-watch` now; it
   is redeployed only with `setup.sh estate-dashboard --replace`, which overwrites portal changes.
2. **Write the renamed variables:** `setup.sh core` sets `HARNESS_AZURE_*` on `GITHUB_REPO`; run
   `setup.sh add-repo OWNER/REPO` for every other connected repo, and `setup.sh core-reader` for the `harness-estate` environment. Check with
   `gh variable list -R OWNER/REPO` (and `--env harness-estate` on the harness repo) before going on.

**The harness repo**

3. **Move the harness repo to the release** (the pull request into `main` is judged by HX-BOTPR
   from its own harness, because the 3.4.x base has no guard to judge it with: decision B25) and run
   `repo-baseline --config .harness/baseline.toml plan --repo OWNER/HARNESS`, read the plan, then
   add `--apply`: it creates the self-improvement
   labels and the environments `harness-self-improve` and `harness-drills`, and lets the
   `harness-release` environment deploy from `feature/**` (beta releases).
4. **Give the reader token Secrets: read** (names only) wherever `BASELINE_TOKEN` is set.

**In each product repo** (one reviewed pull request)

5. **Move the callers with `install-callers`.** From the product checkout (clean), with a harness
   clone at the release tag beside it: `python3.12 ../HARNESS/harness/bin/install-callers --repo-dir .`
   (read what it will write), then again with `--apply`. It re-pins every caller to the release,
   keeps the team's other lines, adds the callers the release brings and lists each caller that
   differs from the new template: `pr-gate.yml` needs `issues: read` and `repo-nightly.yml`
   `issues: write` (compare and copy those lines). `codeql.yml` is listed too, because 4.0.0 dropped
   `branches:` from its pull request trigger; keeping `branches: [main]` there only means no CodeQL
   on pull requests into other gate branches, so no change is needed. Add `--self-improve` only when the repo will use
   self-improvement; that caller passes the five `HARNESS_SI_*` secrets by name (a hand-written
   caller must too: GitHub gives the called job the environment secret only when the caller passes
   the name). **For the beta** (`--version 4.0.0-beta.1`, the default in a clone at that tag) it also
   writes `harness_channel: beta` to `.harness/updates.yml` in the same change: a beta pin without
   the channel is refused by WF-01, WF-02 and HX-VERSIONS. (`harnesslib.channel set --channel beta`,
   from `harness/lib` of a clone, does the same for a repo whose callers are already in place.)
6. **Add the new `rollout.yml` entries** from `harness/templates/settings/rollout.yml` (PR-01-JS,
   PR-10 and PR-11 with `warn-until:2027-01-21`, HX-COVERAGE and HX-FLAKY `warn`), and copy
   `.harness/flaky-tests.yml` if wanted. Add `startup_smoke` to `.harness/app.yml` for PR-10.
7. **Add the agent-locked lines to CODEOWNERS** (Breaking changes above), then
   `repo-baseline plan --apply` for the labels and the environment: it creates the environment
   `harness-self-improve` (default branch only) even when the repo's `.harness/baseline.toml` was
   written by 3.4.0 and has no `[environments.harness-self-improve]` block. Run it before you put any
   self-improvement secret in the environment; never create the environment in Settings by hand (a
   new one there has no branch limit).
8. **Regenerate the agent instructions** if the repo has `AGENTS.md`, `CLAUDE.md` or
   `.github/copilot-instructions.md`: `python -m harnesslib agents-md --write`.
9. **Rename `advisory-watch` to `repo-watch`** in the repo's settings: `alert-routes.yml`
   (`github.page_allowed_checks`; left as it was, the notify step and the run's settings check stop
   with a configuration error), `rollout.yml` (an entry under the old id is refused as unknown), and
   any saved query, workbook or alert rule of the team's own that filters `check_id` on it.

**After the first 4.0.0 run of each watch**

10. **Expect one re-seed per watch** (the repo watch in each repo, the estate watch in the harness
   repo): the state and tracked-items files from 3.4.0 are re-seeded, so that run is ERROR
   (`state_reset`) with one Teams post naming what it absorbed, and **a KEV match pages once more**
   (a re-seed never absorbs KEV). EST-01 and EST-01-ESTATE record ERROR (an older watch state) until
   their watch has run once on 4.0.0. Open advisory items are tracked again under `repo-watch` with a
   new due time; the old `advisory-watch` items get no Resolved row and simply stop (the overdue rule
   only fires in the hour an item first becomes overdue and reads two days back). Tell the on-call
   person before the first run.
11. **Delete the old variables by hand** once every repo's pins are on 4.0.0: `AZURE_CLIENT_ID`,
   `AZURE_TENANT_ID` and `AZURE_SUBSCRIPTION_ID` on each connected repo (`gh variable delete NAME -R
   OWNER/REPO`) and `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID` on the harness repo's `harness-estate`
   environment (`--env harness-estate`). Keep any the repo's own deploy workflows use. Setup and
   teardown never touch these names any more.

**Before 21 January 2027**

12. **Change PR-01-JS and PR-11 to `block-new`** in each `rollout.yml`. Left on `warn-until`, from
   that date they block on everything, build-only packages and unknown licences included. PR-10 is
   meant to block after the date.
## 3.4.3 (22 Dec 2026)

**3.4.2 with one release-build fix. 3.4.2 itself was never published:** ghcr.io answered 404 when the
build read the new `:3.4.2` tag back a moment after pushing it, so the build run failed at its last
step and `releasecheck verify` refuses a version whose build run did not succeed. The image tag
exists, so the version is used (a version is pushed once). Upgrade from 3.4.1 straight to 3.4.3:
everything under 3.4.2 below is in this release.

### What changed

- **The release build waits for the registry.** `releasecheck tag-image` reads the new version tag
  back, and when it is not visible yet it asks again after 2, 4, 8, 15 and 30 seconds before it
  fails. Another digest under the tag still fails at once. Test:
  `test_tag_image_waits_for_the_registry_to_show_the_new_tag`.

### Upgrading from 3.4.1

As for 3.4.2 below: let Dependabot's pull request (or a hand pin to v3.4.3) move the callers. A repo
whose shared schedule is daily puts `day:` back on its weekly app entries in the same pull request.

## 3.4.2 (22 Dec 2026)

**A patch release: a daily update schedule no longer clashes with weekly app updates, and two
estate checks are fixed after the rename.** Not breaking: Dependabot proposes it like any patch release.

### What changed

- **`schedule.day` in `.harness/updates.yml` is kept when `schedule.interval` is daily or monthly.**
  3.4.1 and earlier dropped it for any interval but weekly. An app job with
  `app_version_updates: weekly` still runs weekly, so WF-02 and HX-VERSIONS then asked for an empty
  `day` on its `.github/dependabot.yml` entry; the only way to pass was to delete the `day` line.
  The weekly app entry now repeats `schedule.day` (Monday when not set), as it does with a weekly
  schedule. `day` must be a weekday name whatever the interval.
- Test: `test_weekly_app_job_keeps_the_day_when_the_shared_schedule_is_daily`.
- **The estate watch is no longer red for the .NET release feed.** `dotnet_releases` matches only
  components with `match.dotnet_channel`, which are scope: repo components (each repo's own watch
  reads the feed for them). An estate run (`--scope estate`) with no such component now lists the
  feed as not configured, with the reason, instead of ERROR ("no component has
  match.dotnet_channel"), which also failed AW-HEARTBEAT-ESTATE. A repo run with no channel still
  fails closed. Test: `test_estate_run_with_no_dotnet_channel_skips_dotnet_releases_but_a_repo_run_fails_closed`.
- **HX-RELEASE after the rename.** The harness repo's `.harness/estate.yml` sets
  `hx_release: min_version: "3.4.1"`: v3.4.0 pins the image under the old repo name and can never
  match the new one. USING "Renaming the harness repo" has this as step 5.

### Upgrading from 3.4.1

Not published: upgrade to 3.4.3. Let Dependabot's pull request (or a hand pin) move the callers. Nothing else to do. A repo
that removed the `day` line from a weekly app entry because its shared schedule is daily puts
`day:` back (the value of `schedule.day`) in the same pull request: WF-02 says so if it is missing.

## 3.4.1 (22 Dec 2026)

**A patch release for the harness repo's new name: `OWNER/dotnet-azure-security-harness`.** The
repo was renamed from `OWNER/dotnet-security-harness` after 3.4.0 was published. 3.4.1 is 3.4.0
built under the new name, with the name taken out of the code and templates: no check, setting or
result changes. It is listed as breaking because
every product repo must edit its callers by hand: Dependabot cannot do this upgrade alone.

Why a release is needed: GitHub does not redirect a reusable workflow call after a repo rename, so a
caller that still names `OWNER/dotnet-security-harness` fails to start ("workflow was not found").
A caller that names the new repo at v3.4.0 fails WF-01 instead: the 3.4.0 image only accepts its old
name as the approved harness source.

### What changed

- **The harness repo's name is a property of the release, not of the code.** The release build
  records the repo it was built from in the image (`harness/SOURCE`); WF-01 and the caller checks
  accept only callers of that repo, the image is `ghcr.io/<owner>/<repo>` and the scanner copies are
  under `ghcr.io/<owner>/<repo>/scanners/<tool>`. This was already so in 3.4.0; 3.4.1 removes the
  name from everything else that a person copies, so a renamed harness or another organisation's
  copy needs no code edit. Built from the renamed repo, the 3.4.1 image accepts
  `OWNER/dotnet-azure-security-harness` and its image is
  `ghcr.io/OWNER/dotnet-azure-security-harness:3.4.1`. Images of 3.4.0 and earlier stay at
  `ghcr.io/OWNER/dotnet-security-harness` (3.4.0 still pulls from there); they are not moved.
- **The caller templates use the placeholder `OWNER/HARNESS`** (`harness/templates/caller/*.yml`).
  The copy loop in [SETUP-GUIDE 1.1](docs/SETUP-GUIDE.md#11-copy-the-callers-and-settings-in) and the
  guide fill it from the harness clone's `origin` remote. `ESTATE_REPO` (setup) and the
  repo-baseline actions allowlist (`repo-baseline init`) already came from the clone.
- **A test keeps it so:** `harness/tests/test_341_harness_name.py` fails when code, a workflow or a
  template names the harness repo (docs, the CHANGELOG and test data may, as examples).
- **Docs:** the examples use the new name and v3.4.1. USING has "Renaming the harness repo" and a
  private harness checklist (section 10) that links the existing steps.
- The harness repo's own `.harness/estate.yml` lists the test app under `repos:` (EST-05, EST-09).

### Breaking changes

1. **Every caller `uses:` line must name the new repo.** A caller that keeps
   `OWNER/dotnet-security-harness/.github/workflows/...` does not start. A caller on the new name
   must be pinned to v3.4.1 or later: v3.4.0 fails WF-01 on it.
2. **The repo-baseline actions allowlist names the harness repo.** A product repo whose
   `[actions] patterns_allowed` still lists `OWNER/dotnet-security-harness/.github/workflows/*@*`
   blocks the new callers when the allowlist is enforced.
3. **Azure federated credentials name the repo.** The OIDC subject GitHub sends carries the new
   name, so a credential made for the old name no longer matches: the harness repo's Azure jobs
   (`estate-azure`, Azure rows) fail to sign in until the credentials are made again.

### Upgrading from 3.4.0

Dependabot cannot do this upgrade by itself: it only moves the SHA of a `uses:` line, never the repo
name in it. Do it by hand in one pull request per product repo. "OWNER/HARNESS" below is
`OWNER/dotnet-azure-security-harness`.

**Once, in the harness repo (owner)**

1. After this release merges, check that "Mirror scanner images to ghcr.io" ran green on `main`
   (run it by hand if it did not): the scanner copies under the new name do not exist until it does,
   and a release build stops at "Scanner mirror" without them.
2. After the first 3.4.1 build, make sure the new packages can be read by every caller:
   `ghcr.io/OWNER/dotnet-azure-security-harness` and its five `scanners/<tool>` packages. Check with
   `docker logout ghcr.io; docker pull ghcr.io/OWNER/dotnet-azure-security-harness:3.4.1` (an
   anonymous pull works only when the package is public), or on github.com: Packages, the package,
   Package settings, "Danger Zone" shows its visibility. Set each to public while the harness repo is
   public; for a private harness repo, give each product repo read access ("Manage Actions access").
   See `harness/docs/TO-CONFIGURE.md`.

**Each product repo (one pull request)**

1. In every caller under `.github/workflows/` (`pr-gate.yml`, `repo-nightly.yml`, `repo-watch.yml`,
   `codeql.yml`, `dependabot-auto-merge.yml`, `full-scan.yml`), change
   `OWNER/dotnet-security-harness/` to `OWNER/dotnet-azure-security-harness/` and pin the v3.4.1
   commit SHA with the comment `# v3.4.1` (clone the tag and take `git rev-parse HEAD`, as in the
   [README](README.md#central-harness)).
2. In `.harness/baseline.toml`, `[actions] patterns_allowed`, replace
   `OWNER/dotnet-security-harness/.github/workflows/*@*` with
   `OWNER/dotnet-azure-security-harness/.github/workflows/*@*`. Merge, then re-apply it:
   `repo-baseline --config .harness/baseline.toml plan --repo OWNER/REPO --apply`.

**Azure (each Azure install)**

1. In `setup.env`, set `ESTATE_REPO` (and `GITHUB_REPO`, if it named the harness repo) to
   `OWNER/dotnet-azure-security-harness`.
2. Run `harness/azure/setup.sh add-repo OWNER/dotnet-azure-security-harness`: a credential for the
   new name on the main identity, its environment and variables, and the missed-run rules again.
3. The estate reader trusts one credential only (`core-reader` refuses a second one): delete its
   old-name credential first (`az identity federated-credential list` then `delete` on the estate
   identity), then run `harness/azure/setup.sh core-reader`.
4. Delete the old-name credentials on the main identity the same way (subject
   `repo:OWNER/dotnet-security-harness:...`). Each credential write and delete pages W-4 once: tell
   the on-call person first.

## 3.4.0 (22 Dec 2026)

**A setup and structure release: the first install and a harness upgrade are easy, and things are
split properly.** The Azure setup is split into three parts (core, the GitHub part and the
team-owned Azure and Entra part) with one command per step, a plan before every run and a local
guide and Claude skill that walk a person through it. The estate checks (shared services, the
FortiGate, the GitHub organisation, the Azure log exports) moved out of every product repo's nightly
into three jobs that run once, in the harness repo. Workflows, dashboards, folders and alert rules
are named by what they do. Every decision is in [docs/DECISIONS-3.4.md](docs/DECISIONS-3.4.md).

3.3.1 was never released: its fixes (the second full review of 3.3.0) are part of this release and
listed below with it. A repo moves from 3.3.0 straight to 3.4.0. There is no migration of an
existing Azure install and there are no compatibility shims: install 3.4.0 fresh into a new
resource group, and an old shape is refused with a message that says what to write instead. Do
"Upgrading from 3.3.0" below.

### What is new

- **Azure setup in three parts, one command per step.** `harness/azure/setup.sh` takes a command:
  `all` (the default), `plan [STEP]`, a step by name, `upgrade`, `add-repo OWNER/REPO`,
  `teardown github|harness|all`, `status`, `doctor`, `access snapshot|check`. The steps, in the order
  `all` runs them: `core` (resource group, workspace, identity, federated credential, the results
  table and DCR, the GitHub variables), `notify` (action groups, Teams and escalation Logic Apps, the
  paging-health alerts), `estate-logs` (the Activity Log and Entra exports, AzureActivity retention),
  `github-alerts` (the 11 harness rules), `github-dashboards` (three dashboards), `estate-alerts`
  (the Azure and Entra starter rules), `estate-dashboard` (the Azure and Entra dashboard). Optional:
  `estate-vpn` (VPN sign-in alerts) and `core-reader` (the read-only estate identity). Every run
  prints one plan for all its steps first (what each step does and why, the rights it needs, its
  side effects, which writes page the on-call owner through W-4, new e-mail receivers), asks one yes,
  then applies and checks each step. A refused plan creates nothing.
- **One definition of every step, setting and question:** `harness/azure/setup-questions.json`.
  `setup.sh`, `setup.env.example` (generated), the local guide and the skill read it.
- **Parts own their resources.** Every resource carries `harness-part` (`core`, `github`, `estate`)
  and `managed-by` (`harness-setup` for core and github, `team` for estate); the tags are set inside
  the Bicep deployments, never through the Tags API (a tags write also pages W-4). `upgrade` asks
  nothing, always redeploys the GitHub part, redeploys `core` or `notify` only when the release
  raised that step's revision, and never touches the Azure and Entra part. `teardown` removes one
  part by tags and exact names, never by prefix.
- **Drift is refused.** A harness rule or dashboard changed outside setup stops the plan with a table
  of what changed (field by field) and a local HTML report `drift-report-<stem>-<step>.html` next to
  `setup.env`, until `--overwrite-drift`. The baseline is a deployment record
  `harness-<step>-drift` (no tag write, so no page). A deleted harness resource is listed and created
  again.
- **`status`, `doctor`, `access`.** `doctor` checks tools, sign-in, subscription, providers and the
  signed-in account's rights per step before anything runs. `status` shows each step's state and the
  next one to run, drift, the four dashboard links and the estate reader's object id. `access
  snapshot` and `access check` name the roles added since the snapshot and the temporary rights to
  remove.
- **One Setup and usage guide: a local page and a Claude skill.** `harness/setup-guide/index.html` is
  one offline page built by `build.py` from `harness/docs/USING.md` (usage), `harness/docs/SETUP-GUIDE.md`,
  `harness/docs/CHECKS.md`, `harness/README.md` (the operator reference), `harness/setup-guide/journey.json`
  (the setup journey) and `harness/azure/setup-questions.json` (steps, settings, questions). The page
  is one setup journey in order (before you start, GitHub, Azure, prove it works, day to day,
  upgrades) with progress, "you are here" and what's next, a welcome with three doors (set it up,
  use it day to day, I was paged), every step with why, who, time, what to do first, the commands,
  what success looks like, what to do if it fails and "Read more" links; the settings checked with
  setup's own patterns, `setup.env` to download, a filter over the contents, a phone layout and
  printing. Every check links to its response card and back. A staleness test and a coverage test
  (against the code inventory in `inventory.py`) keep it current. The Claude Code skill
  `harness-setup` (`/harness-setup`, or `upgrade`, `add-repo OWNER/REPO`, `teardown`) walks the same
  journey (the GitHub part first), runs `doctor`, explains each step, applies it only after a yes in
  the chat for that step, resumes from `status`, ends with the access check, and answers "how do
  I ..." questions from the same sources.
- **The pull request comment and report link to the guide.** "How to read this" opens USING.md at the
  release that ran; the report footer names the guide. A comment cut to fit never ends in half a tag.
- **Four dashboards, named by what they show:** "Action needed", "Harness health", "Pull requests and
  Actions" and the new "Azure and Entra" (Azure alerts including the W-4c and metric alerts, Entra and
  control-plane changes, the log exports (EST-08, the newest row of each log table, the W-4c watch),
  VPN sign-ins). Harness health lists the harness's own Azure alerts and every change to a harness
  resource from the Activity Log (who and when). Late workflows and Heartbeat know the five scheduled
  workflows (repo-watch 10 hours, repo-nightly 26, estate-github 26, estate-azure 26, estate-watch 10).
- **Estate jobs in the harness repo.** `estate-github.yml` (00:53 UTC: KEV sweep of the estate
  components EST-01-ESTATE, GitHub organisation access GH-ORG, harness release tags HX-RELEASE, stack
  manifest coverage EST-09, the estate watch heartbeat AW-HEARTBEAT-ESTATE), `estate-azure.yml` (01:23
  UTC: FortiGate diff EST-04, deployed runtime EST-05, log exports EST-08; the only job with the
  read-only Azure identity) and `estate-watch.yml` (every 4 hours: advisories for Entra, Azure
  services, FortiGate and GitHub Actions, once for the whole estate). A missed estate job alerts
  through the new rule `estate-jobs-missed`.
- **New checks.** EST-01-ESTATE, EST-08 (the Entra and Activity Log exports are in place and rows
  arrive: the real fix for the quiet-tenant W-4b and W-4c alarms), EST-09 (every estate component a
  product repo lists is watched by the estate watch), GH-ORG (organisation owners, members, apps,
  two-factor and base permission; NOT_CONFIGURED on a personal account), HX-RELEASE (every release
  tag from 3.4.0 is a reviewed main commit and an attested image), AW-HEARTBEAT-ESTATE.
- **Read-only estate identity.** `setup.sh core-reader` creates `id-<stem>-estate-reader`, trusted
  only by the harness repo's `harness-estate` environment (default branch only), with Monitoring
  Reader on the subscription, Log Analytics Reader on the workspace and Storage Blob Data Reader on
  the FortiGate backup container when one is set. It prints the one role a Global Administrator
  grants at `/providers/Microsoft.aadiam` for the Entra half of EST-08 (until then EST-08 reports it
  NOT_CONFIGURED, never FAIL), and ends with an access check.
- **W-4c is a free Activity Log alert** (`alert-<stem>-w4c-activity-export-changed`) that pages within
  minutes when the subscription export of the Activity Log is changed or deleted. It does not depend
  on rows arriving, so a quiet subscription never fires it.
- **VPN sign-in alerts** (optional step `estate-vpn`, Azure and Entra part): rules V-0 to V-6b read one
  workspace function, `HarnessSignin()`, so the log source (`VPN_LOG_SOURCE`: none, entra-signin,
  fortigate-syslog, fortigate-cef) can change later by running the step again. FortiGate logs arrive
  through a Linux forwarder in the `Syslog` table (`CommonSecurityLog` only with Microsoft Sentinel).
  V-3b and V-6b page, the rest e-mail; V-4 and V-5 are off by default. See
  [azure/estate/VPN.md](azure/estate/VPN.md).
- **FortiGate onboarding.** `USES_FORTIGATE`, `FORTIOS_VERSION` (optional: empty matches every FortiOS
  advisory; the guide says where to read it), `FORTIGATE_OWNER` and the backup storage settings
  (EST-04) are asked in every first install; the guide and skill write the stack manifest and
  `.harness/estate.yml` answers as a pull request.
- **Team rules.** `harness/azure/estate/team-rule.example.bicep` and the team-owned folder
  `team-azure-alerts/`: add your own Azure alert on the same action groups.
- **Light check on every pull request; full gate where `HARNESS_GATE_BRANCHES` says.** Every pull
  request runs at least the light check (secrets and key files, Semgrep, workflow and policy
  guards), whatever its base branch. The full gate runs on pull requests into the default branch
  (always) and into the branches in the new repo variable `HARNESS_GATE_BRANCHES` (branch globs,
  comma separated; not set means main). A light run reports "Draft verdict"; a full run into another
  branch reports "Branch verdict"; only a pull request into the default branch or a push reports
  "Final verdict". repo-baseline sets the variable from `[harness_variables] gate_branches`.
- **The local secret hook is part of onboarding.** `repo-baseline init` writes `.githooks/` and the
  `Directory.Build.targets` import (`--no-hooks` leaves it out). It never blocks a commit for a missing
  tool (no Gitleaks: a warning and the commit goes through; `--no-verify` works), it warns loudly
  when it could not check, and a finding always blocks. `verify` reports `local.githooks`
  (informational).
- **Three paging levels, chosen per alert.** Each wake-up item in `alert-routes.yml` has
  `level: call` (voice, SMS and e-mail, `ag-<stem>-page`: W-1, W-2, W-4c, V-6b by default) or
  `level: text` (SMS and e-mail, no call, new `ag-<stem>-page-text`: W-3, W-4, W-5, W-6, V-3b); every
  other item is notify. The rule templates no longer say whether they page: setup passes the levels
  from `alert-routes.yml` at deploy, so the team changes a level by a reviewed pull request and a
  rerun of the rule's step. GitHub-side pages and the overdue KEV rule follow W-6. Escalation covers
  call and text. Who each level reaches: `CALL_VOICE`, `CALL_SMS`, `TEXT_SMS` (optional, default
  `PAGE_VOICE`, `PAGE_SMS`); with no text SMS number the text group is not created and text pages as
  call. Voice numbers are asked only when an item is at call. A missing or unknown level fails the
  setup plan; an unknown level also fails the notify step (a product repo's older copy without levels
  still loads). A rule step refuses while the text group it needs does not exist (run `notify` first). `status`, `doctor` and the live check show each paging rule's level.

### Security fixes

- **An estate KEV match pages again.** The harness repo turned every page into a Teams post, so after
  the split an exploited FortiGate or Entra advisory found by the estate watch or EST-01-ESTATE would
  have paged nobody. The estate workflows are now exempt from that rule (`page_allowed_checks` and
  `page_allowed_sources` name `estate-watch` and EST-01-ESTATE); the harness repo's repo workflows
  still never page.
- **W-4 ignores Tags API writes** (`Microsoft.Resources/tags/write`), and the harness sets no tag
  outside Bicep, so W-4 still pages on every rule, action group, export or credential write.

From the second full review of 3.3.0 (planned as 3.3.1):

- **The gate reads its scope from the base commit.** On a pull request, `app.yml` `root`,
  `solution`, `infra_dir`, `test_globs`, `security_test_projects`, `require_unit_tests` and
  `projects_not_built`, the dated Checkov baseline and the `rollout.yml` time zone offset all come
  from the pull request's base commit, so a pull request cannot narrow the scan that judges it. A
  change to them applies from the next pull request after it merges; the policy job warns and names
  each changed key (it is a `::warning` annotation, not a verdict row). Before, one pull request
  could point `solution` at a smaller solution, move `infra_dir`, or add its own Checkov finding
  to the baseline and pass.
- **A pull request can no longer add its own Checkov finding to the dated baseline.** A key that
  only the pull request's baseline has is a new finding and blocks (PR-07).
- **Nothing outside the scan hides.** PR-07: a `.bicep` file outside `infra_dir` is a finding
  (`bicep_outside_infra_dir`), and the basic-auth guard (PR-07-BASICAUTH) reads those files too.
  PR-01: a project outside the solution and its `ProjectReference` closure is a finding
  (`project_outside_solution`); list deliberate ones under the new `app.yml` key
  `projects_not_built` (read from the base commit). Both are backlog findings: they warn until the
  check's `backlog_blocks_from` (16 Jan 2027 in the shipped templates, 30 days after this release),
  then block.
- **A deleted security test blocks.** PR-06-SEC `security_test_removed`: a security test
  (`Class.Method` of a `[Fact]`, `[Theory]`, `[Test]` or `[TestMethod]`) or a security test project
  that the base commit has and the pull request does not. PR-06 `unit_test_project_removed`: a unit
  test project that disappears no longer switches PR-06 to not configured. Both need a dated entry
  with `approved_by` (someone other than the owner) in `suppressions.yml` to be allowed. A base
  security test still in the source must also run: one made internal or put behind `#if` fails as
  "in the source but did not run". Test results are matched to their project by exact name (a target
  framework suffix is allowed) and every expected project needs a result; a project named like a
  security test project counts as one even when its Test SDK reference comes from a shared props
  file.
- **WF-01 `wf-settings-dir`.** A gate caller that passes a `settings-dir` other than the base
  commit's callers fails (locked). The settings folder then changes only by an administrator merge.
- **WF-01 `skip_ci_marker`.** The gate blocks a pull request whose title, body or any commit message
  holds a GitHub skip-CI marker (the bracketed skip ci, ci skip, no ci, skip actions and actions
  skip forms, or a `skip-checks: true` trailer), in any case or spacing. A squash merge's message is
  built from them, and GitHub then runs no workflow on the merge commit (seen on 16 Dec 2026;
  GH-GATEPROOF caught it the next night). Locked: it always blocks. The policy job reads the title
  and body from the event payload file, never through the shell. Rule `wf-skip-ci-marker`, with a
  fix hint. Limits: the callers do not run on `edited`, so a title or body edited after the last
  gate run is checked only when a new run starts: push a commit, or close and reopen the pull
  request (re-running the jobs reads the old title and body again). A Dependabot pull request quotes
  upstream release notes: edit its body, then close and reopen it or comment `@dependabot rebase`
  (`@dependabot recreate` writes the body again). The commits are read as raw objects, so a record
  separator, an encoding header, or an author, committer or co-author name cannot hide a marker; a
  commit that cannot be read, or an empty event path on a pull request, is ERROR. The merge dialog
  lets the merger edit the squash message, which no pull request check can see (GH-GATEPROOF
  `main_commit_without_gate_run` is the backstop); a marker in the head commit itself makes GitHub
  start no run at all, so the required check stays pending.
- **NuGet Audit cannot be pointed at nothing.** A NuGet.Config whose audit sources leave out
  nuget.org, or whose package sources are cleared to feeds without nuget.org and have no audit
  source, fails HX-SUPPRESS, and PR-01 is ERROR `nuget_audit_no_vulnerability_source`, never a pass.
  `<RestoreSources>` without nuget.org in an MSBuild file is named too. This is a static check; how
  NuGet behaves with a local-folder-only source was not run live.
- **Understated severity is not applied.** PR-01 and PR-01-MED: a suppression whose `severity` is
  lower than the advisory's own (`severity: low` on a Critical advisory) is not applied, and the
  detail names the entry. EST-07 does the same (a KEV alert counts as critical; secret scanning
  alerts have no severity and are not compared).
- **PR-01-CA canary.** A CA5351 or CA5350 exception no longer removes the analyser canary: the
  canary lines are taken out before exceptions apply, and a file outside the repo is never excepted.
- **GH-GATEPROOF, a new nightly check (locked, always blocks).** Every pull request merged to the
  default branch in the last two days must have had a green "Final verdict" job in a real pr-gate
  run on its head commit, and every update of the default branch (push, force push, merge) a
  pr-gate push run. It reads the Actions jobs, never the check list, so a "Final verdict" posted by
  another workflow proves nothing. FAIL `final_verdict_not_from_gate` (a fake check, a skip ci
  head, a cancelled or deleted gate run, a draft run only, or a merge past a red verdict), FAIL
  `main_commit_without_gate_run` (a skip ci merge message, a force push), ERROR
  `github_api_error`. It detects; the organisation required workflow ([TO-CONFIGURE.md](docs/TO-CONFIGURE.md), "if the team moves to a
  GitHub organisation plan") is still the prevention.
- **The README was wrong about the fake check.** 3.3.0 said a fake "Final verdict" needs a change
  under `/.github/` in the pull request. A workflow on another branch can post one without it.
  Corrected in the harness README, with GH-GATEPROOF as the detection.
- **Dismissing an alert is no longer a way out (EST-07).** FAIL `alert_dismissed_without_suppression`
  for a Dependabot alert dismissed (by a person or an auto-triage rule), a code scanning alert
  dismissed, or a secret scanning alert resolved other than as revoked, in the last 30 days
  (`estate.yml` `github_alerts.closed_lookback_days`, 1 to 365), unless a live EST-07 suppression
  covers it. The detail names who closed it and the reason code, never the comment. EST-07 also reads
  every page of open code scanning alerts, oldest first, and says when it stopped at 2000.
- **Lock table.** EST-06 and EST-07 always block. GH-ACCESS takes `block` or `block-new` only: a
  new admin, write key, webhook, app or runner can no longer be muted by `rollout.yml`. A
  `backlog_blocks_from` date and a Checkov or Semgrep baseline `expires` may be at most 90 days
  ahead (3.3.0 capped only `warn-until` and the workflows baseline). An `owners.yml` that cannot be
  read (for example `owners:` as a list) now fails HX-POLICY and blocks; before, the verdict was
  PASS with an error listed.
- **repo-baseline.** `verify` checks each ruleset's `target` (new rows `ruleset.branch.target`,
  `ruleset.tag.target`, `ruleset.tag_creation.target`), and `plan` shows a target change as WEAKER.
  An environment with required reviewers is applied with `can_admins_bypass: false`, so a repo
  admin cannot deploy or release past the reviewers (`harness-release` included); `verify` FAILs
  `env.<name>.admin_bypass` while the live value is true. `codeowners.floor` now needs an owner for
  every settings file that decides what the gate scans (`app.yml`, `guard.yml`, `owners.yml`,
  `updates.yml`, `estate.yml`, `stack-manifest.yml`, the Checkov and Semgrep baselines), not only
  the five exception and routing files. The `init` CODEOWNERS block owns the solution (`*.sln`,
  `*.slnx`; dev lead and security owner) and the security test projects (security owner).
- **Dependabot auto-merge.** It refuses unless "Final verdict" is required from GitHub Actions (app
  15368); a check of that name bound to any source or another app is refused. Auto-merge is armed
  with `--match-head-commit` for the head it judged, the "turn off" step runs even when an earlier
  step failed, and a new job turns auto-merge off when `updates.yml` says off for every job or
  cannot be read.
- **AW-HEARTBEAT** counts only scheduled or hand-started runs on the default branch.
- **EST-02 and PR-09** read target frameworks set in `Directory.Build.props` or other `.props`
  files and expand `$(Property)` references. A project whose target framework cannot be read is
  ERROR `tfm_unresolved`, never a pass on the SDK pin alone.
- **EST-04** approved-change records need `section`, `reason`, `owner`, `approved_by` (not the owner),
  `created`, and `expires` at most 365 days after `created`. A record that breaks a rule approves
  nothing and is named in the detail; with no unapproved change the check is ERROR
  `approved_change_invalid`.
- **Advisory watch.** An alert routed `teams` that reached no channel (no Teams URL, no Azure row,
  no Teams retry waiting) is a final failure: notify exits 2, the watch state is not saved and the run
  is red until a channel exists (the nightly and the pr-gate keep exit 0 for it). The tracked items
  (escalation due times) moved out of `state.json` into their own file and cache entry
  (`--tracked-file`, `advisory-watch-tracked-`), saved after every run, so a due no longer slides while
  delivery keeps failing and the overdue rule fires. Advisory decisions need `approved_by` (not the
  owner) and `expires` (at most 365 days after `date`); an expired or removed decision opens the item
  again with a new due, even when the feed no longer lists the advisory. `page` is refused in
  `error_route`, `pass_route`, `severity_route` and `workflow_route` of `alert-routes.yml`: only
  `page_allowed_checks` and `page_allowed_sources` page.
- **Azure setup.** `setup.sh` refuses an install that would alert nobody: the page group needs an SMS
  or voice number, the notify group an e-mail address or Teams, and placeholder addresses
  (`example.com`, `*.invalid`, `*.test` and the like) are refused; escalation with no backup number
  is a warning. It no longer deletes alert rules whose source has gone (W-3, W-4, W-4c, N-5, N-6
  without the Activity Log; W-1, W-2, W-4b, N-4, N-8 without AuditLogs): it refuses, names the fix,
  and the new `--remove-stale-rules` option deletes them. It no longer takes a workspace or identity
  because it is the only one in the resource group. A re-run with `ESCALATION=yes` keeps the escalation receiver on the page group for the whole
  run.
- **Azure alert rules.** New hourly rule `collector-missed` (notify group, per repo): a nightly
  collector (Dependabot pull requests, Actions runs) with no PASS or WARN marker for 26 hours, for
  every repo that sent nightly rows and every expected repo. The Teams Logic App has a `RunsFailed`
  metric alert to the page group, severity 1, like the escalation Logic App, so a Teams flow that is
  turned off no longer drops every Teams alert silently. The missed-run rules count a run only when
  it completed (PASS, FAIL or BASELINE), as the dashboards do: a nightly or watch that ends in ERROR
  every run now alerts as late. Escalation does not page the backup for an alert that resolved by
  itself before anyone acknowledged it; its cancelled row says Resolved.
- **Live tests.** The drill judge reads each run's own `verdict.json` (artifact
  `harness-run-pr-gate-<run id>`): every expected check, matched by its whole id, needs the expected
  outcome (BLOCK for FAIL, ERROR for ERROR); the comment is a second check, read only above its "All
  checks" table. Before, any red run whose comment named the id anywhere passed. The verdict job's
  conclusion comes from the Actions jobs, so a planted "Final verdict" check cannot be judged. A live
  run with a held or skipped step, or with nothing passed, ends INCOMPLETE (exit 4), not 0. The
  planted scenarios (T2) name the exact outcome and reason they test, the scanner controls need
  FAIL with at least one finding, no plant counts an exception as BLOCKED, and they run on a release
  commit (the approved harness source comes from the pinned image reference or `--source`). The
  docs check (T7) fails when no names file is given. See [docs/TESTING.md](docs/TESTING.md).
- **Final review of the combined release.**
  - GH-GATEPROOF passes a night with nothing merged or pushed (PASS 1 of 1, "nothing merged into or
    pushed to main"). Before, it was FAIL `pass_refused_total_zero` on every quiet night.
  - A settings folder that is a symlink, sits under one or holds one is a configuration error, on
    the pull request and on the base commit. The folder is taken by the path the caller passes, never
    through a link. Before, a pull request that turned `.harness` into a link to a new folder read as
    a first install and was judged by its own `app.yml`, with the removed-test compare skipped.
  - GH-GATEPROOF counts a gate run only when it was made for a pull request into the default branch:
    a run whose `pull_requests` names another base, or one created before the pull request's last
    base change (issue event `base_ref_changed`), is left out. Before, a "Final verdict" earned
    against a base branch nobody protects, then retargeted to main, passed. Drill D19 has a third
    variant (c) for this.
  - GH-GATEPROOF is ERROR when a listing has more than 10 pages, naming the cap, instead of passing
    on the pages it read.
  - HX-SUPPRESS names a NuGet.Config that switches nuget.org off in `disabledPackageSources` without
    `<clear />`, and `RestoreConfigFile` in an MSBuild or `.rsp` file.
  - The removed-security-test compare counts tests under custom attributes whose name ends in Fact,
    Theory, Test, TestCase or TestMethod (`[MultiTenantFact]`), and no longer counts a test kept only
    as text in a string.

### Breaking changes

Each of these is refused or changes a result with a message that says what to do. The upgrade steps
below cover them in order.

1. **No upgrade path for an Azure install from 3.3.x or older.** Install 3.4.0 fresh into a new
   resource group (upgrade step 3). 3.4.0's `status` and `teardown` report a resource with
   `harness-install` and no `harness-part` (from before 3.4.0) and keep it; delete the old install by
   hand (upgrade step 4). Installs from before 3.2.0 are not read at all: no `RULE_NAMES`, no
   `ruleNameStyle`, no `--adopt`, no old export names (decision D5).
2. **`setup.sh` takes a command.** `--only dashboard`, `--only missed-run-rules`, `--teardown`,
   `--add-repo` and `--adopt` are refused with the replacement named (`setup.sh github-dashboards`,
   `setup.sh github-alerts`, `setup.sh teardown github|harness|all`, `setup.sh add-repo OWNER/REPO`).
   A bare `teardown` deletes nothing.
3. **Azure folders and files are named by part.** `harness/azure/results/`, `alerts/` and `grafana/`
   are gone: `core/` (`core/results.bicep`, the results table and DCR), `notify/` (`notify/notify.bicep`,
   action groups, Logic Apps, paging-health alerts), `github/` (`github/alerts.bicep`,
   `github/dashboards.bicep`), `estate/` (the Azure and Entra starter kit, `estate/alerts.bicep`,
   `activity-log.bicep`, `entra-diagnostics.bicep`, `dashboard.bicep`, the VPN kit), `dashboards/`
   (the generator and the four dashboard files), `lib/` and `steps/`. Parameter files:
   `core/results.parameters.json`, `estate/alerts.parameters.json` (gitignored). Deployments are
   `harness-<step>` (`harness-core`, `harness-notify`, `harness-github-alerts`,
   `harness-github-dashboards`, `harness-estate-alerts`, ...); `harness-results`,
   `harness-monitoring` and `harness-dashboard` are gone. `estate/alerts.bicep` creates no action
   group, Logic App or harness rule: it finds the action groups by name. W-4 lives in
   `github/alerts.bicep`.
4. **Dashboards are renamed.** `<DASHBOARD_NAME>-action-needed` "Action needed", `-health` "Harness
   health", `-prs-actions` "Pull requests and Actions", `-azure-entra` "Azure and Entra" (titles
   without the "Security harness:" prefix). `DASHBOARD_NAME` is 2 to 16 characters. `teardown github`
   deletes the old `<base>-action` and `<base>-activity` by exact name; in a fresh install they do
   not exist.
5. **The per-repo jobs are renamed.** `nightly-estate.yml` is `repo-nightly.yml` (workflow key
   `repo-nightly`), `advisory-watch.yml` is `repo-watch.yml` (key `repo-watch`). Azure rows, run
   archives (`harness-run-repo-nightly-<run id>-<attempt>`, `harness-run-repo-watch-<run id>-<attempt>`),
   cache prefixes and history files follow. A Dependabot harness bump does not rename files: copy the
   new callers (upgrade step 7). The check id `advisory-watch` is unchanged.
6. **Alert rules renamed with the jobs.** `advisory-watch-missed` is `repo-watch-missed`,
   `nightly-check-missed` is `repo-nightly-missed`; they and `collector-missed` count only rows with
   the new workflow keys.
7. **The full gate runs only where `HARNESS_GATE_BRANCHES` says** (default: the default branch). A pull
   request into any other branch gets the light check and a "Draft verdict"; a full run into a listed
   branch other than the default reports "Branch verdict". The callers drop the `pull_request` branch
   filter, so copy them (upgrade step 7).
8. **Estate checks left the product repos.** EST-04 and EST-05 run only in the harness repo's
   `estate-azure` job; EST-01 in the repo nightly sweeps only `scope: repo` components. A product
   repo's `estate.yml` with `fortigate_diff` or `deployed_runtime` enabled fails HX-POLICY with a
   message that names the harness repo's `.harness/estate.yml`; disabled (the template) needs no
   change.
9. **The advisory watch takes `--scope`.** The repo watch runs `--scope repo` (only `scope: repo`
   components); the estate watch runs `--scope estate` once in the harness repo. `estate_owner_repo`
   left `harness/github/advisory-watch/config.yml`: a config that still has it is a configuration
   error. An open item for a component outside the run's scope is sent once as Resolved and dropped,
   KEV items included; the estate watch opens it again under its own check id.
10. **W-4b and the 48-hour W-4c left the Azure and Entra starter kit.** EST-08 and the new W-4c
    Activity Log alert replace them; a team without the estate jobs can still deploy them with
    `setup.sh estate-alerts --rule w4b-entra-audit-log-silent,w4c-activity-log-silent`.
11. **`github/dashboards.bicep` parameters** are `actionNeededDashboardName`, `healthDashboardName`,
    `prsActionsDashboardName` and `azureEntraDashboardName`, and `tags` is required (only a hand
    deploy notices).

Also breaking, from the 3.3.0 review fixes (planned as 3.3.1):

12. **Dashboard names.** 3.3.1 renamed the "Action needed" dashboard; 3.4.0 renames all four again
    (item 4 above). Nothing to do beyond that item.
13. **Setup refuses an install that alerts nobody.** No `PAGE_SMS` or `PAGE_VOICE`, no `EMAILS` (with
    `USE_TEAMS` not `yes`), or a placeholder address stops `setup.sh`. A re-run of an install that was
    made with only e-mail on the page group stops until a number is set.
14. **Advisory decisions need `approved_by` and `expires`.** An entry in `advisory-decisions.yml`
    without them stops the watch with a configuration error.
15. **`page` in `error_route`, `pass_route`, `severity_route` or `workflow_route` is refused.**
    Every workflow then reports a settings error until the value is `teams` or `summary`.
16. **Without Azure, `TEAMS_WEBHOOK_URL` is required for a green watch.** Any new match that reached no
    channel makes the watch red and leaves its state unsaved.
17. **Rollout.** `GH-ACCESS`, `EST-06` or `EST-07` set to `warn` or `warn-until` is a configuration
    error, and so is a `backlog_blocks_from` date or a baseline `expires` more than 90 days ahead, and
    `block-new` on PR-01 or PR-07 without `backlog_blocks_from` (the error gives the line to write).
    A `rollout.yml` without `timezone_offset_hours` now runs on UTC (the default moved from 2 to 0).
18. **Suppressions.** A PR-01, PR-01-MED or EST-07 entry whose `severity` is lower than the advisory's
    or alert's own stops applying. Entries for PR-06 and PR-06-SEC now load, and need `approved_by`.
19. **EST-07 fails on a dismissed alert** with no matching live suppression (last 30 days). The first
    nightly after the upgrade can be red for alerts someone dismissed earlier.
20. **PR-01 `project_outside_solution` and PR-07 `bicep_outside_infra_dir`.** Shipped templates warn
    until 16 Jan 2027, then block. A repo that keeps `PR-01: { mode: block }` blocks at once.
21. **A removed security test or test project blocks** until an approved PR-06-SEC or PR-06 entry
    allows it. A renamed test counts as a removal.
22. **Scope changes apply one pull request later.** To rename or move the solution, the infra folder
    or a test project and keep main green: add the new one next to the old one, then change
    `app.yml`, then remove the old one (three pull requests; for list keys, the new value next to the
    old one first). Changing `app.yml` first and the files second leaves main red between the two
    merges and blocks other pull requests. With `solution:` unset, renaming the only `.sln` takes one.
23. **EST-04 records** without `reason`, `owner`, `approved_by` (not the owner) and `created` stop
    counting.
24. **`codeowners.floor` and `env.<name>.admin_bypass` FAIL until `repo-baseline plan --apply` and a
    CODEOWNERS update.** A product repo without the tag creation ruleset also FAILs
    `ruleset.tag_creation.exists`: `restrict_creation` now defaults to true.
25. **Dependabot auto-merge refuses** until "Final verdict" is required from GitHub Actions.
26. **An unreadable `owners.yml` blocks** (HX-POLICY).
27. **Live runners end 4 (INCOMPLETE)** when a step was held or skipped or nothing passed, also for
    `release.sh` and `upgrade.sh` read-only runs. Do not read 4 as a pass.
28. **Names from before 3.2.0 are not read** (decision D5): a custom workspace or identity name must
    be in `setup.env` (`WORKSPACE_NAME`, `IDENTITY_NAME`).
29. **GH-GATEPROOF FAILs for up to two nights after the upgrade** on merges made with the old caller
    (see upgrade step 13).
30. **A settings folder that is a symlink** (or holds one) is a configuration error on a pull request.
31. **Skip-CI markers block (WF-01 `skip_ci_marker`).** Do not write a bracketed skip-CI marker in a
    pull request title, body or commit message, including the upgrade pull request.
32. **Stack manifest keys `managed_by` and `scope` are refused by 3.3.0** (unknown keys are a
    configuration error). See upgrade step 6 (`stack-manifest.yml`).

### Upgrading from 3.3.0

There is no migration: the Azure part is installed fresh, the harness repo takes on the estate
jobs, and each product repo copies the renamed callers. Do the steps in this order. Every Azure step
below writes resources W-4 watches: tell the on-call person first, it pages them once per run.
"OWNER/REPO" is a product repo; "OWNER/HARNESS" is the harness repo. A repo coming from 3.2.x does
the 3.3.0 steps first (step 6 there needs `--allow-weaker`; step 8 happens in the upgrade pull
request), then these.

**The harness repo**

1. **Move the harness repo to v3.4.0** (its `main` at the release). Set the gate branches: add
   `gate_branches = "main"` (or for example `"main, feature/**"`) under `[harness_variables]` in its
   `.harness/baseline.toml` and run `repo-baseline --config .harness/baseline.toml plan --repo
   OWNER/HARNESS --apply --yes`; that writes the repo variable `HARNESS_GATE_BRANCHES` and creates the
   environments `harness-main` and `harness-estate` limited to the default branch (both are in its
   `.harness/baseline.toml`). Do this before any secret is set and before the first scheduled run:
   GitHub creates an environment a job names with no branch limit, and `core` and `core-reader` then
   refuse it. If the harness
   repo keeps its own copy of `alert-routes.yml`, add `estate-watch` and EST-01-ESTATE to
   `page_allowed_checks` and EST-01-ESTATE to `page_allowed_sources` (the shipped default has them).
2. **Estate settings in the harness repo.** Put every shared component (Entra ID, App Service, Azure
   SQL, Key Vault, Azure Functions, GitHub Actions, the FortiGate) in the harness repo's
   `.harness/stack-manifest.yml` with `scope: estate`; give the FortiGate its FortiOS version, or
   `version: unknown` (every FortiOS advisory then matches; the version is in the FortiGate web
   interface under Dashboard > Status, System Information, Firmware, or `get system status`). In its
   `.harness/estate.yml`, list the product repos under `repos:`, and move any `fortigate_diff` or
   `deployed_runtime` section from a product repo's `estate.yml` here (`log_exports.workspace` gets
   the new workspace's resource id after step 3). Before setting a secret, check that both
   environments are limited: `gh api repos/OWNER/HARNESS/environments/harness-estate --jq
   .deployment_branch_policy` (and the same for `harness-main`) prints `custom_branch_policies` true,
   never `null` (any branch). Secrets, never in a file: `ESTATE_GITHUB_TOKEN`
   (secret of environment `harness-main`, never a repo secret; read-only organisation Members and Administration, Contents on the listed repos) and
   `ESTATE_DEPLOYMENTS_TOKEN` (secret of environment `harness-estate`, Deployments read on the listed
   repos). Optional heartbeat secrets `ESTATE_GITHUB_HEARTBEAT_URL`, `ESTATE_AZURE_HEARTBEAT_URL`,
   `ESTATE_WATCH_HEARTBEAT_URL`.

**Azure (with Azure)**

3. **Install 3.4.0 fresh into a new resource group.** Start from `harness/azure/setup.env.example`, or
   answer the questions (the local guide `harness/setup-guide/index.html` or the skill
   `/harness-setup` ask them). Copy the receivers and settings from the old `setup.env`, but no name
   (`WORKSPACE_NAME`, `IDENTITY_NAME`, `DCR_NAME`, `AG_*_NAME`, `RULE_NAMES`): a name in `setup.env`
   always wins, so the new install would take the old one's. Then:
   - `harness/azure/setup.sh doctor` (tools, sign-in, subscription, providers, your rights per step);
   - `harness/azure/setup.sh plan all` and read it: every step, its side effects, which writes page
     W-4 and the new e-mail receivers. It refuses (and creates nothing) while a GitHub variable of
     the repo in `GITHUB_REPO` still holds the old install's identity (`AZURE_CLIENT_ID` and the
     like): delete those variables, they point at the install you are replacing, and plan again;
   - `harness/azure/setup.sh all`. **Every new e-mail receiver must enter Azure's one-time
     confirmation code within 30 minutes** (the e-mail "you were added to an action group") or it
     gets no alerts;
   - in the harness repo's setup: `harness/azure/setup.sh core-reader` with `ESTATE_REPO` =
     OWNER/HARNESS (environment `harness-estate`, the read-only identity). A Global Administrator then
     runs the printed `az role assignment create ... --scope /providers/Microsoft.aadiam` (after
     elevating access, and removes the elevation after); until then EST-08's Entra half is
     NOT_CONFIGURED. Optional: `harness/azure/setup.sh estate-vpn`;
   - `harness/azure/setup.sh status` (every step installed, the four dashboard links) and
     `harness/azure/setup.sh access check` (the temporary rights to remove).
   Put the new workspace's resource id in the harness repo's `.harness/estate.yml`
   `log_exports.workspace`.
4. **Remove the old install** once the new one reports rows. 3.4.0's `teardown` does not select it
   (its resources carry no `harness-part`). Delete by hand: the subscription Activity Log diagnostic
   setting and the Entra diagnostic setting that send to the old workspace (the new `estate-logs`
   made its own; an old setting left in place keeps sending to a workspace about to go), then the old
   resource group (`az group delete -n <old group>`; its identity, federated credentials, rules and
   role assignments in the group go with it; a role assignment at subscription scope, such as the
   escalation's, stays: `az role assignment list --assignee <old principal id> --all`). Deleting the
   group pages W-4 once.
5. **Run the estate jobs once,** in this order: Actions, "estate-watch", Run workflow, **twice**;
   then "estate-github"; then "estate-azure". The first estate watch run has no state: it ends ERROR
   `state_reset` (red, by design, one post), and every KEV match on an estate component pages once
   (with the FortiOS version unknown: every FortiOS KEV entry). The second run is green once a channel
   exists (Azure set up in step 3, or the Teams secret): the state is saved only after a delivery.
   estate-github counts only successful watch runs: run before the second, AW-HEARTBEAT-ESTATE is FAIL
   `watch_never_succeeded` and alerts "the estate advisory watch stopped running"; run before the
   first, EST-01-ESTATE is ERROR `advisory_watch_state_missing` once.

**Each product repo**

6. **Settings, on the upgrade branch.** HX-POLICY checks the settings files in the upgrade pull
   request itself, so make these changes in it or before it:
   - `alert-routes.yml`: change any `page` in `error_route`, `pass_route`, `severity_route` or
     `workflow_route` to `teams` (compare with `harness/templates/settings/alert-routes.yml`);
   - `advisory-decisions.yml`: add `approved_by` (not the owner) and `expires` (at most 365 days
     after `date`) to every entry. The first watch run after the upgrade tracks open items again
     with a new due time;
   - `rollout.yml`: if the file has no `timezone_offset_hours` line, add `timezone_offset_hours: 2`
     to keep every date where it was (the default is now 0, UTC; files from the 3.2 and 3.3.0
     templates carry the line); remove `warn` modes on `GH-ACCESS`, `EST-06` and `EST-07`; give
     PR-01 the window (`PR-01: { mode: block-new, backlog_blocks_from: 2027-01-16, ... }`; with
     `block` a project outside the solution blocks at once); set PR-07's `backlog_blocks_from` and
     the Checkov baseline's `expires` to `2027-01-16` (HX-POLICY blocks every pull request from a
     baseline's expiry date, so the Checkov date must not be earlier than PR-07's); every
     `backlog_blocks_from` and every baseline `expires` must be at most 90 days ahead; `block-new` on
     PR-01 and PR-07 needs `backlog_blocks_from`;
   - `suppressions.yml`: raise the `severity` of any PR-01, PR-01-MED or EST-07 entry that is lower
     than its advisory's or alert's own (the lifetime cap of the higher severity then applies); add
     an EST-07 entry for each alert someone dismissed in the last 30 days that you accept
     (`finding`: the GHSA id, `code-scanning:<alert number>` or `secret-scanning:<alert number>`),
     or reopen it; add a PR-06-SEC or PR-06 entry with `approved_by` for any test removal you plan;
   - `app.yml`: list projects that are deliberately not in the solution under `projects_not_built`,
     or add them to the solution; check that `infra_dir` holds every Bicep file you want scanned.
     `projects_not_built` written here does not apply to the upgrade pull request itself (it is read
     from the base commit): with PR-01 `block-new` and the date such a project only warns there; with
     `PR-01: { mode: block }` it blocks the upgrade pull request whatever it lists, so list it in a
     pull request before the upgrade or use the window;
   - `estate.yml`: turn off (or remove) `fortigate_diff` and `deployed_runtime` (they run in the
     harness repo now, step 2); with EST-04 records left, give each `reason`, `owner`, `approved_by`,
     `created` and `expires`;
   - `stack-manifest.yml`: keep your own code (`scope: repo`, the default); shared services may stay
     listed with `scope: estate` (the repo watch skips them, EST-09 checks the estate watch covers
     them) and `managed_by: vendor` on services the vendor runs; remove the FortiGate if you do not
     run it, and keep `kev_canary` on at least one component;
   - optional: `updates.yml` and `.github/dependabot.yml` keep their `app_version_updates: off` and
     `open-pull-requests-limit: 0` until you change both in one pull request (the new product default
     is `weekly` and 3); `timezone: UTC` in both files is optional (WF-02 only needs them equal);
   - GH-ACCESS marker: see step 10.
7. **Replace the callers.** Delete `.github/workflows/nightly-estate.yml` and
   `.github/workflows/advisory-watch.yml`. Copy every file from `harness/templates/caller/` of v3.4.0
   (`pr-gate.yml`, `repo-nightly.yml`, `repo-watch.yml`, `full-scan.yml`, `codeql.yml`,
   `dependabot-auto-merge.yml`) and pin the v3.4.0 release commit SHA with `# v3.4.0`. A hand-written
   caller keeps granting `packages: read`. From now on Dependabot's harness bump pull request moves
   the pins; it never renames a file.
8. **CODEOWNERS.** Re-run `repo-baseline init` (or `generate`) in the product repo, or add the lines
   by hand, to get the rows for `*.sln`, `*.slnx` and the security test projects, and so that the
   whole settings folder (`/.harness/`) has a real owner: a hand-edited CODEOWNERS that owns only the
   five exception files FAILs `codeowners.floor`. `init` also writes the local secret hook
   (`.githooks/` and the `Directory.Build.targets` import; `--no-hooks` leaves it out); in an existing
   clone each developer runs `harness/bin/install-hooks.sh` once. Commit it in the upgrade pull
   request.
9. **Apply the ruleset, then merge.** Add `gate_branches` under `[harness_variables]` in
   `.harness/baseline.toml` if the repo wants the full gate on more than the default branch. `repo-baseline
   --config .harness/baseline.toml plan --repo OWNER/REPO --resolve`, review the diff (expected: the
   tag creation ruleset, `can_admins_bypass` false on every environment with reviewers, the
   `HARNESS_GATE_BRANCHES` variable; a repo coming from 3.2.x also sees the `required_status_checks
   ['verdict'] (want ['Final verdict'])` WEAKER line, which needs `--allow-weaker`), then
   `repo-baseline --config .harness/baseline.toml plan --repo OWNER/REPO --apply --yes`. Until it is
   applied, `verify` shows `env.<name>.admin_bypass` FAIL on any environment with reviewers (GitHub's
   default is true) and, on a product repo without the creation ruleset,
   `ruleset.tag_creation.exists` FAIL. A repo whose release automation pushes `v*` tags with a token
   sets `restrict_creation = false` in `.harness/baseline.toml` first. Merge the upgrade pull request
   when "Final verdict" is green and reviewed.
10. **GH-ACCESS baseline marker.** On an upgrade the repo already has nightly runs, so the first
    nightly is not a quiet first night: without the marker it is FAIL `baseline_marker_missing`, or
    `access_drift` that names the marker line. In the upgrade pull request: review the repo's access
    by hand (Settings: collaborators, teams, deploy keys, webhooks, apps, runners), accept every
    expected admin, maintain or write entry in `accepted-access.yml`, and commit
    `baseline_recorded_at: <upgrade day>` in it. With the marker and no saved state, the first night
    compares with `accepted-access.yml` only: each high entry not listed is `state_lost` until
    accepted or removed. Without the marker, do it the day after instead.
11. **Azure for this repo.** On the new install: `harness/azure/setup.sh plan add-repo OWNER/REPO`,
    then `harness/azure/setup.sh add-repo OWNER/REPO` (federated credential, environment, variables,
    then `github-alerts` so the missed-run rules list the repo; pages W-4 once). The repo in
    `GITHUB_REPO` was done by step 3. Delete the repo's variables that still hold the old install's
    values first, as in step 3.
12. **Drill and live tests (optional, on the test app only).** `harness/validate/live/drills.sh --repo
    OWNER/TEST-APP --execute --confirm-once` prints the whole plan and asks once at the keyboard (exit
    4 with no terminal). D19 is new. Read [docs/TESTING.md](docs/TESTING.md).
13. **What to expect afterwards** (tell the owners first):
    - **GH-GATEPROOF is FAIL for up to two nights** if a pull request merged in the two days before
      the first 3.4.0 nightly ran a gate from a caller older than 3.3.0 (outer job `verdict`, not
      `Final verdict`): `final_verdict_not_from_gate` names each one. It clears by itself once the
      window holds only "Final verdict" runs, or re-run the nightly after two days. It is a real FAIL
      that blocks; do not suppress it;
    - the first nightly can also show EST-07 `alert_dismissed_without_suppression`, and the first
      pull requests a PR-01 `project_outside_solution` warning, as in step 6;
    - the first repo watch run sends each open estate item once as Resolved (the estate watch tracks
      it now) and reads each feed's long history once (the manifest hash includes the run's scope);
    - the missed-run rules and the dashboards count only rows with the new workflow keys; until the
      first `repo-nightly` and `repo-watch` runs, a repo can show as late once;
    - a pull request into a branch outside `HARNESS_GATE_BRANCHES` shows "Draft verdict" only;
    - a pull request that changes `app.yml` scope keys, the dated baselines or the `rollout.yml`
      offset shows a warning, and the change applies from the next pull request.
14. **Rollback (GitHub side).** Re-apply the 3.3.0 baseline with the 3.3.0 tool and revert the
    upgrade pull request. The old Azure install keeps working until step 4 deletes it: roll back
    before that step.

### Other changes

- **Fourth review of 3.4.0 (setup on a new machine, quiet reruns, release notes).**
  - `setup.sh` installs the az extensions it needs (`scheduled-query`, `monitor-control-service`)
    without asking (`AZURE_EXTENSION_USE_DYNAMIC_INSTALL=yes_without_prompt`). Before, a first install
    on a machine without them waited for an answer to a question it never showed, in step
    github-alerts. `doctor` lists both extensions. When az prints anything but JSON where setup reads
    the deployed rules, setup names the extension and `--overwrite-drift` instead of stopping with a
    Python traceback.
  - The harness repo's own repo watch runs once a day. Setup now gives it the 30-hour limit by
    itself (`ESTATE_REPO`, or `GITHUB_REPO` when it holds `harness/VERSION`). `repo-watch-missed` no
    longer fires every day on a default install, and the second `github-alerts` run is gone from the
    guide. `DAILY_WATCH_REPOS` is now for other repos only.
  - A rerun of `estate-logs` (or of `all`) writes the Activity Log export only when it differs:
    missing, sending to another workspace, or with a category off. Before, every rerun wrote the
    export again, and W-4c paged at call level each time. The plan says whether the export is
    written and that W-4c then pages.
  - The GitHub release notes now hold the version's lead, its "Breaking changes" and its "Upgrading
    from" from the CHANGELOG at the tag (`releasecheck notes`). A product repo's Dependabot bump pull
    request shows these notes.
  - This repo's `.harness/baseline.toml` now holds the environment `harness-estate` (main only), so
    `repo-baseline plan --apply` creates both harness environments before the first scheduled run.
    The guide's estate-jobs step runs the estate watch twice before estate-github (upgrade step 5),
    and it checks the branch limit before any secret is set.
  - Docs: Dependabot needs access to a private harness repo, or no bump pull request arrives
    (README "Private harness repo", the hand-over checklist, TO-CONFIGURE). The upgrade card runs
    `install-hooks.sh` again. The prep card says the harness repo's scheduled jobs are red until a
    channel exists. The guide's "Read more" labels drop SETUP-GUIDE's numbers for every part.

- **The GitHub dashboards deploy whatever their size.** Azure refuses a string over 131072
  characters made by a template function, and Harness health is longer. `setup.sh` now fills in the
  dashboard JSON (`harness/azure/lib/dashboard_definition.py`: tenant, subscription, workspace, the
  links between the dashboards, `DAILY_WATCH_REPOS`, `ESTATE_REPO`) and `github/dashboards.bicep`
  takes the three definitions as parameters (`actionNeededJson`, `healthJson`, `prsActionsJson`;
  `workspaceName`, `dailyWatchRepos`, `estateRepo` and `azureEntraDashboardName` are gone from it).
  Azure and Entra stays in its template, and a test keeps it under the limit.
- **Setup refusals come before anything is created.** A wrong GitHub environment, a repo variable
  that holds another value, a Teams setting without a webhook or an escalation without its outputs is
  a REFUSED line in the plan; a refused dry run exits 3. The escalation is deployed in one pass (core
  runs before notify); with `ESCALATION=yes` it is never deployed off.
- **`add-repo`** no longer redeploys the results template: it adds the credential, environment and
  variables, then reruns `github-alerts` so the missed-run rules list the repo.
- **`estate-alerts` and `estate-dashboard` install once.** Run by name once installed they are
  refused; `estate-alerts --rule NAME` adds or resets single rules, `estate-dashboard --replace`
  overwrites. Inside `all` an installed kit is kept. New parameters `onlyRules` and
  `activityExportName`.
- **`Microsoft.Dashboard` is registered only when it is not registered yet,** and `github-alerts`
  takes its W-4 decision from `ACTIVITY_LOG_IN_WORKSPACE` (recorded by `estate-logs`), so the GitHub
  part needs no subscription read.
- **New settings** (all in `setup-questions.json` and `setup.env.example`): `ESTATE_PARTS`,
  `ESTATE_REPO`, `ESTATE_ENVIRONMENT`, `ESTATE_READER_IDENTITY_NAME`, `VPN_LOG_SOURCE`,
  `VPN_ENTRA_APP`, `VPN_ALLOWED_COUNTRIES` (country names), `VPN_ADMIN_USERS`, `VPN_WORK_HOURS`,
  `VPN_UTC_OFFSET`, `VPN_OPTIONAL_RULES`, `VPN_FORWARDER_MACHINE`, `USES_FORTIGATE`,
  `FORTIOS_VERSION`, `FORTIGATE_OWNER`, `FORTIGATE_BACKUP_STORAGE_ACCOUNT`,
  `FORTIGATE_BACKUP_CONTAINER`, `FORTIGATE_BACKUP_PREFIX`; recorded by setup:
  `ACTIVITY_LOG_IN_WORKSPACE`, `VPN_FORWARDER_ASSOCIATED`. Repo variable `HARNESS_GATE_BRANCHES`;
  environment `harness-estate` with `AZURE_ESTATE_CLIENT_ID`.
- **Live tests per part.** `harness/validate/live/azure.sh` reads the rule lists from
  `setup-questions.json` and the deployment parameters, checks drift against
  `harness-github-alerts-drift`, W-4c as an Activity Log alert, and new A8 (every harness resource
  carries `harness-part`, deployments `harness-<step>`, the four dashboards) and an EST-08 section; A1
  knows `repo-nightly`, `repo-watch` and the estate jobs of `ESTATE_REPO`; new flags
  `--expect-estate` and `--estate-repo`; A9 is a split drill. `rules_kql.py` reads every rule from
  its part's template (`--print` shows them all) and plants the estate jobs rule, W-4 (a Tags API
  write never pages) and page-not-acknowledged. `panel_queries.py` runs the Resource Graph panels too
  and puts the workspace resource id into `$workspace`. `vpn_kql.py` runs planted sign-ins through
  every VPN rule. New plants P-U1 (upgrade never writes the Azure and Entra part) and P-T1 (teardown
  github keeps it), and the estate plants in the watch and notify suites.
- **Docs.** `docs/SETUP-GUIDE.md` part 2 is the named steps with three ways to run them (the commands,
  the local guide, the skill); part 3 covers the four dashboards. New `docs/DECISIONS-3.4.md` records
  every 3.4.0 decision. The harness README has response cards `log-export-missing` (EST-08) and
  `manifest-gap` (EST-09), the estate jobs in "What runs when" and the estate checks in the lock
  table. `alert-routes.yml` has W-4c as the Activity Log alert (wake-up), W-4b and the old silent
  rule on request (`W-4c-silent`), and V-0 to V-6b. CODEOWNERS covers `/harness/azure/notify/`,
  `/harness/setup-guide/`, `/.claude/` and `/team-azure-alerts/`.
- **The advisory watch's manifest hash holds the run's `--scope`:** a watch whose scope changes reads
  the long history once. A stack manifest component may leave out `version` (read as unknown,
  matches every advisory naming the product). Skipped components are named in one line of the job
  summary.
- **The `checks.yml` workflow sections** carry `file`, `scope`, `reusable` and `azure_read`; a check id
  may appear in one workflow only.
- **The pre-commit hook** reads `gitleaks version` first and warns loudly (STAGED CHANGES WERE NOT
  CHECKED FOR SECRETS, with the version and path) for a broken binary, a version below 8.19, a git
  command it cannot drive, or a non-finding exit.

From the 3.3.0 review fixes (planned as 3.3.1):

- Public content has no location hints: example phone country code is `1`, the example Azure region is `eastus`, the shipped `rollout.yml` template uses UTC (`timezone_offset_hours: 0`, also the default when the key is missing), and dates in docs say local time.
- PR-06 reports `unit_test_project_removed` (and PR-06-SEC `security_test_removed`) when a test project is removed, instead of `no_unit_tests_found` with a `require_unit_tests` detail.
- **Scanner images come from a ghcr.io copy, so Docker Hub rate limits no longer turn the gate red.**
  Every Docker Hub scanner image the harness pins (gitleaks, semgrep, checkov, actionlint, syft) is
  copied by digest to the harness repo's package space (`ghcr.io/<owner>/<repo>/scanners/<tool>:<tag>`)
  by the new workflow `mirror-scanners.yml` (on `main` when `harness/images` changes, weekly on
  Mondays, and by hand). The copy has the same digest as the pin, and the workflow fails otherwise.
  The first run failed on an empty skopeo auth file; the auth file is now seeded with `{}`.
- Each harness job pulls only the scanner images it runs, from that copy, with three tries. If the
  copy is missing or refused, it pulls the Docker Hub reference with the same digest (never a tag)
  and logs a warning that says which source it used.
- The release build stops when a pinned scanner image has no ghcr.io copy with the pinned digest
  ("Scanner mirror" step). Syft for the release SBOM is pulled from the copy too. `azure-cli`
  (mcr.microsoft.com) is not copied: Microsoft's registry has no such limit. A new job that runs
  `setup-job.sh` must be added to `versions.JOB_IMAGES`. Owner check: the five `scanners/<tool>` packages are public while the harness repo is public; when it goes private, give each product repo Actions access ([TO-CONFIGURE.md](docs/TO-CONFIGURE.md)).
- **Docs match the code.** A review of the docs against the code fixed the app version update
  default (weekly), the alert rule counts and cost table, the PR-06 and PR-06-SEC test attribute
  wording, the "fake Final verdict" wording in the repo-baseline README, the stale release examples
  (now v3.4.0), the TESTING release checklist (R0 with `--suite-summary`, R7), and the file tables.
  A `CLAUDE.md` at the repo root now describes the layout, the tests, the release flow and the house
  rules for anyone (or any assistant) working in this repo.
- **Dashboards.** The "Open alerts" and "Harness alerts" tables no longer link a Source column the
  query does not return; a test checks that every linked column and its link column are in the
  query's output, and `panel_queries.py` checks it against a live workspace (status LINKS). Azure
  portal links carry the tenant and the chosen subscription (alerts list, activity log, Entra audit
  log, alert and rule resources); no "VERIFY link" markers are left. "Collectors failing" counts a repo
  that sent check rows but no marker (or one older than 26 hours) for a collector, not only a marker
  that says failed. Matches by severity, matches by component and minutes by gate mode link to the
  newest advisory or run per row. A hand-imported dashboard keeps the tenant placeholder: use the
  Bicep deploy for working links. The table heights and the new link shapes still need the owner's
  click test on a fresh install (TO-TEST 26).
- **Setup.** A failed Azure call is retried once after 30 seconds (the transient "Not Found" on a
  re-run), and the missed-run rules count `collector-missed` among the hourly rules in the cost line.
- **EST-07** names the parent package that holds a failed security update back, from the alert's lock
  file (yarn.lock v1 and berry, package-lock.json v2 and v3), and puts "upgrade first: <parent> (holds
  N)" in the summary.
- **Product templates.** `app_version_updates` is `weekly` by default (up to 3 open version update pull
  requests per app ecosystem), and a missing key means weekly. The harness repo keeps its own `off`.
  `dependabot.yml` and `updates.yml` use `timezone: UTC` (harness repo and templates). The stack
  manifest template has the FortiGate component commented out, so a repo that copies it does not get
  KEV pages for a product it may not run, and it says `kev_canary` is required on at least one
  component. The `rollout.yml` templates move PR-01 to `block-new` and the PR-01, PR-07 and Checkov
  dates to 16 Jan 2027.
- **repo-baseline.** `tag_ruleset.restrict_creation` and `admin_bypass` default to true for product
  repos (`admin_bypass` follows `restrict_creation` when not set). The Team-plan reviewer reason says
  the control in plain words instead of "PLAN D-2".
- **Fix hints** for `project_outside_solution`, `nuget_audit_no_vulnerability_source`,
  `bicep_outside_infra_dir`, `security_test_removed`, `unit_test_project_removed`, `wf-settings-dir`,
  `alert_dismissed_without_suppression`, `final_verdict_not_from_gate`, `main_commit_without_gate_run`,
  `approved_change_invalid` and `tfm_unresolved`. New reasons are listed in
  [docs/CHECKS.md](docs/CHECKS.md).
- **Live tests.** `drills.sh --confirm-once` (one yes for the whole plan); D19 posts a fake "Final
  verdict" from a workflow on another branch, on a skip ci head and after the red gate run was
  deleted, and (c) earned against a drill base branch whose `pr-gate.yml` is a fake, then retargeted
  to main; it records whether GitHub lets the pull request merge. `azure.sh` A1 checks every repo in
  the deployed missed-run rules' expected list against its own limit (nightly 26 hours, advisory
  watch 10 hours, 30 for a daily-watch repo); A2 needs the newest collector marker per repo and
  source to be PASS; A3 checks every alert rule in both Bicep files, the escalation rule and its
  Logic App receiver, and that every action group has a receiver. `--workspace` takes the workspace
  name, not its id.
- **First Checkov or WF-02 baseline.** With no baseline (or an empty one) on the base commit, a pull
  request that changes only the baseline files (the `.json` files `baselines.checkov`, `.semgrep` and
  `.workflows` name inside the settings folder) and the `baselines:` key of `rollout.yml` is judged
  against its own baseline, so it is green with a warning; any other file in it keeps the base-commit
  rule. The policy job notes which baseline the run used. Owner default; see README section 5.
- **T2.** A plant that is found but warns inside a dated window (`ROW-WARN`) prints WARNED, counted
  apart from BLOCKED; a twin scenario with PR-01's date in the past expects the block. New plants for
  the final review fixes (`y-settings-dir-symlink`, `y-checkov-first-baseline-ok` and the group Y rows
  of the states suite).
- **Tests and docs.** A repo-wide test fails on any em or en dash in a tracked file. Alert rule list,
  setup, testing and trust-boundary text updated; location hints removed from the alert README and
  the build notes.
- **Removed.** The reason `kev_no_matches`, which could never be produced ("no KEV match at all" is
  always `kev_canary_missing` or `kev_canary_not_matched`). The pre-3.2.0 single-resource adoption in
  `setup.sh`.
- **Not changed, known.** G9 (NuGet with a local-folder-only source) is a static guard that fails
  closed; the PR-07-BASICAUTH finding on a stray Bicep file fails at once, outside the 30-day window.
  The record steps that run after the app's own code still trust that code (`HARNESS_BASE_REF` comes
  from the event, not `$GITHUB_ENV`). A PR-06-SEC or PR-06 removal entry is read from the same pull
  request that removes the test, and `approved_by` is text: the code owner review of
  `suppressions.yml` is the control. The base commit comes from the event payload (`base.sha`) and is
  not checked against the merge commit's first parent, so a re-run or a `ready_for_review` run can
  read scope from an older main. GH-GATEPROOF reads the issue events of each merged pull request with
  the nightly's job token (`pull-requests: read`, which GitHub documents for that endpoint; the D19c
  sitting confirms it live). Two pull
  requests on the same head commit, one into main (its real gate run red) and one into another
  branch whose `pr-gate.yml` is a fake (a green run newer than the real one), are not told apart once
  the second is closed before the nightly: the newer fake run decides and GH-GATEPROOF is PASS. The
  real run does not have to be deleted; ordering the two pull requests is enough. While the second
  pull request is still open, the result is FAIL. Planned for 3.4.1: count only runs whose head
  branch is the merged pull request's own, and list the other pull requests from that head
  (TODO.md row 41). GH-GATEPROOF does not page: add it to `page_allowed_checks` in
  `alert-routes.yml` and set `page_on_fail: true` in `checks.yml` if you want that.
- **Unattended drills on a marked test repo.** `drills.sh --execute --approve-for OWNER/REPO` approves
  the printed confirm-once plan without a terminal (the flag implies `--confirm-once`), only when the
  value equals `--repo`, the repo's default branch has `.harness/drill-target.yml` with
  `disposable_test_repo: true` and `repo: OWNER/REPO`, and it is not the harness repo or a copy of
  it; otherwise it refuses and runs nothing. Only the steps that plan names run: any other change
  step is refused (held and logged), never answered yes. The approval is logged at the start and in
  the summary. Manual steps are never approved: without a terminal they are held, with a terminal a
  person is asked. The terminal question is still the default.
- **Drill clean-up acts on this run only.** `drills.sh` keeps the branches and pull requests it made
  in fresh per-run files (no longer `$LOG.branches` and `$LOG.prs`, which a reused `LOG` path could
  fill with an earlier run's names), deletes only `drill/*-<stamp>` branches of this run, and refuses
  to delete the repo's default branch.

- **Advisory watch matches on what the feed names.** A match is made on the affected product,
  package, CPE, repo or channel the feed names, never on free text when the feed names one.
  CVE-2026-146567 (SSSD on Azure Linux) no longer matches component entra-id because its title says
  "Entra ID". Keyword matches remain only for an advisory that names nothing affected (a Fortinet
  item without CSAF products, a dotnet issue without a channel label). A KEV "Multiple Products"
  entry from another vendor that mentions FortiOS no longer makes a low keyword match.
- **Stack manifest key `managed_by: vendor`** for services the vendor runs and patches (Entra ID,
  the App Service platform, Azure SQL, Key Vault in the template). Their advisories are listed as
  informational (severity info, summary route): no due date, never overdue, no Teams post, no
  finding-opened alert. A KEV advisory still pages, and an MSRC advisory with "Customer Action
  Required: Yes" is still a tracked finding. A vendor-reported "exploited" that is not in KEV stays
  informational. An MSRC document where no vulnerability carries the "Customer Action Required"
  note is a feed ERROR, so a renamed note cannot turn every vendor match informational.
- **Stack manifest key `scope: estate`** for shared cloud and network components. 3.4.0: each
  advisory on one is tracked once, by the estate watch in the harness repo (`--scope estate`); the
  repo watches skip them (`--scope repo`). EST-09 checks that every estate component a product repo
  lists is in the harness repo's manifest.
- **Items a repo no longer tracks are closed.** An open item whose component was removed from the
  manifest, is now vendor-managed with no customer action, or is outside the run's scope (an estate
  component in a repo watch) is sent once as Resolved with its existing due and the reason, then
  dropped; the estate watch opens an estate item again under its own check id.
- **The harness repo has its own `.harness/stack-manifest.yml`** (the example, with the FortiGate
  kept as `managed_by: team`, `scope: estate`, and the other keys set).
  `harness/github/advisory-watch/stack-manifest.yml` stays the full example and the tests' stack.
  The stack manifest template marks entra-id, app-service, azure-sql and key-vault
  `managed_by: vendor`, and every cloud and network component `scope: estate`.
- **Azure alerts: W-4b and W-4c in a quiet tenant.** The 48-hour W-4b (no Entra AuditLogs) and W-4c
  (no Activity Log) fire in a tenant or subscription that is quiet for more than 2 days, with the
  export intact (Azure clips every log alert query to 2 days). 3.4.0 replaces them: EST-08 checks the
  diagnostic settings themselves and the new W-4c Activity Log alert pages on a change to the
  export; the two silent rules are deployed only on request. Live check A7 runs planted rows through
  them, clipped to the 2 days the live rule sees.
- **Version tests follow the pins.** `harness/tests/test_versions.py` read semgrep 1.188.0, gitleaks
  8.30.1 and .NET SDK 10.0.406 as fixed values, so a Dependabot scanner bump failed the self-test. The
  tests now read the pinned versions from the Dockerfiles and `global.json` and build the newer
  releases from them.
- **Semgrep 1.189.0 scans raw string literals.** A SQL injection in a `$$` raw interpolated string
  is now found (PR-02-HX FAIL `new_findings`, blocks) where 1.188.0 reported the file not scanned
  (ERROR `semgrep_file_not_scanned`). The plants `sqli-in-raw-dollar-string` and
  `sqli-in-unparsed-span` accept either outcome, as long as PR-02-HX does not pass and the pull
  request is blocked.
- **T2 plants no longer depend on the run date or hour.** `y-checkov-first-baseline-ok` and
  `a2-offset-moved`: the base commit's settings dates move with the pull request's, and the offset
  plant is judged by the verdict's own clock.

- **3.4.0 review fixes.**
  - The estate jobs read their tokens under the names `tokens.pick` asks for:
    `ESTATE_GITHUB_TOKEN` (GH-ORG, EST-09) and `ESTATE_DEPLOYMENTS_TOKEN` (EST-05), both secrets of
    the job's environment. A test drives the workflow's env names through `tokens.pick`.
  - V-6b (FortiGate admin login from abroad) reads the address from `remip`, else `srcip`, else the
    address in `ui=` (`ui="https(203.0.113.9)"`): FortiOS admin login lines have no `remip`, so V-6b
    never fired on a real FortiGate. The live check runs a raw admin login line through the parser.
  - `estate-jobs-missed` watches the estate jobs of `ESTATE_REPO` (see the round 2 fixes below: it is
    asked, never taken from `GITHUB_REPO`).
  - A "Branch verdict" run (pull request into a `HARNESS_GATE_BRANCHES` branch) shows as OTHER BASE
    on the dashboards, never as MISSING or a pass, and is left out of "Blocked runs". GH-GATEPROOF
    looks past up to 4 newer Branch verdict runs for the Final verdict.
  - `paging_levels.py --check` refuses a wake-up item no Azure rule follows (a typo) and a missing
    default item, instead of letting the rule notify. The tests pin the defaults of the shipped
    template only, so a team changes a level by pull request.
  - Drift covers the action groups of `notify` (Azure's e-mail confirmation status is ignored). A
    deployed step whose drift record is missing is refused until `--overwrite-drift`.
  - Teardown keeps the workspace and action groups while an Activity Log or Entra export still sends
    to them, and keeps the data collection rule while escalation is on.
  - `setup.sh estate-alerts --rule web-tests` redeploys the W-5 web tests at a new paging level.
  - `setup.sh doctor` shows `HARNESS_GATE_BRANCHES`, secret scanning push protection and the
    pre-commit hook (informational).
  - Fix hints, check texts and the guide name the current step commands (`core-reader`,
    `estate-logs`); a test checks every `setup.sh <step>` in the docs and configs.
  - `setup-job.sh` checks image and environment lines with here-strings, not pipes: under pipefail
    an early `grep -q` match could make a bad line pass (shellcheck SC2337).

- **Release suite T2: the gate plants run the Gate mode job as GitHub does.** `wfrun.py` gains the
  base branch, the default branch, repo variables (`--base-ref`, `--default-branch`, `--var KEY=value`)
  and `startsWith`; `gate.py` runs the mode job before any job that needs it. New plants prove that a
  missing or failed mode result fails closed on a pull request into main, a base outside
  `HARNESS_GATE_BRANCHES` gets the light check ("Draft verdict", never a pass), a listed base gets the
  full gate ("Branch verdict"), and the default branch always gets the full gate. The baseline plant's
  applied state sets `HARNESS_GATE_BRANCHES`.

- **3.4.0 second review fixes.**
  - **First install wiring.** `ESTATE_REPO` (the harness repo, which runs the estate jobs) is asked by
    `github-alerts` (and by `core-reader` run alone), offered from the repo of this clone, and never
    taken from `GITHUB_REPO`: empty means no `estate-jobs-missed` rule, and `core-reader` refuses. A
    product repo typed as `GITHUB_REPO` no longer gets the estate rule (three alerts that stayed open)
    or the subscription-wide read identity. `GITHUB_REPO`'s question says to connect the harness repo
    first and each product repo with `add-repo`. The guide gains the steps "Connect your product
    repos" and "Estate jobs in the harness repo" (`.harness/estate.yml` `repos:`,
    `ESTATE_GITHUB_TOKEN` on environment `harness-main`, `ESTATE_DEPLOYMENTS_TOKEN` on
    `harness-estate`, the heartbeat secrets, a first run).
  - GH-GATEPROOF judges the newest run whose outer job is "Final verdict": a newer light run
    ("Draft verdict") of another pull request on the same head no longer gives a false FAIL.
  - A light run's pull request comment, notice and report say "Light check" and name
    `HARNESS_GATE_BRANCHES`, never "mark ready for review"; skipped checks read "Not run: light".
  - Drift messages follow the strict rule: a missing drift record says how to check ("Harness
    resources: last change") before one `--overwrite-drift`; a failed record write says the next plan
    is refused; an action group's drift names the `setup.env` receivers; on `all` or `upgrade` the plan
    says `--overwrite-drift` covers every step of the run. Every Azure step card's "If it fails" names
    DRIFT and the flag.
  - V-6b keeps a FortiGate admin login from a public address with no known country (shown as
    `unknown`); a private address is not paged.
  - A rejected `ESTATE_GITHUB_TOKEN` or `ESTATE_DEPLOYMENTS_TOKEN` is set again on its environment
    (`gh secret set NAME --env ...`) with its own permissions, never as a repo secret.
  - Teardown decides from what exists in Azure, not from the answers in `setup.env`: an export that
    sends to the workspace and stays keeps the workspace and the group; an export listing that fails
    keeps them too, with the commands to check and delete by hand; the data collection rule stays
    whenever the escalation Logic App stays. A resource name with a space is deleted as one id.
  - W-4c fires once per change (`status` equals `Succeeded`). `estate-alerts --rule web-tests` is
    refused when the parameters file has no `appInsightsId` or URLs (it deployed nothing before). The
    plan masks a number to its last two digits. A nested `level:` in `alert-routes.yml` no longer
    overrides the entry's level. `team-rule.example.bicep` takes `level` call, text or notify.
  - Docs: "rerun the rule's step" for a starter rule is `estate-alerts --rule NAME`; the Azure paging
    levels come from the harness clone's `alert-routes.yml`.
  - Setup and usage guide: the upgrade, add-repo and teardown cards say why, what first, success and
    what to do when they fail; the teardown boxes run as pasted (`teardown TARGET`); the contents
    filter finds the setup guide's sections too; on a phone the contents open at the top; no id is
    used twice; "Read more" links to Setup guide part 1 leave its numbers out (they follow another
    order than the GitHub steps); the page warns when no SMS number is set, or when neither e-mail
    nor Teams is; it stops asking for `setup-progress.js` after about 10 minutes without Claude and
    starts again on focus. The skill runs `repo-baseline init` with an answers file (or leaves it to
    the person's terminal) and asks which repo is the harness repo.

- **3.4.0 third review fixes.**
  - Teardown stops when an export this install created cannot be deleted: nothing else is deleted
    (the workspace and the group stay, so the export never points at a deleted workspace), the run
    prints the delete command to run by hand and ends with exit 3.
  - When the exports cannot be read and nothing else keeps the workspace and the group, teardown ends
    "not complete, the workspace and the group were kept" with exit 3, not "done". The by-hand
    `az group delete` line is printed only for `teardown all` with nothing else left in the group;
    otherwise the plan says to run the teardown again as someone who can read the exports. The
    teardown card and the setup guide name the read rights: Reader on the subscription and Security
    Administrator in Entra.
  - A teardown that keeps the core resources (held for the Azure and Entra part, or for an export)
    keeps the core and notify deployment records too, so `status` still shows them installed. The plan
    names every export that sends to the workspace, and an export whose name has a space is read whole.
  - `github-alerts` (and `upgrade`) refuse when `alert-<stem>-estate-jobs-missed` exists but
    `ESTATE_REPO` is empty: set `ESTATE_REPO` to the harness repo, or run with `--remove-stale-rules`
    to delete the rule. `status` and `upgrade` say when the estate reader identity exists but
    `ESTATE_REPO` is empty.
  - `ESTATE_REPO` is described the same everywhere: empty means no `estate-jobs-missed` rule and
    `core-reader` refuses; never a product repo.
  - V-6b treats an address with no country that is special-use (0.0.0.0/8, loopback, link-local,
    100.64.0.0/10, IPv6 loopback, link-local and unique local) as internal, like a private address.
  - Guide: "Read more" labels to Setup guide part 2 leave the number out too, and the journey's links
    name the section instead of a number.
  - The harness repo's self-test job may run 20 minutes (was 10): the suite had grown past 9 minutes
    and a slower runner cancelled it.

## 3.3.0 (16 Dec 2026)

**One release: solid, readable, watched, and reviewed end to end.** 3.3.0 holds what was planned as
3.3 (plain names, the pull request comment, leftovers removed) and as 3.3.1 (three dashboards, the
nightly collectors, the GitHub 2FA and access drift check), plus the fixes from a full review of the
whole harness (1 blocker, 16 important, 37 minor, 8 doc findings). There are no compatibility
shims: old names, keys and shapes are refused with a message that says what to write instead.
Upgrade every part together, in one window: see "Upgrading from 3.2.x" at the end of this entry.

### What is new

- **"Final verdict" and "Draft verdict".** The required check (the caller's `verdict` job) shows
  as **Final verdict** on a full run. On a draft the same job shows as **Draft verdict**, green or
  red on the quick checks only, and the required check is not reported at all: the merge box shows
  "Final verdict" as expected and waiting, never as passed or failed. This replaces the 3.2.1
  behaviour where the required `verdict` check stayed red on a draft. Job ids, outputs, Azure row
  keys and `check_id` values stay `verdict`. WF-01 reserves both names and refuses any name
  expression that could render as either.
- **Plain names.** `checks.yml` gives every check a `title`, `protects`, `tool`, `group` and
  `internal` flag. Workflows, runs (`run-name`) and jobs have plain names, for example "Security
  gate: PR #12 (full checks)". The check tables in the README, SETUP-GUIDE and the new
  [docs/CHECKS.md](docs/CHECKS.md) are generated from `checks.yml`
  (`python -m harnesslib.checktable`). The example security tests drop the T01 to T04 prefixes.
  The harness repo's own workflows and the shared ones say so in their names (for example
  "Security gate: harness repo (pull requests and main)" and "Security gate (shared, called by
  product repos)"); the product caller templates keep their names, except the full scan caller,
  now "Full security scan (run by hand)". Files, job ids and check names are unchanged. The
  harness README has a Workflows table.
- **Pull request comment.** "PASSED WITH n WARNINGS: nothing blocks yet" with the warnings table
  open, one annotation per warned check and the `harness: warnings` label. One grouped table
  (Check, Protects against, Mode, Result). Plain fix text. Run history inside the one comment:
  the latest run in full, each earlier run collapsed with what was new and fixed since the run
  before; an older or cancelled run never overwrites a newer one. Every finding field is escaped,
  and links are built only from validated GHSA and CVE ids.
- **Three dashboards and the nightly collectors.** "Action needed", "Harness health" and "Pull
  requests and Actions", generated by one script and deployed by `setup.sh`. Three new nightly
  jobs read Dependabot pull requests, workflow runs and each gate run's archive, and send
  `security_pr`, `workflow_run`, `pr_run` and `pr_check` rows. No collector job runs repo code,
  each has least privilege, and no alert rule can be kept quiet by a collector row.
- **GH-ACCESS, the access drift check (nightly).** Collaborators, outside collaborators, pending
  invitations, teams, deploy keys, webhooks (host only), organisation apps and self-hosted
  runners. Access added after the first run is a finding: high (admin, maintain, write, a write
  key, a webhook, an app, a runner) blocks, the rest warns, every night until removed or accepted
  in `accepted-access.yml` (owner, approver, expiry). The first night records a baseline; commit
  the `baseline_recorded_at` line it gives before the second night, which is FAIL
  `baseline_marker_missing` without it (on an upgrade, commit it in the upgrade pull request: see
  3.3.1). repo-baseline verify adds `access.two_factor_required`
  (NOT_CONFIGURED on a personal account, never PASS).
- **BASELINE, a quiet first-run state.** GH-ACCESS's first run and a feed the advisory watch has
  never read record a baseline: status BASELINE, verdict exit code 5, no Teams post, no alert
  opened or resolved, shown in blue as "baseline recorded". It is never PASS and never hides a FAIL
  or an ERROR (order BLOCK, DRAFT, ERROR, BASELINE, PASS). Any other check claiming it blocks.
- **ERROR instead of INFRA, everywhere.** "Could not run" is stored, shown, routed and queried as
  `ERROR`, shown as "ERROR: could not run, not a pass". Alert payload contract 2.0, Azure results
  schema level 3.
- **Release flow with SBOM and attestation.** `release.yml` runs in two steps by hand on `main`,
  each approved in the `harness-release` environment. `build` checks that the main commit was
  merged through a pull request whose "Final verdict" passed, that VERSION and this file match,
  and that neither the tag nor the image tag exists (through the API; a private repo with
  `attestation: required` stops here). It builds and pushes under a staging tag `rc-<commit>`,
  writes a CycloneDX SBOM (Syft, pinned in `harness/images/syft/`), attests the build provenance
  and the SBOM, checks them, and only then adds the version tag to the image. It prints the tag
  commands as one chain that verifies before it pushes. `publish` verifies the tag (one commit on
  that main commit, changing only the image pins to the attested digest) and creates the GitHub
  release with two assets, `harness-X.Y.Z.ref.txt` (the pinned image reference) and the SBOM; the
  `built` row reads the release asset once the build artifact has expired (90 days). The workflow
  never creates or pushes a git tag. A private repo without attestations (they need GitHub
  Enterprise there) sets `attestation: unavailable` with a reason in `harness/config/release.yml`
  (NOT_CONFIGURED, never PASS; the release notes say "Not attested"). See harness README
  "Releasing the harness" and "Verifying a harness release".
- **Tag rulesets.** repo-baseline manages two `v*` tag rulesets: one blocks update, deletion and
  force push with no bypass actor, so nobody, an admin included, can move or delete a release tag
  (`ruleset.tag.floor`); the other (`creation_name`) holds only the creation rule, and with
  `restrict_creation` and `admin_bypass` the repository admin is the only one who can create a
  release tag (this repo sets both).
- **repo-baseline floor.** A baseline below the floor is refused: "Final verdict" required from
  GitHub Actions (15368), at least one approval, code owner review, approval of the last push,
  stale approvals dismissed, force push and deletion blocked, tags protected, a read-only Actions
  token, no fork runs without approval, Dependabot and secret scanning with push protection on,
  `harness-main` deploying from the default branch only. The one escape is `single_maintainer =
  true` with a `single_maintainer_reason` (NOT_CONFIGURED rows, never PASS). `--apply` prints a
  diff against the live rulesets and refuses a weaker change or an unknown rule without
  `--allow-weaker` / `--drop-unknown-rules`. New verify rows: `ruleset.branch.floor`,
  `ruleset.branch.floor.approvals`, `repo.delete_branch_on_merge` (now managed),
  `env.harness-main.floor`, `codeowners.floor` (CODEOWNERS names a real owner for `/.github/`,
  the baseline and every settings file) and `security.code_scanning_recent`.
- **Advisory watch and KEV.** KEV joins on CVE with matches from every feed, and also matches the
  new manifest `kev_product_patterns`; EST-01 is ERROR when KEV matches nothing or misses the
  `kev_canary`. A baseline run never absorbs a KEV or paging match. A high-confidence match under
  an escalating rule (N-9) is tracked as an `advisory_item` until a decision in
  `<settings>/advisory-decisions.yml` closes it, so the overdue rule escalates it. Each open,
  unsuppressed KEV-listed Dependabot alert pages once while it stays open (EST-07, source
  `dependabot-kev`; once more after the notify state is lost). The watch saves its state only
  after every channel delivered. Fortinet CSAF is re-read when the advisory
  changes. Every redirect hop is checked against the feed allowlist, with a size cap and deadline.
- **Analyser canary and HX-SUPPRESS silencing routes.** The build compiles two canary files into
  every C# project; a project without both canary warnings makes PR-01-CA ERROR
  (`analysers_did_not_run`), naming the project. The gate forces the .NET security analysers on.
  HX-SUPPRESS names every way to silence a security analyser rule (editorconfig and globalconfig
  severities, `NoWarn`, `WarningsNotAsErrors`, rule sets, `#pragma warning disable`,
  `[SuppressMessage]`, analyser switches, `AnalysisLevel`, `generated_code = true`). Exceptions go
  through `suppressions.yml` (`check: PR-01-CA`, `finding: CAxxxx` or `CAxxxx:path`).
  Anonymous endpoints are allowed through PR-05 suppressions (`finding: Namespace.Class.Method`).
- **Azure alerts.** W-1 to W-4 cover more roles, privileged groups, federated credentials,
  publishing and key operations, and more ways to blind the alerts; W-4b and W-4c fire when
  AuditLogs or AzureActivity go silent. A pr-gate push to main whose verdict died before its
  archive still reaches Teams and Azure (`verdict_missing`, rule `main-verdict-missing`). Every
  scheduled rule overlaps its interval by 5 minutes. The missed-run rules alert per repo, so one
  repo that still sends rows no longer hides another that stopped.
- **Leftovers finished.** One alert routing file (`alert-routes.yml`, section `advisory_watch`;
  `paging-rules.yml` is gone). Rollout values outside the lock table, the 3.1.x dependabot group
  shape, `max_age_days_high` and the WF-01 mode carried to WF-02 are refused. PR-02-HX findings
  are never backlog. Dead code and compatibility shims are removed.

### Security fixes (3.3.0 review)

- **B1** Python never imports from the pull request checkout: every workflow sets
  `PYTHONSAFEPATH` and `PYTHONNOUSERSITE`, scripts start Python with `-P` or `-I`, and the verdict
  and comment jobs run outside the checkout. A root `harnesslib/` or `json.py` could replace the
  verdict.
- **I1** The draft Verdict step writes only fixed values; a helper can no longer say `pass`.
- **I2** WF-01 `wf-check-write` fails any job with `checks: write`, `statuses: write` or
  `write-all`. A job token can post a check or status named "Final verdict" that the ruleset
  counts (tested live); the floor adds code owner review of `/.github/` and last-push approval.
- **I3** A committed `harness-out/` or `harness-state/` fails the job; scanner reports go to
  `$RUNNER_TEMP`.
- **I4** All finding text in the comment and summaries is escaped.
- **I5** Advisory baselines never absorb KEV or paging matches; EST-01 counts only alerted matches.
- **I6** A release ties a reviewed main commit to the attested image it pins.
- **I7** verify compares the whole ruleset `conditions` (an excluded default branch is FAIL).
- **I8** The repo-baseline floor, with a plan diff against the live rulesets.
- **I9** The watch state is saved only after notify delivered every alert (Teams, and Azure when
  it is on), and notify records "open" per channel, so a match that did not reach a channel is sent
  again; a failed Azure login no longer skips Teams.
- **I10** Fortinet CSAF is re-read when the advisory is revised.
- **I11** KEV joins on CVE; the manifest spellings match real KEV entries; EST-01 has a canary.
- **I12** `setup.sh` never adopts, changes or deletes a diagnostic setting it did not create.
- **I13** The N-9 24-hour escalation has a rule, and advisory alerts are tracked until decided.
- **I14** W-4 watches more ways to blind the alerts; W-4b and W-4c watch for silent sources.
- **I15** Silencing or switching off the security analysers is reported (HX-SUPPRESS, canary).
- **I16** A C# file Semgrep skipped or only partly parsed is ERROR, not clean. The harness writes
  its own `.semgrepignore`, so test, build and vendor folders are scanned.
- **M1** Tier variables count only `true`. **M2** Clearing the GH-ACCESS cache no longer absorbs
  new access (`baseline_recorded_at`, FAIL `state_lost`). **M3** Collector API budgets; running out
  is ERROR, never a silent gap. **M4** `docker login` uses a throwaway config. **M5** Auto-merge is
  disarmed when anyone but Dependabot pushes. **M6** Feed redirects checked on every hop, size cap.
  **M7** Full-scan raw reports keep known fields only. **M8** `pin-image.sh` finds every marked
  line and refuses drift. **M9** Release approval environment; an existing image tag is never
  re-pushed. **M10** The required check must come from app 15368. **M11** The Teams webhook URL
  is never on a command line. **M12** Setup stops before creating a credential when
  `harness-main` has no branch limit. **M13** Open-work tiles show ERROR instead of a quiet zero.
  **M14** State tiles do not depend on the time picker. **M15** A dead verdict on main still
  reaches a channel. **M16** Pre-release versions are "not evaluated", never a miss. **M17**
  Adapters that return fewer advisories than exist are ERROR. **M18** A manifest change reads each
  feed's long history once. **M19** `ghcr-cleanup` only lists; deleting is a manual step by the
  package admin. **M20** Full-scan shows a check that did not run as ERROR or NOT_CONFIGURED, not
  zero findings. **M21** Full-scan secret grouping no longer collapses findings. **M22** The
  security owner alone owns the settings files in the CODEOWNERS block. **M23** Code scanning
  needs the real `codeql.yml`, active and recent. **M24** `init` reads a team owner's permission correctly. **M25**
  Teardown deletes only what the install made. **M26** Unattended setup never guesses where to
  deploy. **M27** No federated credential with a guessed subject. **M28** Health dashboard tiles
  show what their text says. **M29** Alert rules overlap their interval by 5 minutes. **M30**
  W-1, W-2 and W-3 cover more operations. **M31** The nightly rescan of main runs in its own job
  without secrets. **M32** Fail-open defaults closed (empty Gitleaks report, unparsed basic-auth
  site, KEV unreadable for EST-07, EST-05 without `expected_runtime`, EST-01 on zero matches).
  **M33** Anonymous endpoints need PR-05 suppressions. **M34** The comment and notify jobs check
  the run archive against the verdict job's digest.
- **A1** A first-run baseline is the quiet BASELINE state, not a Teams post on every repo.
- **D1, D2** The trust-boundary docs match the code. **D3** The repo-baseline comment on what app
  15368 excludes is corrected (a job token's check or status counts). **D4, L3** Stale "3.3.1"
  and "2FA missing" text removed (GAPS.md merged into [TODO.md](docs/TODO.md)). **D5** The
  `dependabot-kev` page source is sent. **L1, L2** Dead code and shims removed. **L4** Stale
  "3.2.1 draft mode" labels fixed. **L5** VERSION and this entry.

### Breaking changes

**Callers and the ruleset**
- Copy every caller from `harness/templates/caller/` of 3.3.0. A pin-only bump (for example from
  Dependabot) fails WF-01, which always blocks: the `verdict` job's name expression, `name:
  Security checks` and the workflow `name:` / `run-name:` lines changed.
- Callers must grant `packages: read` (the templates always did); a hand-written caller without it
  fails to start.
- A caller pinned to a harness commit that is not a release (a release candidate included) makes
  HX-VERSIONS FAIL `harness_pin_not_release`: a red nightly.
- The required check is "Final verdict". The ruleset and the callers change together; pull
  requests opened before the switch stay blocked until they merge the default branch. Dependabot
  auto-merge refuses until the ruleset requires "Final verdict".
- WF-01 refuses `checks: write`, `statuses: write` and `write-all` on any job and at the workflow's
  top level (no baseline accepts it), and any job name that could render as "Final verdict" or
  `verdict`.
- A committed `harness-out/` or `harness-state/` folder fails every harness job.
- The comment job no longer checks out the repo when the harness image is pinned.

**Settings files (`.harness/`)**
- `stack-manifest.yml` is required in a product repo. Without it HX-POLICY blocks every pull
  request, and `path stack-manifest.yml` and EST-01 report a configuration error; the example
  manifest is used only in the harness repo. Unknown component or `match` keys are a configuration
  error. A manifest with no `kev_canary` makes EST-01 ERROR `kev_canary_missing`.
- `alert-routes.yml`, `advisory-decisions.yml` and `stack-manifest.yml` are checked on every pull
  request (HX-POLICY): a 3.2.x `alert-routes.yml` blocks the upgrade pull request with the line to
  change, where before it merged green and broke notify.
- `rollout.yml`: values outside the lock table are a configuration error (CONFIG_ERROR, exit 3),
  no longer "Mode forced". WF-01 is `block` only and its mode no longer carries to WF-02.
- `alert-routes.yml`: `github.infra_route` is `github.error_route`; paging rules move into a new
  `advisory_watch` section (with `error:`, was `infra:`); `github.notify_escalation` is gone; a
  `page_when` rule without `kev: true` is refused. `paging-rules.yml` is refused. An unknown route
  word or a bad `retry.max_attempts` is a configuration error (exit 3).
- `estate.yml`: `github_alerts.max_age_days_high` is refused (use `deadlines`). With EST-05 on,
  every app needs `expected_runtime`. EST-04 (off by default) is ERROR `watched_section_missing`
  when a watched section is missing, and multi-VDOM backups are ERROR until they are read.
- `.github/dependabot.yml`: the 3.1.x three-group app shape is refused (WF-01); an app job with
  version updates uses `app_open_pull_requests_limit` (default 3), never the shared limit.
- `suppressions.yml`: PR-01-CA, PR-05 and PR-04-KEYS entries are applied. PR-05 entries may last up
  to 365 days whatever their severity. A suppression whose approver is its owner, or whose life is
  over the cap, is applied nowhere (it was already an HX-POLICY error).
- `guard.yml` `key_file_allowlist`: each line needs an active PR-04-KEYS suppression (`finding`:
  the repo-relative path, `approved_by` required); a line without one fails HX-SUPPRESS, and the
  key file fails PR-04-KEYS.
- `app.yml`: a value with a line break or another control character is a configuration error.
- New files: `accepted-access.yml` (GH-ACCESS; `baseline_recorded_at` required from the second
  night) and `advisory-decisions.yml` (harness default `decisions: []`).
- CODEOWNERS must give a real owner to `/.github/`, the baseline config and every settings file
  (`codeowners.floor`).

**Stricter checks on the code**
- Silencing a security analyser rule in code or config fails HX-SUPPRESS unless an active
  PR-01-CA suppression covers it. A bare `#pragma warning disable` always fails: name the ids.
  A `SuppressMessage` whose rule id is not a literal, and a property or item reference (`$(...)`,
  `@(...)`, `%(...)`) in `NoWarn` or `WarningsNotAsErrors`, fail too. `AnalysisLevel` must be
  `latest` or `preview` (optionally with a mode), never a version number.
- A solution project whose build does not run the security analysers is PR-01-CA ERROR. The build
  forces the analysers on.
- Each login allowlist line (`anonymous_allowlist_file`, product `harness_anonymous_allowlist`)
  needs an active PR-05 suppression, or HX-SUPPRESS fails.
- Semgrep scans test projects and `build/` and `vendor/` folders, with no file size limit. A C#
  file it did not scan, or parsed only in part (beyond a short span with no string), makes PR-02
  ERROR.
- PR-02-HX findings are never backlog: a `harness-*` finding in `semgrep.baseline.json` blocks.
- A vulnerable package listing that reports `problems` makes PR-01 and PR-01-MED ERROR
  `vulnerable_package_list_missing`.
- PR-07-BASICAUTH: a site it cannot parse is ERROR, and deployment slots need both basic-auth
  policies set to `allow: false`.
- A result file with a key given twice is refused.
- The example security tests and their fix-hint keys lost the T01 to T04 prefixes.

**repo-baseline**
- A `baseline.toml` below the floor is a configuration error for `plan` (with or without
  `--apply`) and `verify` (verify writes FAIL `config_below_floor`). A one-person repo needs
  `single_maintainer = true` and `single_maintainer_reason`. A `[dependabot]` section is refused.
- Release tags are two rulesets: `[tag_ruleset]` gains `creation_name`; `block_update`,
  `block_deletion` and `block_force_push` are part of the floor and their ruleset never has a
  bypass actor; `admin_bypass` applies to the creation ruleset only and needs
  `restrict_creation = true`. Tag patterns with `[...]` classes are refused. New verify rows
  `ruleset.tag.floor` and `ruleset.tag_creation.*`.
- A product `baseline.toml` sets `settings_path_in_repo = ""` (3.3.0 as first built wrote
  `harness/config`).
- `--apply` refuses weaker diffs and unknown live rules without `--allow-weaker` /
  `--drop-unknown-rules`.
- New verify rows (see "What is new"); a repo that was green can FAIL on
  `repo.delete_branch_on_merge` until `plan --apply` runs. `env.harness-main.floor` is checked
  even when the config lists no environments. A private free-plan repo without rulesets is ERROR,
  or NOT_CONFIGURED with `rulesets_unavailable_reason`; never PASS.
- The verify token needs the full reader list (`harnesslib.tokens.READER_PERMISSIONS`), all
  read: Administration, Metadata, Variables, Environments, Actions, Issues, Contents, Webhooks,
  Code scanning alerts, Secret scanning alerts and Dependabot alerts. New in 3.3.0: Contents
  (CODEOWNERS and `codeowners/errors`), Metadata (collaborators, for `single_maintainer`),
  Webhooks and Actions (GH-ACCESS). Organisation repos also need **Administration: read** at
  organisation level, or `[access] require_two_factor = false`.
- `init` writes `prevent_self_review = false` when no prod reviewer is given.
- `oidc --subject-only` exits 2 when it cannot read the subject from GitHub (`--allow-assumed`
  prints the guess). Federated credentials created from now on (by `oidc` and `setup.sh`) have an
  8-character hash suffix; existing ones keep their names.

**Status words, exit codes and Azure**
- `INFRA` is `ERROR` in results, the verdict, reports, payloads, routes, Azure rows and
  dashboards; `harnesslib finish <id> INFRA` is refused. Rows already stored keep the old word
  until they age out; dashboards show them raw and do not count them.
- New status BASELINE and verdict exit code 5. The shipped nightly treats 5 as green; a script of
  your own that wraps a scheduled run must too. pr-gate passes only on 0.
- Alert payload contract 2.0 (status PASS, FAIL, ERROR, BASELINE); a 1.0 payload is refused. A
  Teams retry left by 3.2.x is reported once as a final delivery failure.
- The notify state has a new shape (`delivered` per channel, `last_seen`, pending `state` and
  `route`) and no migration: an earlier entry counts as delivered nowhere. A page that reaches no
  channel keeps notify at exit 2. A Teams post that keeps failing is a final failure on every run
  from `retry.max_attempts` on, until Teams takes it.
- The watch's per-feed status rows are `RecordType result`, not open alerts (the Grafana "Open
  alerts" table and the HTML dashboard's alert list no longer show them); one-off notices are
  alert rows with no state.
- The heartbeat does not ping on a configuration error, a crash, or notify exit 3.
- Azure results schema level 3. Below it, notify and the collectors send nothing to Azure and
  fail, naming `HARNESS_AZURE_SCHEMA`.
- Dashboards read ERROR only (no display map); `rollout_notes` is gone from the verdict JSON; a
  gate run from a caller older than 3.3.0 is MISSING (ERROR) on the dashboards.
- `setup.sh`: fails (was a warning) when `harness-main` is not limited to the default branch;
  stops when a repo already holds its own `AZURE_CLIENT_ID`, `AZURE_TENANT_ID` or
  `AZURE_SUBSCRIPTION_ID` (teardown deletes only values it wrote); unattended runs need
  `SUBSCRIPTION_ID` and `RESOURCE_GROUP` in `setup.env`; a tenant mismatch stops; never touches a
  diagnostic setting it did not create (`--adopt` no longer records one, and an export it does
  not own is read-only); teardown with `--yes` needs `--confirm-group` and deletes by exact name
  or tag only. Inline Python runs with `-I`.
- The missed-run rules (`advisory-watch-missed`, `nightly-check-missed`) are per repo and need a
  redeploy of `harness/azure/results`. A repo that went quiet while another kept sending rows,
  masked until now, alerts once after the upgrade. A repo whose watch runs once a day (the harness
  repo itself) must be in the new `setup.env` key `DAILY_WATCH_REPOS`, or its watch-missed alert
  fires every day. A repo added with `--add-repo` joins the rules' expected list at the next full
  setup run. The rules end with `| extend TimeGenerated = now()`.
- Three more hourly alert rules, about USD 1.50 a month: `main-verdict-missing` (with the
  missed-run rules on), and W-4b and W-4c (with the Entra and Activity Log rules on). W-4b and
  W-4c wait 48 hours by default (24 to 48). The escalation install adds a metric alert on the
  Logic App's failed runs (about USD 0.10 a month). The 5-minute overlap can send a rare
  duplicate alert.
- `finding-opened` fires on an open ERROR alert row too.
- The runs collector's budget is 600 calls a night. On a very busy repo, running out before every run of the last 24 hours was read is partial, not a failure: the rows read are kept, the marker is WARN (`api_budget`, with how many runs were not read and how many are from the last 24 hours), a `::warning::` names them and the job exits 0. API errors and auth failures still exit 2.
- The dashboards put the folded "What the words mean" row last, so the portal no longer folds the tiles and tables into it; panel heights and widths were fitted so tables do not page and titles and ids are not cut.

**Advisory watch and nightly**
- Watch state schema 2: the first run after the upgrade re-seeds the state (ERROR `state_reset`,
  one Teams post naming what was taken in) and alerts, and pages, open KEV matches once.
- A manual `--baseline` run pages on KEV matches and is ERROR, never PASS. A new feed's first good
  run is BASELINE (quiet).
- Watch state counters and keys: `consecutive_errors`, reason `feed_error`, escalation key
  `error-streak-*`. The KEV affected kind is `kev_product`.
- New reasons: `kev_no_matches` (never produced; removed in 3.3.1), `kev_canary_not_matched`, `kev_canary_missing`,
  `kev_join_unavailable`, `expected_runtime_missing`, `advisory_items_unreadable`, `state_lost`,
  `baseline_marker_missing`, `rescan_result_missing`, `watched_section_missing`,
  `harness_pin_not_release`, `vulnerable_package_list_missing`.
- GH-ACCESS: `baseline_recorded_at` is required from the second night (FAIL
  `baseline_marker_missing`, which outranks a token ERROR). "Not the first night" is a saved state
  or an earlier completed nightly in the run history (Actions: read); with neither and an
  unreadable history the check is ERROR `token_cannot_read`.
- The nightly has a new `rescan` job for EST-06; notify refuses (exit 3) an archive that does not
  match the verdict digest.

**Harness repo and tools**
- `release.yml` takes `step: build|publish` and needs the `harness-release` environment. The
  build pushes `:rc-<commit>` and adds the version tag last, so the package also holds `rc-<commit>`
  tags; the release has a second asset, `harness-X.Y.Z.ref.txt`. A private repo with
  `attestation: required` stops in preflight. `releasecheck.preflight` lost its `ls_remote`
  argument and `tag_absent` takes `gh_get`. `harnesslib automerge` needs `--pr`. `pin-image.sh`
  refuses fewer than five marked workflows or a drifted line.
- `ghcr-cleanup` never deletes: `HARNESS_GHCR_CLEANUP` and the `apply` input are gone, and
  `harnesslib.ghcr` needs `--repo` and `--git`.
- `run-local.sh` takes the harness from its own tree, not from the repo it scans.
- `HARNESS_CODE_SECURITY` and `HARNESS_SECRET_PROTECTION` count only `true`.

### Upgrading from 3.2.x

Do the steps in this order. Steps 5 to 7 go in one short window per repo, away from the nightly
(00:23 UTC). "OWNER/REPO" is the product repo.

1. **Azure first (with Azure), before any caller changes.** Run the 3.3.0 setup in full:
   `harness/azure/setup.sh --config harness/azure/setup.env`. It redeploys the results template
   (schema 3, the per-repo missed-run rules), the alert rules and the three dashboards, and sets
   `HARNESS_AZURE_SCHEMA=3` on every connected repo once the results deploy has succeeded; the
   3.3.0 notify and collector steps send nothing to Azure, and fail, until it is set. Before you
   run it:
   - if the harness repo itself is connected to this install, add it to `DAILY_WATCH_REPOS` in
     `setup.env` (its watch runs once a day);
   - check that no connected repo holds its own `AZURE_CLIENT_ID`, `AZURE_TENANT_ID` or
     `AZURE_SUBSCRIPTION_ID` for another purpose: setup stops and shows the values;
   - with several repos on one install: a repo added with `--add-repo` joins the missed-run rules'
     expected list only at this full run, so run it after the last `--add-repo`;
   - tell the on-call person: the redeploy writes alert rules, so W-4 pages once.
   If you imported the Grafana dashboards by hand, re-import all three from
   `harness/azure/grafana/`. Until the callers are bumped, the 3.2.x rows keep `INFRA` (shown raw,
   not counted).
2. **Token.** Give `BASELINE_TOKEN` the full reader list on each repo, all read: Administration,
   Metadata, Variables, Environments, Actions, Issues, Contents, Webhooks, Code scanning alerts,
   Secret scanning alerts, Dependabot alerts (`harnesslib.tokens.READER_PERMISSIONS`). For
   organisation repos add organisation **Administration: read**, or set
   `[access] require_two_factor = false`.
3. **`.harness/baseline.toml`** (compare with `harness/github/repo-baseline/baseline.toml` of
   3.3.0): `required_status_checks = ["Final verdict"]` with
   `status_checks_integration_id = 15368`; approvals of at least 1 with code owner review and
   `require_last_push_approval = true`, or, for a one-person repo, `single_maintainer = true` and
   a `single_maintainer_reason`; remove any `[dependabot]` section; set
   `settings_path_in_repo = ""`; in `[tag_ruleset]` add `creation_name =
   "baseline-release-tag-creation"` and `block_force_push = true`, and keep `admin_bypass` only
   together with `restrict_creation = true`. Run `repo-baseline --config .harness/baseline.toml
   plan --repo OWNER/REPO` with the 3.3.0 tool and fix every floor error it names. **CODEOWNERS**
   must own the settings folder (`/.harness/`) with a real owner, as well as `/.github/` and the
   baseline: re-run `repo-baseline generate` (or `init`), or edit the block by hand. Keep your own
   lines before the block (later lines win).
4. **Settings and code, on the upgrade branch.** HX-POLICY checks the settings files in the
   upgrade pull request itself, so make these changes in it or before it:
   - `alert-routes.yml`: rename `infra_route` to `error_route`, copy the `advisory_watch:` section
     from `harness/templates/settings/alert-routes.yml`, delete `github.notify_escalation`, and
     delete any `paging-rules.yml`. The pull request names each line to change;
   - `.harness/stack-manifest.yml` is required: copy `harness/templates/settings/stack-manifest.yml`
     and fill it in, or, if you have one, copy each component's `kev_canary` and
     `match.kev_product_patterns` from the template and remove keys the template does not have
     (unknown keys are refused);
   - every `key_file_allowlist` line in `.harness/guard.yml` needs a PR-04-KEYS entry in
     `suppressions.yml` (`finding`: the same repo-relative path, owner, `approved_by`, reason,
     expiry);
   - every line of the login allowlist file needs a PR-05 entry in `suppressions.yml`
     (`finding: Namespace.Class.Method`, owner, approver, reason, expiry at most 365 days);
   - a bare `#pragma warning disable` names its ids (for example the ABP template's
     `DebugHelper.cs`: `#pragma warning disable CS0162`); any other security analyser silencing,
     including a non-literal `SuppressMessage` id or a `$(...)` in `NoWarn`, gets a PR-01-CA
     suppression or goes;
   - `AnalysisLevel` set to a version number becomes `latest` (optionally `latest-<mode>`);
   - `rollout.yml`: fix every value the last 3.2.x run listed under "Rollout settings forced by the
     lock table"; if WF-01 was relaxed, set it to `block` and add `WF-02: { mode: block-new }`;
   - `estate.yml`: replace `max_age_days_high` with `deadlines: { kev: 2, critical: 7, high: 30,
     medium: 90 }`; with EST-05 on, set `expected_runtime` on every app;
   - `app.yml`: no value with a line break or control character;
   - `.github/dependabot.yml`: app entries use the groups in
     `harness/templates/dependabot/dependabot.yml`; set `open-pull-requests-limit: 3` (or
     `schedule.app_open_pull_requests_limit`) on an app job with version updates;
   - rename copied example security tests (drop `T0x_` from files, classes and methods);
   - new Semgrep findings in test projects and PR-02-HX findings that were in the Semgrep
     baseline: fix them or add suppressions (`python -m harnesslib locked-findings`).
5. **Bump the callers.** In the same pull request, copy `.github/workflows/*.yml` from
   `harness/templates/caller/` of v3.3.0 (a hand-written caller must grant `packages: read`) and
   pin the v3.3.0 release commit SHA with `# v3.3.0`. Pin only a release: any other commit makes
   HX-VERSIONS FAIL. The pull request reports "Final verdict"; wait until it is green and reviewed.
6. **Apply the ruleset, then merge.** `repo-baseline --config .harness/baseline.toml verify
   --repo OWNER/REPO`, then `plan --repo OWNER/REPO`, review the diff (the expected change is
   `required_status_checks ['verdict'] (want ['Final verdict'])`, the floor and the two tag
   rulesets). That one WEAKER line is expected and `--apply` refuses it without `--allow-weaker`
   (this note is corrected in 3.4.0, which carries the planned 3.3.1 fixes: the upgrade on the test app needed the flag). Then `repo-baseline --config
   .harness/baseline.toml plan --repo OWNER/REPO --apply --yes --allow-weaker`. It creates the tag creation ruleset first, then narrows the release-tag ruleset to
   update, deletion and force push with no bypass. Merge the upgrade pull request. `verify` must
   show PASS (NOT_CONFIGURED rows are allowed under `single_maintainer`). Pull requests opened
   earlier merge the default branch to report "Final verdict".
7. **Scheduled runs.** The shipped nightly treats exit 5 (BASELINE) as green. If you wrap a
   scheduled run in your own script or caller step, accept exit 5 as well as 0.
8. **GH-ACCESS baseline marker.** A new install: the first nightly shows GH-ACCESS "baseline
   recorded" (BASELINE, no Teams post). Review the inventory in the run summary and `access.json`,
   remove what is not expected, accept every expected high entry in `accepted-access.yml`, and
   commit the `baseline_recorded_at: YYYY-MM-DD` line it gives before the second night, which is FAIL
   `baseline_marker_missing` without it. **An upgrade of a repo that already has nightly runs
   (corrected in 3.4.0, from the planned 3.3.1):** the first 3.3.0 nightly is not a first night, so it is already FAIL
   `baseline_marker_missing`. Review the access list by hand and commit the marker in the upgrade
   pull request (see "Upgrading from 3.3.0", step 8, in the 3.4.0 entry).
9. **What to expect afterwards** (tell the owners first):
   - the notify state starts over: the first run of each workflow after the upgrade sends every
     still-open alert once more (a Teams card per open nightly FAIL or ERROR, an Azure row, which
     can fire `finding-opened`, and an SMS for each open page);
   - the first advisory-watch run is red once per repo: the state is re-seeded (ERROR
     `state_reset`, one Teams post naming what was taken in) and open KEV matches alert, and page,
     once. The next run is green;
   - a page that reaches no channel keeps the watch red: on a GitHub-only install with no Teams
     webhook and an open KEV match, every watch run is red until a channel exists;
   - with Azure, a repo that had gone quiet behind another repo's rows raises its missed-run alert
     once; the redeploy pages W-4 once;
   - status rows no longer appear in the Grafana "Open alerts" table;
   - a draft pull request shows "Draft verdict" with "Final verdict" expected; `gh pr ready` runs
     the full gate;
   - Azure rows stored before the upgrade keep `INFRA` until they age out.
10. **Rollback (GitHub side).** Re-apply the 3.2.1 baseline (`["verdict"]`) with the 3.2.1 tool and
    revert the upgrade pull request. There is no tested rollback of the Azure schema.

For the harness repo itself also: create the `harness-release` environment (repo-baseline does,
from `.harness/baseline.toml`), set this repo's role on the GHCR package back to **Write**, list
the harness repo in `DAILY_WATCH_REPOS` on any install it is connected to, and release with the
two-step procedure in harness README "Releasing the harness". Release approval in a private repo,
attestations in a private repo and immutable releases need GitHub Enterprise or are not switched
on: they are listed in `harness/docs/TO-CONFIGURE.md`, and a private harness repo sets
`attestation: unavailable` with a reason at hand-over.

## 3.2.1 (15 Dec 2026)

**Draft mode.** An agent or developer iterating on a pull request no longer pays for the full gate
on every push.

- **Drafts run the quick checks only** (callers with `draft-quick-checks: true`): secrets and key
  files, Semgrep, and the workflow and policy guards. The build, NuGet Audit, analysers, unit and
  security tests, Checkov and dependency review are skipped and show "not run: draft", never
  PASS. The pull request comment is still updated in place (coding agents read it): the draft
  headline, the quick-check results with their fixes, and the checks not run. The draft flag is read from GitHub's event payload
  (`github.event.pull_request.draft`), never from repo content.
- **A draft verdict is never a pass.** Overall `DRAFT` (exit code 4), so the required `verdict`
  check stays red with "Draft: quick checks only. Full checks run when marked ready for review."
  A quick-check failure still blocks and shows as usual.
- **Ready for review runs the full gate.** The `pr-gate` and `codeql` caller templates and
  `gate.yml` add `ready_for_review` to the `pull_request` types; every later push to a pull
  request that is not a draft runs the full gate. CodeQL skips drafts and runs when the pull
  request is marked ready, so the code scanning rule has results for the commit that merges.
  Push to main is unchanged.
- **Nudge.** When a pull request that is not a draft has 3 or more gate runs within an hour, the
  comment suggests converting it to a draft while iterating.
- **Agent snippet:** `harness/templates/agents/draft-pull-requests.md` for `AGENTS.md`,
  `CLAUDE.md` or `.github/copilot-instructions.md`. SETUP-GUIDE 1.13 "Work in drafts, mark ready
  to merge".

### Upgrading from 3.2.0
1. Bump the callers to v3.2.1 (Dependabot or by hand). Without the next two steps nothing changes:
   every pull request still runs the full gate.
2. `.github/workflows/pr-gate.yml`: under `pull_request:` add
   `types: [opened, synchronize, reopened, ready_for_review]`, and under the harness job's `with:`
   add `draft-quick-checks: true` (copy both from `harness/templates/caller/pr-gate.yml`).
   Add the `types:` line before or with the input: with the input and without the type, marking a
   draft ready starts no run (push a commit to run the full gate).
3. `.github/workflows/codeql.yml`: the same `types:` line and the harness job's
   `if: github.event_name != 'pull_request' || !github.event.pull_request.draft`.
4. Optional: paste the agent snippet into the repo's agent instructions.

## 3.2.0 (15 Dec 2026)

**Controls first.** A lock table for gate modes, deadlines for security alerts with the KEV
join, failed Dependabot security updates reported, Dependabot groups and labels, the Azure
results schema 2 with three security rules and a year of history, Azure names derived from the
resource group, and fewer runs. The plain names, the pull request comment rewrite, the
collectors and the three dashboards move to 3.3 ([ROADMAP-3.3.md](docs/ROADMAP-3.3.md)).
Deploy Azure before you upgrade the product repos (see "Upgrading from 3.1.x").

### Gate modes: the lock table
- **Some checks always block.** PR-04, PR-04-KEYS, PR-02-HX, WF-01, HX-SUPPRESS, HX-POLICY,
  HX-RESULTS, EST-01, AW-HEARTBEAT and GH-BASELINE run as `block`, whatever `rollout.yml` says.
- **New findings always block** for PR-01, PR-03, PR-05, PR-06-SEC, PR-07 and WF-02: `warn` and
  `warn-until` run as `block-new`; findings in a dated baseline or a suppression may wait.
- **Warn windows** reach at most 90 days ahead. Permanent `warn` only for PR-09, PR-01-MED,
  PR-01-CA, PR-06, EST-04 and EST-05. A `default` other than `block` runs as `block`.
- In 3.2.0 a value the table does not allow is **forced, not an error**: the run summary, an
  annotation and the comment ("Mode forced: ...") say what to change. 3.3 refuses them.
- **WF-01 is split.** WF-01 is gate integrity (the verdict job, the harness source and pin,
  `pull_request_target`, secrets or self-hosted runners on pull requests) and always blocks.
  WF-02 is workflow hygiene (pins, `permissions: {}`, timeouts, `persist-credentials`,
  dependabot.yml drift) with a dated baseline (`python -m harnesslib wf-baseline`,
  `rollout.yml baselines.workflows`, at most 90 days). On a pull request the baseline and
  rollout.yml are read from the base commit, so a pull request cannot baseline its own findings.
- **Injection rules move into PR-02-HX** (SQL injection, unsafe deserialisation, XXE from
  p/csharp). Until 2027-02-01 they stay in PR-02 and show as "Blocks soon"; from then they report
  to PR-02-HX and ignore the baseline. A PR-02-HX exception is a suppression by finding
  fingerprint with `approved_by` and `compensating_control` (`python -m harnesslib locked-findings`).
- `timezone_offset_hours` must be -12 to 14, and a suppression's `created` may not be in the future.

### Alerts and deadlines
- **EST-07 deadlines by severity** from first detection: KEV 2 days (or the KEV due date if
  earlier), critical 7, high 30, medium 90 (`estate.yml github_alerts.deadlines`). EST-07 fails on
  an overdue alert and lists critical, high and KEV alerts not yet due as a warning.
- **KEV join.** EST-07 reads the CISA KEV catalogue and classes a Dependabot alert whose CVE is in
  it as KEV.
- **Failed Dependabot security updates** are reported per alert (`security_update_failed`) with
  the package, GHSA, error type and, for a transitive package, the parent and a resolutions hint.
  HX-VERSIONS shows WARN for an update job whose last security update run failed (it showed
  NOT_TRACKED).
- **Only KEV pages.** `paging-rules.yml` pages for `kev-any-component` only; critical and
  internet-facing goes to Teams with a 24-hour escalation (`notify_when`). `alert-routes.yml`
  adds `dependabot-kev` to `page_allowed_sources`. An EST-06 payload keeps a critical finding critical.
- **One `vuln_alert` row per open Dependabot alert** from the nightly (schema 2 only): repo,
  `dedup_key`, state, severity, KEV, due date, package, ecosystem, GHSA, CVE, dependency scope,
  fixed version, update error and linked pull request. Suppressed alerts are Acknowledged.

### Azure
- **Results schema 2** (`harness/azure/results`): new columns and record types (deployed now,
  most rows arrive in 3.3), `HarnessResults_CL` keeps rows 365 days (setup.env
  `HARNESS_TABLE_RETENTION_DAYS`), three rules behind `SECURITY_ALERT_RULES`: a critical or high
  finding opened (notify), an item past its due date (notify, hourly), a KEV item past its due
  date (page, hourly). The main-branch verdict rule ignores pull request rows.
- `setup.sh` sets the repo variable `HARNESS_AZURE_SCHEMA=2` after the results deploy, on every
  repo with a federated credential on the identity. Notify sends schema 2 rows only when it is 2.
- **Names from the resource group.** `setup.sh` asks for the resource group, contacts and repo
  (region only for a new group) and derives every name (`log-<stem>`, `dcr-<stem>-results`,
  `id-<stem>-github`, `ag-<stem>-...`, `alert-<stem>-...`). Every rule has a "Security harness:
  ..." display name, every resource the tags `workload`, `harness-install`, `managed-by`.
  **Existing installs keep their names**: `--adopt` writes them to setup.env, and a name in
  setup.env always wins.
- **Rules that can never fire are not deployed** (W-3, W-4, N-5, N-6 without an Activity Log
  export; W-1, W-2, N-4, N-8 without Entra audit logs) and are removed on a re-run.
- **Retention is never lowered** unless `--lower-retention` is passed. Teardown deletes the
  resource group only when its tags show setup created it, otherwise only resources tagged with
  this install. setup.env values are checked against strict patterns. `--dry-run` never prompts
  without a terminal and names a missing key.

### Dependabot
- **Harness repo update jobs run daily** (7-day cooldown kept). Product templates stay weekly.
- **App groups.** npm security updates split into `npm-security-prod` and `npm-security-dev`.
  NuGet version updates group as `nuget-abp`, `nuget-microsoft`, `nuget-test-tools`, then
  `nuget-minor-patch`, minor and patch only; majors come one pull request each.
  `app_open_pull_requests_limit: 3` for app jobs with version updates on. The 3.1.x shape is
  still accepted in 3.2.x.
- **Labels.** The `labels` job in `dependabot-auto-merge` adds `security-update` or
  `routine-update` (`pull-requests: write` only, no checkout). repo-baseline creates these labels
  and `harness-release`, `harness: warnings`, `harness-finding`, `severity:critical`,
  `severity:high` and `kev`.

### Fewer runs, smaller fixes
- The `selftest` job runs only in the harness repo (`selftest: true` from `gate.yml`).
- The harness repo's own advisory watch runs daily at 05:17 UTC and never pages (its heartbeat
  allows 30 hours). Product repos keep every 4 hours.
- The nightly runs at 00:23 UTC, off the hour. The product nightly drops its duplicate SDK row.
- **PR-04 deletes every `.gitleaksignore`** before Gitleaks runs: Gitleaks 8.30.1 reads
  `<source>/.gitleaksignore` even with `--gitleaks-ignore-path`. HX-SUPPRESS still fails on the file.
- **The comment names the fixed version** for PR-01 and PR-03 (looked up in the GitHub advisory
  database); "no fixed version" only when the advisory has none.
- The PR-02-HX row shows the rule message, and long check names are no longer cut.
- **HX-VERSIONS warns** when a caller's harness SHA is not the commit of the release named in its
  `# vX.Y.Z` comment.
- **GHCR housekeeping** (harness repo): `ghcr-cleanup` lists `ci-<commit>` images older than 30
  days and deletes them only when run with `apply` (or `HARNESS_GHCR_CLEANUP=apply`). Release
  digests are never deleted.
- **Releases** push only the tag; no `release/vX.Y.Z` branch is left behind.

### New, optional
- **Local secret hook** (#77): `harness/bin/install-hooks.sh` installs a Gitleaks pre-commit hook
  with the PR-04 rules, optionally turned on by a developer build (`githooks.targets`). Harness
  README section 11, SETUP-GUIDE 1.12.
- **Full security scan** (#79): `full-scan.yml` and the caller template
  `harness/templates/caller/full-scan.yml` (by hand only) scan every commit for secrets and the
  whole tree with the gate's scanners, and write one report. WF-01 accepts the caller.
- **TODO, TO-CONFIGURE and TO-TEST lists** (#80) in `harness/docs/`.

### Not in this release
Moved to [ROADMAP-3.3.md](docs/ROADMAP-3.3.md) by the owner's scope decision (controls first,
visibility next):
- Plain display names for workflows, jobs and checks, and the new comment table (scope items 7, 8).
- Pull request comment history, "passed with warnings" and the neutral warnings check, which is
  also where the fix-it summary reaches the check run (items 5, 6, 14).
- The 4-hour security inbox collector, the nightly Actions collector, an issue per finding,
  `finding_issue` rows (the overdue rules cover them once they are sent), the triage comment on
  Dependabot pull requests and the issue for a waiting harness security fix (items 2, 3, 4, 10).
- The three dashboards (item 10). The schema 2 columns for them are deployed now.

Drills, escapes, effectiveness numbers, accepted risks, the upgrade helper and AI-drafted
improvement pull requests are planned in [SELF-IMPROVEMENT.md](docs/SELF-IMPROVEMENT.md) (new).

### Upgrading from 3.1.x

Do the steps in this order: Azure first, because the ingestion API drops columns the table does
not declare.

**1. Azure** (your machine, in a checkout of the harness at v3.2.0; Owner on the subscription):

```sh
cd dotnet-security-harness && git switch --detach v3.2.0
harness/azure/setup.sh --adopt          # writes the existing names to harness/azure/setup.env; deploys nothing
harness/azure/setup.sh --dry-run        # read the plan: names unchanged, retention, rules removed (C3), cost
harness/azure/setup.sh                  # deploy; answers "yes" to the plan
gh variable get HARNESS_AZURE_SCHEMA -R OWNER/APP    # 2
```

The deploy adds the schema 2 columns, the three security rules, display names and tags, and sets
`HARNESS_AZURE_SCHEMA=2` on every repo with a federated credential on the identity. For a repo
connected later: `harness/azure/setup.sh --add-repo OWNER/REPO`. Retention goes up to 365 days
for `HarnessResults_CL` (the plan shows the cost); set `HARNESS_TABLE_RETENTION_DAYS` in
setup.env for another value.

**2. Labels** (repo-baseline creates the new labels; run it on the harness repo and on each
product repo):

```sh
RB="$PWD/dotnet-security-harness/harness/github/repo-baseline/repo-baseline"   # the v3.2.0 checkout
(cd dotnet-security-harness && python3.12 "$RB" --config .harness/baseline.toml plan --repo OWNER/dotnet-security-harness --apply)
(cd APP && python3.12 "$RB" --config .harness/baseline.toml plan --repo OWNER/APP --apply)
```

**3. Product repo** (one pull request; `verdict` gates it):

1. The callers: the Dependabot github-actions job opens the pull request that bumps the SHA and
   `# v3.2.0` in every caller (weekly, after its 7-day cooldown), or bump them by hand.
   The only caller template change is the nightly cron, `23 0 * * *` (optional, by hand; any
   minute off the hour). Optional: copy `harness/templates/caller/full-scan.yml`.
2. `.harness/estate.yml`: replace `max_age_days_high` with
   `deadlines: {kev: 2, critical: 7, high: 30, medium: 90}` (the old key works in 3.2.x).
   Expect EST-07 to fail on the first night for medium alerts older than 90 days and for alerts
   whose security update failed: fix them or add dated suppressions by GHSA.
3. `.harness/alert-routes.yml`: add `dependabot-kev` to `page_allowed_sources` and copy
   `notify_escalation` from `harness/templates/settings/alert-routes.yml` of 3.2.0. (3.3.0 refuses
   `notify_escalation`: when going straight to 3.3.0, follow its upgrade steps instead.)
4. `.harness/rollout.yml`: set `default: block`. Before the upgrade merges, fix or suppress
   PR-01, PR-03 and PR-06-SEC findings if they were in a warn mode (they now block). If WF-01 was
   in a warn mode, record existing hygiene findings with `python -m harnesslib wf-baseline` in
   its own pull request first (the baseline is read from the base commit). Before 2027-02-01,
   fix or suppress the Semgrep injection findings (`python -m harnesslib locked-findings`).
5. Optional: `.github/dependabot.yml` and `.harness/updates.yml` from the templates for the new
   groups and `app_open_pull_requests_limit: 3`. The 3.1.x shape keeps passing WF-01 in 3.2.x.
6. Optional: the local secret hook (`harness/bin/install-hooks.sh --target APP`).

## 3.1.3 (15 Dec 2026)

**Fire drill and first-install fixes.** Fire drills on 3.1.2 and a real install on a product
repo found a verdict message that hid tampering, two detection gaps, a missing merge rule, and
setup steps that were wrong or missing. Each code fix has a test, and the drill bypasses were
reproduced against 3.1.2 and are blocked here.

### Changed checks
- **PR-02-HX: the harness's own Semgrep rules are their own check, in block mode by default.**
  Until now the harness rules (`harness-*`, for example `harness-efcore-raw-sql`) and the
  Semgrep registry rules were one check, PR-02, so a backlog window for PR-02
  (`warn-until`, `block-new`) also muted a new raw SQL injection. They now report as PR-02-HX
  ("Semgrep: harness rules"), which `rollout.yml` sets to `block`. PR-02 keeps the registry rules
  and its own dates; PR-05 keeps the ABP rules. A team can still give PR-02-HX dates, on purpose.
- **PR-04-KEYS reads `.snk` files, and `.keystore` joins the key list.** Until now a `.snk` file
  was not checked at all. A strong-name key pair (`sn -k`, a PRIVATEKEYBLOB) fails
  PR-04-KEYS (`snk-private-key`); a public key file (`sn -p`) passes. `.pem` files are read the
  same way (`pem-private-key`). The key lists are in one place, the harness's
  `harness/config/guard.yml`: `key_file_extensions` (always fail) and
  `content_checked_key_extensions` (fail only when they hold a private key). The Gitleaks path
  rule uses the same always-fail list.
- **PR-03 reads the dependency review action's outputs.** The row now names the package, the
  version, the advisory and the severity, and license or denied-package failures, instead of
  "dependency review failed".
- **The verdict says when results were changed after they were sealed.** A result that does not
  match its job's seal is reported as tampering: the comment's header says "the harness's results
  were changed by code in this pull request", HX-RESULTS lists what changed, and the checks of
  that job show `results_not_trusted` instead of a plain fail or "could not be read". A missing
  seal shows `results_not_verified`.

### The pull request comment and the nightly
- **Blocks soon.** A gate that flips to block within 14 days, and a baseline that expires within
  14 days, are listed in the comment ("In 13 days (2026-12-28) PR-07-BASICAUTH will block: 2
  existing findings") and as warnings in the nightly. Harness README section 5 has the backlog
  workflow ("Working the backlog before a flip").
- **Each row says what to fix.** PR-01 names the project and whether the package is direct or
  transitive; PR-03 the package and advisory; WF-01 the rule broken (22 workflow rules, each with
  its own hint); a failed build shows the first compiler errors with file and line.
- **The "how to read this" link** points to the harness README at the release in use, not to a
  path in the product repo (which was a 404).
- **Semgrep fingerprints.** A full scan writes `semgrep.baseline.json` into the run archive, and
  `python -m harnesslib semgrep-baseline` builds or merges a baseline file from a Semgrep report
  (harness README `#sizing-the-backlog`).

### Settings and setup
- **Code scanning rule in the ruleset.** With `HARNESS_CODE_SECURITY` true, `repo-baseline plan
  --apply` adds a `code_scanning` rule to the default-branch ruleset (CodeQL, security alerts high
  or higher, alerts at error level), and `verify` checks it (`ruleset.branch.code_scanning`). Opt
  out with `require_code_scanning = false` under `[branch_ruleset]`.
- **Suppression caps for medium and low.** At most 90 days for medium and 180 for low (critical 7
  and high 30 as before). HX-POLICY fails a longer entry.
- **One federated credential name.** `repo-baseline oidc` and `harness/azure/setup.sh` both use
  `github-<owner>-<repo>-<environment>` on the same managed identity.
- **EST-07** says `no_codeql_analysis_on_default_branch` until CodeQL has run once on the default
  branch, instead of a bare HTTP 404.
- **`harness/azure/setup.sh`:** per-install names for the Activity Log and Entra exports
  (`harness-activity-log-<resource group>-<workspace>`, `harness-entra-<resource group>-<workspace>`;
  an existing export with the old fixed name that already sends to this workspace keeps it), and
  a refusal to redirect another install's export or to deploy when the existing exports cannot be
  read; the AzureActivity rules (W-3, W-4, N-5, N-6) are
  not created when no Activity Log reaches the workspace; a warning when another install's W-4
  would page; the cost line counts only the rules deployed; `--add-repo OWNER/REPO` connects one
  more repo to an install; `--only missed-run-rules` turns the missed-run rules on later.
- **notify** says `azure_monitor sent N rows (HTTP 204)`; the advisory watch lists a feed that is
  off (NVD without a key) as NOT_CONFIGURED.
- **Docs:** harness README section 3 lists everything HX-SUPPRESS catches; SETUP-GUIDE fixes the
  apply-after-merge order (1.3), the PR-06 text for a repo with no unit tests (NOT_CONFIGURED
  unless `require_unit_tests: true`), `verify` rows (PASS, not "ok"), the Semgrep backlog that a
  diff-aware pull request does not show (1.6), `anonymous_allowlist_file` and
  `stack-manifest.yml` (1.1), the annotated tag note when cloning, one `BASELINE_TOKEN`
  permission list (repo or environment secret), the `init` answer keys, and the row check after
  the first nightly (2.11: delivery rows, ingestion delay, a KQL check for the dashboard).

### Not in this release
- The fix-it summary stays in the `verdict` job's step summary; it is not copied into the check
  run's output, because that needs `checks: write` on the caller's `verdict` job and every product
  caller would have to change (WF-01 compares it to the template).

### Upgrading
1. Let Dependabot bump the callers to the v3.1.3 SHA (or set it by hand: the SHA of the release
   commit and `# v3.1.3`). Copy one template change by hand: `codeql.yml` gained two comment
   lines (no behaviour change; the bump does not carry them).
2. Add PR-02-HX to `.harness/rollout.yml` under `gates` (an existing file has no line for it, so
   it takes `default`; the shipped file has
   `PR-02-HX: { mode: block, owner: "[Security owner]", note: "Semgrep harness rules" }`). If your
   `default` is not `block`, add the line, or the harness rules follow your default.
3. With `HARNESS_CODE_SECURITY` true: from a v3.1.3 checkout of the harness, set
   `RB=<harness checkout>/harness/github/repo-baseline/repo-baseline`, then run
   `python3.12 $RB --config .harness/baseline.toml plan --repo OWNER/REPO --apply` in the harness
   repo's checkout and again in each product repo's checkout, to add the code scanning rule. Until you do, the nightly GH-BASELINE fails with
   `ruleset.branch.code_scanning: rule missing`. Keep `.github/workflows/codeql.yml` running on
   every pull request to the default branch (no `paths` filter), or the rule holds the merge.
4. Check `.harness/suppressions.yml`: a medium entry longer than 90 days or a low entry longer
   than 180 days now fails HX-POLICY. Shorten `expires`.
5. `.snk` and `.keystore` files: a committed key pair now fails PR-04-KEYS. Move it out of the repo (a secret or
   a build-time file) or replace it with the public key (`sn -p`). A file that must stay goes in
   `key_file_allowlist` in `.harness/guard.yml`, reviewed by the security owner.
6. Azure installed by `setup.sh` before 3.1.3: nothing to do. A re-run keeps the old export
   names when they point to this install's workspace. A hand deploy of `activity-log.bicep` or
   `alerts/main.bicep` gets the old names and behaviour from the defaults (`settingName`,
   `enableActivityRules = true`).

## 3.1.2 (15 Dec 2026)

**Code owners for the build files.** Harness README section 11 (added in 3.1.1) says the build
files are owner-reviewed, because restore and build run them before PR-01 and PR-01-CA are
recorded, but the CODEOWNERS block `repo-baseline init` writes covered only `.github/` and the
settings folder. No check result and no setting changes.

### Settings and setup
- **The CODEOWNERS block from `repo-baseline init` owns the build files.** Next to `/.github/`
  and the settings folder it now lists, in any folder: `Directory.Build.props`,
  `Directory.Build.targets`, `Directory.Build.rsp`, `Directory.Packages.props`, `global.json`,
  `NuGet.Config`, `NuGet.config` and `nuget.config` (CODEOWNERS is case-sensitive), and every
  `*.props` and `*.targets` (`**/*.props`, `**/*.targets`), owned by the dev lead and the
  security owner (either one can approve). `**/*.csproj` is in the block as a commented-out line:
  most pull requests touch a project file, so it is off by default. A csproj `PackageReference`
  change is still audited by PR-01 and a NuGet Audit override in it fails HX-SUPPRESS; a target
  or import added in a csproj gets only the ordinary review unless you uncomment that line.
- The shipped `baseline.toml` and the `[codeowners] paths` that init writes list the same
  patterns, so `repo-baseline generate` writes them too.
- Nothing verifies the CODEOWNERS file's content (GH-BASELINE checks that code owner review is
  required, not which paths are owned), so there is no expected block to update.

### Upgrade
Let Dependabot bump the callers to the v3.1.2 SHA, or set it by hand. Then re-run
`repo-baseline init` from the v3.1.2 tree in each product repo, or paste the build-file lines
from the new block into the existing one by hand, and commit the change in a pull request. init
replaces only the marked block in `.github/CODEOWNERS`, but it writes `.harness/baseline.toml`
again from the shipped file and your answers, so review that diff before committing. The block
stays last and later lines win, so the build-file lines take over those files from any earlier
line (for example a `/src/` owner).

## 3.1.1 (15 Dec 2026)

**Re-review fixes.** A second independent review, of 3.1.0, found one more way for a pull
request to pass a check it should fail, two gaps in WF-01 and PR-06, and a setup trap for repos
whose default branch is not `main`. Each was reproduced against 3.1.0 on a product-shaped repo
and is fixed here. No setting has to change.

### Changed checks
- **A check recorded before the app's code ran in the same job cannot be rewritten by it.** In
  3.1.0 the build job recorded PR-01, PR-01-CA and PR-01-MED, then ran the unit tests, then took
  one digest of the job's results: a unit test (or a build target) could rewrite PR-01 as a pass.
  The build job now records in three stages and seals each one before more app code runs:
  PR-01 and PR-01-MED right after the restore, PR-01-CA after the build, PR-06 after the tests.
  Each seal is a step output (later steps cannot change it), the job's digest output is its
  seals, and the verdict refuses a result that does not match its seal or is under none
  (HX-RESULTS). The restore and build exit codes are step outputs, not `$GITHUB_ENV` values. What
  each check still trusts (the app code that ran before it in its job) is in harness README
  section 11, "How the verdict trusts the results".
- **The verdict takes one digest per job and checks its format.** Since 3.1.0 the job digests
  reached the verdict as one comma-joined string in which a repeated `job=` entry won, so code
  that changed one job's digest output (for example by patching the harness copy after the app
  ran) could replace another job's digest. Each job's digest is now its own `--digest` argument;
  a repeated job, a malformed value, a plain sha for the sealed build job or an unknown seal group
  is an HX-RESULTS error.
- **PR-01 is the restore and NuGet Audit; a failed build is PR-01-CA.** A restore that fails for
  another reason is PR-01 `restore_failed`. A failed build is PR-01-CA INFRA `build_failed`,
  which blocks whatever PR-01-CA's rollout mode. The check names say so.
- **WF-01 refuses a job name that is an expression and could render as `verdict`**
  (`${{ format('ver{0}','dict') }}`, a bare `${{ matrix.n }}`, `ver${{ x }}`), in a product repo
  and in the harness repo. A name whose literal text cannot become `verdict`
  (`Build ${{ matrix.os }}`) is fine.
- **PR-06 without a unit test project is NOT_CONFIGURED, not a failure.** A solution whose only
  test projects are security tests (or that has none) shows PR-06 under "Not running in this
  repo" with reason `no_unit_test_projects`. Set `require_unit_tests: true` in `.harness/app.yml`
  to keep failing it (`no_unit_tests_found`).
- **HX-VERSIONS warns when a caller misses the default branch.** A product repo's pr-gate, codeql
  or dependabot-auto-merge caller whose `pull_request` or `push` trigger leaves out the repo's
  default branch is a WARN row (the gate would never run on that branch).

### Settings and setup
- The caller templates mark the trigger lines: `branches: [main]  # your default branch
  (repo-baseline init sets it)`. `repo-baseline init` reads the default branch from GitHub and
  rewrites the marked lines in the callers it finds, or says which to set.
- `.harness/app.yml` has a new optional key, `require_unit_tests` (default false). A repo that
  has unit tests should set it to true: otherwise a pull request that drops the last unit test
  project from the solution turns PR-06 from a failure into NOT_CONFIGURED.

### Known, not changed
- WF-01 accepts any 40-character SHA for the harness call. It cannot tell offline whether that
  SHA is a release tag commit: the image is built before the release commit that pins it exists,
  so the image cannot carry the tag commit. The `# vX.Y.Z` comment and HX-VERSIONS (pinned
  release against the latest release) are the visible signal; CODEOWNERS review of `.github/`
  is the control.
- Checks recorded after app code ran in the same job trust that code (see the README table):
  PR-01 and PR-01-MED trust the restore, PR-01-CA the build, PR-06 and PR-06-SEC their test runs,
  HX-SELFTEST (harness repo only) its tests, and the nightly the merged default branch.

### Upgrade
Let Dependabot bump the callers to the v3.1.1 SHA, or set it by hand. If your default branch is
not `main`, check the callers' `branches:` lines (or run `repo-baseline init` again).

## 3.1.0 (15 Dec 2026)

**Review fixes: no way around a check from the product repo.** An independent review of 3.0.0
found ways for a pull request to pass checks it should fail. Each one was reproduced on a
product-shaped repo against 3.0.0 and is blocked here. Some results change, so this is a minor
release with upgrade steps.

### Changed checks
- **Scanner-native suppressions no longer count.** gitleaks runs with `--ignore-gitleaks-allow`
  and never reads a `.gitleaksignore`. semgrep runs with `--disable-nosem`, and skips `harness/`
  only in the harness repo itself. A Checkov `checkov:skip` comment is a finding unless a PR-07
  entry in suppressions.yml covers it (`CHECK_ID` or `CHECK_ID:resource`).
- **New check HX-SUPPRESS** (policy job, always blocks). It fails on scanner ignore files
  (`.gitleaksignore`, `.semgrepignore`, `.checkov.yaml` and similar) anywhere in the repo, and on
  NuGet Audit switched off or narrowed in MSBuild or `.rsp` files.
- **NuGet Audit cannot be switched off per project.** Restore and build force it on with global
  properties. `dotnet list package --vulnerable --include-transitive` is a second source for
  PR-01 and PR-01-MED. If that listing is missing, the result is INFRA, not a pass.
- **PR-04, PR-04-KEYS and HX-SUPPRESS always block.** warn-until and the default mode no longer
  soften them.
- **Suppressions** need `severity` and `created`. They are accepted only for checks the harness
  applies them to: PR-01, PR-01-MED, PR-03, PR-07 and EST-07. PR-01 entries need
  `nuget_advisory_url`. The templates ship `suppressions: []`.
- **Results come only from the job that owns them.** `checks.yml` names a job for each check.
  The verdict checks each job's artifact against a digest that job published, and refuses a
  result for a check from any other job (HX-RESULTS). Record steps that run after the app's own
  code take nothing from `$GITHUB_ENV`.
- **WF-01** requires exactly one job named `verdict`: the caller's, shaped like the template.
  The product's own and third-party reusable workflows are now allowed. Only calls that look
  like the harness must be the approved release.
- **Workspace mode, the `harness-image` input and central mode** are decided by
  `job.workflow_repository`, never by files in the checkout. A release pins the image on a
  plain line, so the input has no effect there.
- **app.yml `infra_dir: none`** (a repo without Bicep) shows PR-07 and PR-07-BASICAUTH as not
  configured, with the reason. It is refused while any `.bicep` file exists. `.slnx` solutions
  are supported. The build uses the app's `global.json` SDK.
- **Re-run failed jobs** keeps the PR comment and notify working. The run archive name no longer
  carries the attempt number.

### Settings and setup
- repo-baseline binds the required check `verdict` to GitHub Actions (`integration_id` 15368),
  and verify reports a check bound to any other source.
- `init` adds `OWNER/dotnet-security-harness/.github/workflows/*@*` to
  `actions.patterns_allowed`. The CODEOWNERS paths are `.github/` and `.harness/`.
- `harness/azure/setup.sh` names the federated credential `github-<owner>-<repo>-<environment>`,
  so repos sharing an identity no longer overwrite each other.
- The npm job is in the dependabot and updates templates. HX-VERSIONS does not count an app job
  as missed when the repo has no manifest for it.
- EST-04 approved changes live in `<settings>/fortigate-approved-changes`.
- `vulnerability-alerts: read` stays. It is a documented job-token scope that actionlint 1.7.12
  does not know yet, so actionlint ignores it.

### Upgrading from 3.0.0
1. Pin the callers to the v3.1.0 commit SHA (Dependabot proposes it). Compare your `verdict`
   job in `.github/workflows/pr-gate.yml` with `harness/templates/caller/pr-gate.yml`. Any
   difference fails WF-01, so copy the template's job. Rename or remove any other job named
   `verdict`.
2. Delete `.gitleaksignore`, `.semgrepignore` and `.checkov.yaml`, and any `NuGetAudit`,
   `NoWarn NU19xx` or `WarningsNotAsErrors NU19xx` settings in project files. Move real
   exceptions to `.harness/suppressions.yml`. `gitleaks:allow` and `nosemgrep` comments no longer
   do anything; fix those findings.
3. For each `checkov:skip` comment, add a PR-07 entry
   (`finding: CKV_AZURE_xx:<resource>`) or fix the resource.
4. Add `severity` and `created` to every suppression. Remove entries for PR-02, PR-05 and other
   checks that never applied them; use a dated baseline for a PR-02 backlog.
5. Re-run `repo-baseline init` from the v3.1.0 release checkout, then `plan --apply`. This binds
   the ruleset's `verdict` to GitHub Actions and allows the harness workflows. If you do not use
   `init`, add `status_checks_integration_id = 15368` and the patterns_allowed line yourself.
6. Optional: add the npm job to both `.github/dependabot.yml` and `.harness/updates.yml` (WF-01
   checks that they agree). A repo with no infrastructure code can set `infra_dir: none`.
7. Azure: a re-run of `setup.sh` (stage E1) creates the new per-repo credential. The old
   `github-<environment>` credential stays until you delete it
   (`az identity federated-credential delete`).

## 3.0.0 (14 Dec 2026)

**The central harness.** This repo is now `dotnet-security-harness`. Product repos call its
reusable workflows at a pinned release, and the harness code comes as an image pinned by digest
(harness/README.md#central-harness). No check changed its rules; what changed is how a repo gets
the harness.

### Upgrading

From a repo that holds its own copy of the harness (2.x, `harness/` and the workflows copied in):

1. Pick the release: `gh release view v3.0.0 -R OWNER/dotnet-security-harness`, and the commit SHA
   of the tag (`git ls-remote https://github.com/OWNER/dotnet-security-harness v3.0.0`).
2. Replace `.github/workflows/{pr-gate,nightly-estate,advisory-watch,codeql,dependabot-auto-merge}.yml`
   with `harness/templates/caller/*.yml` from that release, with `OWNER` and the SHA filled in and
   the `# v3.0.0` comment kept. Delete `.github/actions/harness-setup` and `.github/actions/notify`.
3. Move your settings to `.harness/`: `app.yml`, `rollout.yml`, `suppressions.yml`, `estate.yml`,
   `alert-routes.yml`, `updates.yml`, `stack-manifest.yml`, `owners.yml`, `baseline.toml`, your
   baselines (`.harness/baselines/*.json`, paths in `rollout.yml`) and, if you have them, extra
   Semgrep rules (`.harness/semgrep-rules/`) and the guard allowlists (`.harness/guard.yml`, only
   `harness_anonymous_allowlist` and `key_file_allowlist`). Start from
   `harness/templates/settings/` and copy your values over. `checks.yml`, `fix-hints.yml`, scanner
   rules and image pins are no longer yours to change: they come with the release.
4. Delete the `harness/` folder from the product repo. Replace `.github/dependabot.yml` with
   `harness/templates/dependabot/dependabot.yml` (it bumps the harness SHA and the version comment).
5. The required status check stays `verdict` (the caller's small `verdict` job). Nothing to change
   in the ruleset. The fix-it summary is on `harness / verdict` and repeated on `verdict`.
6. Merge in one pull request. WF-01 then checks the callers (approved source, commit SHA, a
   pr-gate caller) and HX-VERSIONS compares the pinned release with the latest one.

The Azure federated credential subject does not change for a product repo (it names the product
repo and the `harness-main` environment). Dashboard rows now show the harness version with its
source, for example `3.0.0 (OWNER/dotnet-security-harness)`.

### Changes since 2.6.0

- The harness repo was renamed; links, the setup guide and the Azure federated credential of
  this repo follow the new name.

## 2.6.0 (14 Dec 2026)

**The sample app leaves this repo; a tiny fixture and the example tests stay.**

- Removed the sample ASP.NET Boilerplate app (`src/`, `test/`, `build/`, `docker/`, `infra/`, the
  solution and its root files). It lives on as the first product repo.
- New `fixture-app/`: a minimal ASP.NET Core API with a unit test project, a security test project
  (working versions of T01, T03 and T04) and Bicep, so every pr-gate check runs here end to end.
- New `examples/security-tests/`: T01 to T04 as written for the sample app, each with a header
  (what it proves, that it is a model, how PR-06-SEC finds test projects, the result rules), and a
  README. They are not compiled here (they need the sample app).
- This repo's settings move to `.harness/` (`app.yml` for the fixture, `baseline.toml` with the test
  repo values). `harness/config/app.yml` and `harness/github/repo-baseline/baseline.toml` are the
  generic defaults again. With no `HARNESS_SETTINGS_DIR`, a local run uses the repo's `.harness/`
  when it exists.
- Gitleaks: the example T03 file may name the public template admin password.

## 2.5.0 (14 Dec 2026)

**Reusable workflows, the harness image and the release workflow: product repos can call the
harness** (harness/README.md#central-harness).

- pr-gate, nightly-estate, advisory-watch, codeql and dependabot-auto-merge also run as
  `on: workflow_call` (input `settings-dir`, default `.harness`; named secrets). This repo keeps its
  own triggers, so its `verdict` is unchanged.
- Each job gets the harness from `HARNESS_IMAGE` (pinned by digest at release): pull, copy
  `/harness` out to `$RUNNER_TEMP/harness`, run on the runner. Empty pin (this repo's `main`): this
  repo's own `harness/`. The two composite actions are gone (a reusable workflow cannot use a local
  action of another repo); their work is `harness/bin/setup-job.sh` and `harness/bin/notify.sh`.
  Scanner containers mount the harness at `/harness`. A product repo's extra Semgrep rules:
  `<settings>/semgrep-rules/`. Baseline files come from `rollout.yml` (`harnesslib path`).
- `harness/Dockerfile` (FROM scratch: the tree only, with `SOURCE`), `.github/workflows/release.yml`
  (build, push `ghcr.io/<owner>/<repo>:<version>`, check, print digest) and
  `harness/bin/pin-image.sh` for the release branch.
- WF-01 in a product repo's run: every reusable workflow called must be the harness source written
  into the image, pinned to a commit SHA; one must be `pr-gate.yml`; `harness-image` may not be set.
- HX-VERSIONS in a product repo's run: `config/versions.product.yml` (the pinned harness release vs
  the latest release, and the app SDK).
- Dashboard rows and the PR comment show the harness version with its source, for example
  `2.5.0 (workspace)` or `3.0.0 (owner/dotnet-security-harness)`.
- HX-SELFTEST runs only in this repo (`requires: central`); new HX-ACTIONLINT (actionlint on the
  workflows and the caller templates, central only).
- pr-gate has no triggers of its own any more: this repo runs it from the new `gate` workflow,
  exactly as a product repo does, so each pull request runs the gate once. For a pull request
  `gate` first builds the image from the pull request and runs pr-gate with it (the integration
  test); on push to main it uses this checkout. The required check stays `verdict`: a small caller
  job that passes only when the harness verdict (output `verdict`, check `harness / verdict`)
  passed. The product caller template has the same job.
- `harness/templates/`: the five caller workflows, the `.harness/` settings folder and a product
  `dependabot.yml`.

## 2.4.0 (14 Dec 2026)

**Harness code, product repo and product settings are three separate roots** (preparation for the
central harness repo; nothing changes for this repo's runs).

- New `harnesslib/paths.py`: `HARNESS_HOME` (the harness tree; default this repo's `harness/`),
  `HARNESS_REPO_ROOT` (the product checkout) and `HARNESS_SETTINGS_DIR` (the product's settings
  folder, relative to the repo, normally `.harness`; unset means `harness/config`, today's layout).
- Product-owned files (app.yml, rollout.yml, suppressions.yml, estate.yml, updates.yml,
  alert-routes.yml, owners.yml, stack-manifest.yml) are read from the settings folder, with the
  harness default as fallback. Harness-owned files (checks.yml, fix-hints.yml, the guard patterns,
  the Checkov custom checks, the scanner image pins) are read from `HARNESS_HOME` only, so a product
  repo cannot switch a check off with its own copy. A product `guard.yml` may only add to
  `harness_anonymous_allowlist` and `key_file_allowlist`.
- checks.yml `requires: central`: the harness repo's own checks. HX-SELFTEST is expected only
  when the harness runs from the checked-out repo itself, not in a product repo's run.
- `paths.source_label()` gives the harness source and version for dashboard rows
  (`owner/repo@version` from a released image, `workspace@version` otherwise).

## 2.3.0 (14 Dec 2026)

**Owners and reviewers are set up by `repo-baseline init`, not hard-coded.**

- New `repo-baseline init --repo owner/name` (interactive) and `init --config answers.toml --yes`
  (scripted, `--apply` to apply straight after). Asks for the dev lead and security owner (user or
  org team), network owner, required approvals, code owner review, last-push approval, prod
  reviewers (Enterprise note for private repos) and prevent self-review; checks read only that every
  user and team exists with write access; writes `.harness/baseline.toml`, `.harness/owners.yml`, a
  marked block in `.github/CODEOWNERS`, and replaces the role placeholders in `.harness/rollout.yml`
  and `.harness/alert-routes.yml` when present; then prints the plan. Refuses 0 approvals outside a
  test repo, and prevent self-review with a single prod reviewer.
- `owners.yml` (in the config folder): the verdict, report, PR comment and warn-gate list show the
  real owner in place of `[Dev lead]`, `[Security owner]` and `[Network owner]`.

## 2.2.0 (14 Dec 2026)

**The fix-it summary is on the `verdict` check itself; optional nightly checks that are off are
visible by name.**

- pr-gate `verdict` job: new step "Fix-it summary on this check" (`python -m harnesslib
  verdict-output`). It writes the same text as the sticky pull request comment (what blocks, where,
  how to fix it) into the verdict job summary, which is what opens from the red X, with the full
  report collapsed under it, and adds one error annotation per blocking or failed check. Display
  only: the verdict still comes from the result files. The sticky comment is unchanged. The verdict
  job gets `actions: read` for the job log links. `aggregate --no-step-summary` keeps the report
  from being written twice.
- "Not running in this repo" is one shared table (check, what it checks, why it did not run, how to
  turn it on): in the pull request comment, the verdict check output and the nightly and advisory
  watch run summaries (it replaces the one-line "Not configured" list).
- checks.yml: optional checks carry `turn_on` (how to switch them on); EST-04 and EST-05 have it.
- nightly-estate: a step "Optional checks on or off (estate.yml)" (`python -m harnesslib
  estate-switches`) names the EST-04 and EST-05 steps "on" or "OFF: not running, enable ... in
  estate.yml", so an off check is visible by name in the run. An off check still records
  NOT_CONFIGURED, never PASS.

## 2.1.0 (14 Dec 2026)

**Where the app lives is now one file, `harness/config/app.yml`; PR-03 honours suppressions.yml.**

- New `harness/config/app.yml`: `root` (default the repo root), `solution`, `global_json`,
  `nuget_config`, `infra_dir`, `test_globs`, `security_test_projects` and
  `anonymous_allowlist_file`. Paths are relative to `root`; absolute paths, `..`, unknown keys and a
  missing root, solution or nuget_config are configuration errors. This repo keeps its sample app at
  the root; the repo-specific values are marked `# TEST REPO`.
- `python -m harnesslib app-env` prints `APP_ROOT`, `APP_SOLUTION`, `APP_GLOBAL_JSON` and
  `APP_INFRA_DIR`; `harness-setup` writes them to `$GITHUB_ENV` (input `app: "false"` skips it for a
  job without the app files, such as the PR comment job's sparse checkout) and `run-local.sh` reads
  them. pr-gate (build, unit tests, security tests, Checkov, the basic-auth guard, the PR-09
  "changed global.json" test) and the nightly EST-06 restore use them. dotnet runs inside
  `APP_ROOT` so the app's `global.json` applies.
- Test projects listed in a solution in a subfolder are found (paths in a .sln are relative to it).
- EST-02 and PR-09 read the app's `global.json` and its projects only; HX-VERSIONS reads the SDK pin
  through `pinned_in: "app:global_json"`.
- PR-03 honours `suppressions.yml`: active entries with `check: PR-03` and a GHSA id are passed to
  the dependency review action's `allow-ghsas` (`python -m harnesslib dependency-review-allow`), so
  they stop applying on their expiry date.
- New self-test `tests/test_app.py`, including a guard that fails when workflows, actions, harness
  code or config name the app's location outside `app.yml` (lines marked `# TEST REPO` excepted).
- Note: dependency review compares manifests, so moving or rewriting a lock file surfaces every
  old advisory in it as new. Fix those first, or expect to add PR-03 exceptions for that pull
  request.

### Upgrading from 2.0.0

- Move `dotnet.solution`, `dotnet.global_json`, `security_test_projects` and
  `abp_anonymous_allowlist_file` from `harness/config/guard.yml` to `harness/config/app.yml`
  (`solution`, `global_json`, `security_test_projects`, `anonymous_allowlist_file`). guard.yml no
  longer reads them. `estate.yml` `dependency_rescan.solution` is gone (nothing read it).
- With the app in a subfolder, set `root` in `app.yml` and the NuGet `directory` in
  `.github/dependabot.yml` and `harness/config/updates.yml` to that folder.

## 2.0.0 (14 Dec 2026)

**Layout change: files moved, nothing else changed.** Every check, rule, rollout date and result
is the same; only paths moved. Major version because anything outside the harness that names an
old path (your own scripts, local parameter files, bookmarks) must change.

| Old path | New path |
| --- | --- |
| `harness/harnesslib/` | `harness/lib/harnesslib/` (`PYTHONPATH=harness/lib`) |
| `harness/config/gitleaks.toml` | `harness/github/pr-gate/PR-04-gitleaks/gitleaks.toml` |
| `harness/config/semgrep/efcore-raw-sql.yml` | `harness/github/pr-gate/PR-02-semgrep/rules/efcore-raw-sql.yml` |
| `harness/config/semgrep/abp-authorization.yml` | `harness/github/pr-gate/PR-05-abp-guard/rules/abp-authorization.yml` |
| `harness/config/baselines/semgrep.baseline.json` | `harness/github/pr-gate/PR-02-semgrep/semgrep.baseline.json` |
| `harness/config/baselines/checkov.baseline.json` | `harness/github/pr-gate/PR-07-checkov/checkov.baseline.json` |
| `harness/config/checkov/` | `harness/github/pr-gate/PR-07-checkov/custom-checks/` |
| `harness/SECURITY-TESTS.md` | `harness/github/pr-gate/PR-06-SEC-security-tests/README.md` |
| `azure-monitoring/snippets/disable-basic-auth.bicep` | `harness/github/pr-gate/PR-07-BASICAUTH-basic-auth-publishing/disable-basic-auth.bicep` |
| `harness/tools/advisory-watch/` | `harness/github/advisory-watch/` |
| `harness/tools/repo-baseline/` | `harness/github/repo-baseline/` |
| `azure-monitoring/` | `harness/azure/alerts/` |
| `harness/azure/main.bicep`, `main.parameters.example.json` | `harness/azure/results/` |
| `SETUP-GUIDE.md`, `BUILD-NOTES.md` | `harness/docs/` |
| `harness/report/dashboard-mockup.html` | `harness/docs/dashboard-mockup.html` |

Deleted: `harness/tools/advisory-watch/workflow-example.yml` (stale; the real workflow is
`.github/workflows/advisory-watch.yml`) and a committed local repo-baseline result file
(`out/` is now ignored).

Also in this version:

- PR-07: the iac job scans a canary Bicep file first and stops with a configuration error unless
  every harness custom Checkov check fails on it. Checkov does not complain when
  `--external-checks-dir` is wrong; the custom checks would silently stop running.
- Every repo link the harness builds (PR comment, Grafana) comes from one map,
  `harnesslib/doclinks.py`, and points at the default branch (`HEAD`), not at a row's commit,
  so links from rows older than this move do not 404.
- `harness/README.md` has named anchors (`#suppressions`, `#rollout-dates`, `#response-cards`,
  ...). References by section number are replaced and a test forbids new ones.
- New tests: paths named in workflows and scripts exist, every CODEOWNERS pattern matches a file,
  every README anchor the code names exists.

Upgrading:

- Move local, uncommitted files: `harness/azure/main.parameters.json` to
  `harness/azure/results/`, `azure-monitoring/main.parameters.json` to `harness/azure/alerts/`.
  `harness/azure/setup.env` stays. `.gitignore` covers the new paths.
- No Azure redeploy is needed. The next deploy of the alert rules updates one rule description
  (it names the new README path), which pages W-4 once: tell the on-call person first. Redeploy
  the dashboard (`harness/azure/setup.sh --only dashboard`) to get the new links.
- Dependabot: the pip job for the advisory watch moved to `/harness/github/advisory-watch`. Run
  "Check for updates" on it once after merging, or HX-VERSIONS can report it as missed.
## 1.6.0 (14 Dec 2026)

- **New check HX-SELFTEST: the harness tests itself.** A `selftest` job in `pr-gate` runs the
  harness's own test suites (`harness/tests`, the advisory watch, repo-baseline) with the
  hash-pinned dev requirements on every pull request and push. It feeds `verdict` like any other
  check, so a change that breaks the harness's code, config or paths blocks the merge. It runs
  every time, not only when `harness/` changes: a skipped check is never a pass. Nothing to
  set up; `verdict` stays the only required check.
- `harnesslib parse-junit`: reads pytest JUnit XML with the PR-06 rules (a missing suite, a
  skipped test or zero tests is a FAIL).
- New test: no hard-coded GitHub owner/repo, subscription id or resource group in harness code,
  config, workflows or the generated dashboard. Links are built from the repo the harness runs in.

## 1.5.0 (14 Dec 2026)

- **Checks that do not run because a paid feature is off are now listed.** Before, a check that
  needs Code Security or Secret Protection was dropped from the verdict when that feature was off,
  so nothing showed it. It now appears as NOT_CONFIGURED (never a pass, never blocks) with the
  reason, and the PR comment has a "Not running in this repo" table saying why and how to turn
  it on. A job that runs such a check anyway is still a configuration error.
- `mode: warn` rollout mode: always warns, never blocks; needs a note; not for PR-04 or PR-04-KEYS.
- PR comment: the Passed list is a table.

## 1.4.0 (14 Dec 2026)

- **Grafana dashboard replaces the Workbook.** The Azure dashboard is now an Azure Monitor
  dashboard with Grafana (portal > Monitor > Dashboards with Grafana; free, built in, not Azure
  Managed Grafana): `security-harness`, a `Microsoft.Dashboard/dashboards` resource deployed by
  `harness/azure/grafana/dashboard.bicep` (a module of `harness/azure/main.bicep`). Layout: stat
  tiles (open page alerts, checks failing, INFRA, warn gates due in 14 days, components behind,
  security update waiting), recent important alerts (State variable, default Open; "Sent to" per
  channel), latest status per check, then rows for PR gates, Advisories, Identity (Azure alerts),
  Versions and updates. Variables: time range, data source, subscription, workspace, repository,
  workflow, status, state. No workspace or subscription is written in `dashboard.json`, so another
  organisation can import it (SETUP-GUIDE 3.1). Generated by `grafana/build_dashboard.py`.
- `harness/azure/workbook/` is removed. Upgrading: register the `Microsoft.Dashboard` resource
  provider, redeploy `harness/azure/main.bicep` (or `setup.sh --only dashboard`), then delete the
  old Workbook "Security harness" in the resource group by hand: a deploy does not remove it.
- `setup.sh --only dashboard` deploys the dashboard alone (no rule, action group or GitHub change).
- Links: every link opens the thing it names in a new tab (GitHub run, commit, workflow, response
  card, advisory, Dependabot pull requests, release page, the Azure alert or alert rule, the
  resource's Activity log). The data source's own "View in Azure Portal" links, which opened the
  query, are switched off. Version rows now carry the component's release page in `url`.
- A folded "What the words mean" row at the top explains the status words, alert states,
  severities, page and notify, KEV, GHSA and the check id prefixes.
- Colours are set per word (Sev0 red to Sev4 grey; New red, Acknowledged orange, Closed green); an
  unlisted word is no longer green. Identity alerts: State is the current state of the newest
  alert of the rule; "Still new" replaces "Not acknowledged".
- The dashboard shows INFRA as **ERROR** (orange; the stored value stays INFRA): the check could
  not run, never a pass. Heartbeat: "Latest result" is the overall result of the newest run (it
  could come from an older run before), "Last success" the newest PASS run; the hours column is
  filled again.
- "All" in Repository, Workflow and Status now means no filter (it was the list of values, which
  dropped rows with an empty value).
- `build_dashboard.py --layout tabs` writes the same panels as Grafana tabs (schema v2). The
  default stays rows while Azure has dynamic dashboards switched off (SETUP-GUIDE 3.1).
- Team access: Reader on the dashboard and Monitoring Reader on the workspace and subscription
  (was Workbook Reader and Log Analytics Reader). SETUP-GUIDE 3.2.

## 1.3.0 (14 Dec 2026)

- Dependabot pull requests are grouped per update job: `<job>-security` (security updates, as
  soon as a fix exists, no schedule or cooldown), `<job>-minor-patch` and `<job>-major` (version
  updates, on the schedule). `open-pull-requests-limit` 5 per job.
- `harness/config/updates.yml` has a `schedule` block (daily, weekly by default, monthly): the
  one place the team changes how often version updates arrive. WF-01 and HX-VERSIONS fail with
  the value to set when `.github/dependabot.yml` does not follow it or lacks a group.
- Auto-merge judges a grouped pull request by every dependency in it: a `<job>-major` group, or a
  group with any major or unknown update, is never auto-merged.
- HX-VERSIONS ties group pull requests to their job by group name, shows the kinds of open pull
  requests per job, and takes its run and pull request age limits from the schedule.
- Harness updates vs app updates: harness jobs (Actions, harness pip, scanner images) always on;
  app jobs (nuget, npm) are `kind: app` with `app_version_updates: off` by default
  (`open-pull-requests-limit: 0`) and grouped security updates that are never auto-merged.
  HX-VERSIONS does not report a missed run for an app job whose version updates are off.
- The npm job (was `npm-web`) covers `**/*` with exclude-paths, so it needs no project paths.
  HX-VERSIONS fails when a manifest in the repo is covered by no dependabot.yml entry.
- A replaced group pull request keeps its age (HX-VERSIONS follows the chain of closed ones).
- Reader tokens: EST-07 also uses `BASELINE_TOKEN` (one token serves every reader); whitespace
  around a token secret is removed; a rejected secret is INFRA with what to do (HX-VERSIONS
  token rows were FAIL), never an exception name.

## 1.2.0 (14 Dec 2026)

Azure part, tested by a full teardown and rebuild in a test subscription.

- **One setup script.** `harness/azure/setup.sh` does Azure stages A to E (workspace, Activity Log
  and Entra exports, action groups and rules, GitHub identity and federated credential, table,
  DCR, Workbook, escalation, GitHub environment and variables). It asks for what varies, saves the
  answers in the gitignored `setup.env`, prints a plan, and runs with `--config F --yes` without
  questions. `--dry-run` and `--teardown`. `SETUP-GUIDE.md` part 2 gives the same steps by hand.
- **Column names.** Azure custom tables reserve `title` and `latest`. The sink sends `alert_title`
  and `latest_version`; the table and DCR declare them and the DCR transform is plain `source`.
  The run archive and the payload contract keep `title`. Redeploy `harness/azure/main.bicep`.
- **No `None` values.** The sink leaves out keys whose value is None, so the column is null.
- **One frequency setting.** `evaluationFrequencyMinutes` (5, 10 or 15) in both templates builds
  every rule's frequency and its `ingestion_time()` lookback. Missed-run windows cover their
  lookback (12 hours, 2 days) and resolve themselves.
- **Workbook tabs.** Overview, PR gates, Advisories, Identity (Azure alerts), Versions and
  updates, as in the mockup, with the State filter on recent alerts. Built only by
  `build_workbook.py`.
- **OIDC subject.** repo-baseline `oidc` reads the exact subject prefix from GitHub (immutable
  subjects `repo:<owner>@<id>/<repo>@<id>`); `--subject-only` for scripts.
- **Labels.** repo-baseline creates and verifies every label `.github/dependabot.yml` uses.
- **Token permissions.** A 403 caused by the token is INFRA naming the fine-grained permission to
  add, never a FAIL.
- Retention default 30 days (included in the ingestion price). `harness/azure/main.parameters.json`
  is now `main.parameters.example.json`: copy it, do not edit it.

## 1.1.0 (14 Dec 2026)

**Fix-it pull request comment.** New `pr-gate` job `PR comment (fix-it summary)` (pull requests
only, after `verdict`). One sticky comment per pull request (marker `<!-- harness-verdict -->`):
the verdict, a table of the blocking checks with what is wrong, where and how to fix it, links to
each job's log, the checks that could not run, and, collapsed, the warn-only and passed checks.
Fix text from the new `harness/config/fix-hints.yml`. Failed tests show their assertion message
(first 300 characters, secret-looking values masked). Dependabot pull requests get update
wording. Fork pull requests get the job summary only. Permissions: `actions: read`,
`pull-requests: write`; no secrets. It does not change any check result.

Findings files now also carry the rule id, the test name, the masked assertion message and, for
NuGet Audit, the package, version, advisory and severity. Annotations and the verdict summary
are unchanged.

## 1.0.0 (14 Dec 2026)

First versioned release. What it holds:

**PR gate** (`pr-gate`, required check `verdict`). Gitleaks on the commit range and the tree, and
key container files (PR-04, PR-04-KEYS). Semgrep CE with `p/csharp`, `p/secrets` and the harness
rules, and the ABP guard (PR-02, PR-05). Build with NuGet Audit and the .NET security analysers
(PR-01, PR-01-CA, PR-01-MED). xUnit unit tests (PR-06). Security tests T01 to T04 in their own job
(PR-06-SEC). Checkov and the basic-auth guard on `infra/` (PR-07, PR-07-BASICAUTH). .NET SDK
currency (PR-09). Workflow hardening (WF-01). Dependency review in Tier 1 (PR-03). Each scan job
shows its own status with the verdict's rules; the verdict reads result files only.

**Result contract.** Each check writes INFRA first and its final result last. PASS only when
PASSED equals TOTAL. A skip is not a pass. A missing result blocks. Rollout modes per gate
(`block`, `block-new`, `warn-until`). Suppressions and dated baselines with expiry (HX-POLICY).

**Advisory watch** (every 4 hours). CISA KEV, Fortinet PSIRT, MSRC, .NET, ASP.NET Boilerplate
and the GitHub Advisory Database against the stack manifest.

**Nightly estate.** EST-01 KEV sweep, EST-02 .NET currency, EST-06 dependency rescan, EST-07
GitHub alerts, GH-BASELINE repo settings, AW-HEARTBEAT, optional EST-04 and EST-05.

**Versions and updates** (new in this release):
- `harness/VERSION` and this changelog; the version shows in every report and dashboard.
- `harness/versions.yml`: inventory of every component the harness runs, how it is pinned and
  what updates it. A test and HX-VERSIONS fail when a workflow uses something not listed.
- Scanner images moved into one-line Dockerfiles under `harness/images/<tool>/`; the workflows
  read the pin from there.
- Dependabot: docker (scanner images), pip for the advisory watch and npm for the MVC app's
  JavaScript packages added; a 7-day cooldown on every update job.
- Nightly check HX-VERSIONS: every Dependabot job ran in 8 days, pins against the latest
  releases, waiting security fixes, old update pull requests, reader token expiry.
- EST-07 asks for `vulnerability-alerts: read` on the job token; `ESTATE_READER_TOKEN` stays
  the fallback.
- `harness/config/updates.yml`: optional auto-merge per update job (off by default; never for
  major updates or scanner images) and the Semgrep rule source (`live`; `vendored` not yet
  implemented). Workflow `dependabot-auto-merge`. repo-baseline checks "Allow auto-merge".
- repo-baseline sets and verifies the tier variables `HARNESS_SECRET_PROTECTION` and
  `HARNESS_CODE_SECURITY` from `tier` (on for a public repo, where the features are free).
- Dashboard and Workbook: a "Versions and updates" page.

**Notify and dashboards.** Teams, Azure Monitor (`HarnessResults_CL`), heartbeat, the Workbook and
the self-contained offline dashboard.
