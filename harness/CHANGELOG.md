# Harness changelog

The harness version is the one line in `harness/VERSION` (semver). Every job summary, verdict,
history record and dashboard shows it. Add an entry here with every change, newest first.

- **Patch** (1.0.x): a fix that changes no setting and no check result on a clean repo.
- **Minor** (1.x.0): a new check, option or dashboard page. Existing settings keep working.
- **Major** (x.0.0): the team must change a setting, a secret or a repo setting to keep it working.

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
   `notify_escalation` from `harness/templates/settings/alert-routes.yml`.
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

- Repo renamed from `harness-sample`; links, the setup guide and the Azure federated credential of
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
