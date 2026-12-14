# Harness changelog

The harness version is the one line in `harness/VERSION` (semver). Every job summary, verdict,
history record and dashboard shows it. Add an entry here with every change, newest first.

- **Patch** (1.0.x): a fix that changes no setting and no check result on a clean repo.
- **Minor** (1.x.0): a new check, option or dashboard page. Existing settings keep working.
- **Major** (x.0.0): the team must change a setting, a secret or a repo setting to keep it working.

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
