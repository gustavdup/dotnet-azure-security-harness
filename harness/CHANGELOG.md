# Harness changelog

The harness version is the one line in `harness/VERSION` (semver). Every job summary, verdict,
history record and dashboard shows it. Add an entry here with every change, newest first.

- **Patch** (1.0.x): a fix that changes no setting and no check result on a clean repo.
- **Minor** (1.x.0): a new check, option or dashboard page. Existing settings keep working.
- **Major** (x.0.0): the team must change a setting, a secret or a repo setting to keep it working.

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
