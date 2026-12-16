# To test: what has not been proven live

Proven on the test setup: every PR gate on real pull requests (19 fire drills, including planted
secrets, SQL injection, vulnerable packages, a forged result file and an unsafe workflow), the
nightly and the advisory watch on a product repo's default branch with rows in Azure, alert rules,
SMS and voice paging, escalation to the backup, all 20 panel queries of the 3.2 Grafana dashboard
(the three 3.3.0 dashboards are item 23), a clean teardown and
rebuild with `setup.sh`, a docs-only install into a new resource group, the Full security scan on
this repo (clean, and with planted findings), and the local secret hook with Gitleaks 8.30.1.
The items below are covered only by unit tests, or not at all. Build work is in
[TODO.md](TODO.md); licences and access in [TO-CONFIGURE.md](TO-CONFIGURE.md).

Updated for 3.3.1 (December 2026).

## Not yet proven

| # | What | Why not tested yet | How to test |
|---|---|---|---|
| 1 | **Private repo without Code Security**: PR-03 shows as "Not running in this repo" | The test repos are public, so Code Security is on | On the private repo before buying, open a pull request and read the comment |
| 2 | **Private harness repo**: callers reach the reusable workflows and pull the harness image | Never run with both repos private | Make a copy of the harness private, grant Actions and package access, run the gate in a private product repo, and run a release from the private copy (`attestation: unavailable` with a reason) |
| 3 | **Repo baseline on a private repo on the Team plan** | Only applied to public test repos | `repo-baseline plan`, then `--apply`, then the nightly GH-BASELINE |
| 4 | **Setup in a different tenant, by a person new to it**, from the docs only | The rebuild and the second install were in the same test tenant | Follow SETUP-GUIDE from scratch; note every step that was unclear |
| 5 | **`setup.sh --add-repo` and a second install in one subscription** | Covered by dry runs and unit tests only | Connect a second repo to one install; then a second install next to the first, and check neither moves the other's exports or pages. Note each repo's `AZURE_*` variables before and after (setup must stop on values it did not write). Silence one repo's watch and see its own missed-run alert while the other keeps sending rows |
| 6 | **Teams notifications** end to end | No Teams channel connected | Connect the webhook, fail a check on the default branch, then fix it and see the RESOLVED message. Also make the first post fail (a wrong URL for one run) and see it arrive once on the retry |
| 7 | **The code scanning ruleset rule blocks a merge, live** | CodeQL flagged the planted SQL injection in a drill, but the merge was held before the rule existed (3.1.3), for a reason not pinned down | With Code Security on, plant a CodeQL finding and confirm the merge box names the code scanning rule |
| 8 | **Grafana "All" filter** | Checked against the Grafana source, not live | Pick All on each filter and compare row counts |
| 9 | **Grafana panels with no data yet** (pages sent, advisory matches, suppressions, pinned components needing attention) and the portal links (alert, rule, Activity log) | No matching rows existed; links checked by building the URLs | After the first real page, advisory and suppression, check each panel and click each link type once |
| 10 | **Fork pull requests**: the comment falls back to the job summary | No fork pull request was opened | Open a pull request from a fork |
| 11 | **Gate date flip**: a warn gate starts blocking on its date | Unit tests only | Set a date to tomorrow on a test branch, re-run the next day |
| 12 | **Dependabot auto-merge** | Off by default | Turn it on for one harness job in `updates.yml`, wait for an update |
| 13 | **Dependabot bumps the harness pin** in a product repo (SHA and `# vX.Y.Z` together) and the gate comment on that pull request (marked VERIFY) | No harness release has been published since the product install | After the next release, wait for the `github-actions` job and read the pull request and its comment; the next nightly's HX-VERSIONS is PASS on the release commit |
| 14 | **App Dependabot version updates, default weekly** (3.3.1) | The test app ran with `app_version_updates: off`; a grouped app update pull request appeared while version updates were set to 0 (it carried a security fix). The new default (weekly, up to 3 pull requests per ecosystem) was not run live | On a product repo with the default, watch the next weekly run: version pull requests open (at most 3 per ecosystem) next to the security groups. On a test app with `app_version_updates: off`, only security groups should open |
| 15 | **Code owner review with two real people** | Every test so far had one person in both roles | With two owners, open a pull request touching `.github/` and `.harness/` and confirm it needs the other's approval. With the second writer added, a `single_maintainer` baseline turns GH-BASELINE FAIL |
| 16 | **Sign-in alerts** | No sign-in rule exists yet (row 19 of [TODO.md](TODO.md)) and they need Entra ID P1 | After both, a test sign-in from a new location |
| 17 | **EST-04 FortiGate diff on a real backup** | Tested with sample files only | After the backup blob exists, change a setting and wait for the nightly. Also: a multi-VDOM backup (ERROR until read), a renamed section (ERROR `watched_section_missing`), and two backups between runs (TODO row 21) |
| 18 | **Local secret hook on Windows** (Git for Windows, and the MSBuild snippet in Visual Studio) | Tested on macOS and Linux, and the snippet with the .NET SDK on Linux | On a Windows clone: build once, check `git config core.hooksPath`, stage a fake key and commit |
| 19 | **Full security scan on a real app** with a long history and many branches | Run on this repo only (about 75 commits) | Run it on the product repo; check the run time, the branch and tag columns and the counts against the first default-branch gate run |
| 20 | **Items marked "verify while building"** | Could not be tested read-only | See [ROADMAP-3.3.md](ROADMAP-3.3.md), section "Verify while building" |
| 21 | **Draft mode on a real pull request** | Proven with unit tests and reproducers (a pull_request simulation) only; the release suite's live drills cover it once recorded | On the product repo with the 3.3.0 callers: a draft with a planted secret (blocked in the draft), a draft with a failing unit test (not run in the draft, caught when marked ready, cannot merge), and the billed minutes of a draft run against a full run |
| 22a | **The two-step release from the public repo** (3.3.0): preflight, build under `rc-<commit>`, SBOM and provenance attestations, the version tag added last, publish with `releasecheck verify` and the `ref.txt` and SBOM assets | Covered by unit tests on a fixture repo and read-only dry runs; the 3.3.0 release (tag v3.3.0) was the first live run; the 3.3.1 release is the second (a failed run burns the version, so the next is 3.3.2) | Run the release by the procedure in the harness README and the checklist in [TESTING.md](TESTING.md), and verify the image with `gh attestation verify` |
| 22b | **A release with `attestation: unavailable` from a private repo** | Unit tests only, until the hand-over | At hand-over: set `attestation: unavailable` with a reason, run both steps, check the `attestation` row is NOT_CONFIGURED and the release notes say "Not attested" |
| 22c | **Not tested, no plan for it**: an attested release from a private repo (needs GitHub Enterprise Cloud), immutable releases, and the `harness-release` approval (required reviewers) on a private repo | The owner has no Enterprise plan | Only if the plan changes |
| 22d | **The v3.3.0 attestations still verify after the harness repo goes private** | Not reached yet | At hand-over, from a product repo: `gh attestation verify` on the pinned image |
| 23 | **Collectors and the three dashboards on a live workspace** (3.3.0) | Queries were parsed against an empty table of the 3.3.0 shape, not run on real rows | After the Azure upgrade to schema 3 (the test install is upgraded before the tag): each panel shows data where rows exist, header links open the other dashboards |
| 24 | **W-4b and W-4c silent-source rules, the main-verdict-missing rule** (3.3.0) | Run read-only against a workspace with fixtures, never fired live | Stop the Entra export in a test install, or kill a pr-gate verdict on main, and see the alert. First, after setup: one Activity Log event and one audit event arrive in the workspace (SETUP-GUIDE 2.11), so W-4b and W-4c resolve |
| 25 | **GH-ACCESS first night, the marker and a later change** (3.3.0) | Live read-only run with an admin token, not with `BASELINE_TOKEN` on the nightly | First nightly after the upgrade shows BASELINE (no Teams post); the second night without `baseline_recorded_at` is FAIL `baseline_marker_missing`; commit the marker, then add a collaborator and see the finding the next night. Known limit: someone who can delete both Actions caches and workflow runs can still make a night look like the first; the committed marker is the only full guard (TODO 30) |
| 26 | **3.3.1 live checks owed** | Written from reading and fakes; no live run yet | (a) The nightly's job token can read `GET /repos/{repo}/activity` (GH-GATEPROOF; proven only with the owner's own token; GitHub documents Contents: read). (b) A Dependabot auto-merge armed with the job token shows the actor `github-actions[bot]` in the activity list and has no push run (the GH-GATEPROOF exception relies on it). (c) Drill D19: does GitHub let a pull request with a fake "Final verdict" from another branch merge (a `[skip ci]` head; a deleted red run)? (d) `PUT environments` accepts `can_admins_bypass: false` on the owner's plan. (e) NuGet with a local-folder-only package source and no nuget.org audit source: the static guard fails closed, but the real behaviour was not run. (f) The portal links built with tenant and subscription (alerts list, activity log, Entra audit log), and the dashboard table heights, on the fresh install. (g) On the first PRIVATE repo: the nightly's job token (`pull-requests: read`) reads `GET /repos/{repo}/issues/{n}/events` of a merged pull request (GH-GATEPROOF PASS, no `github_api_error` naming `/issues/`); the D19c sitting runs on a public test repo, which answers this read whatever the token, so it does not prove it. If it is 403, add `issues: read` (TODO.md row 45). (h) Drill D19 (c): a pull request retargeted from a fake base to main is BLOCKED, and GH-GATEPROOF names it |

## Proven since the first list

| Was | Result |
|---|---|
| CodeQL on the planted SQL injection | CodeQL flagged `cs/sql-injection` in a drill (item 7 is what remains) |
| Nightly and advisory watch after the folder move | Both ran green on the product repo with rows in Azure |
| Setup in a different subscription | A docs-only install into a new resource group was done (item 4 narrowed to another tenant, by a new person) |
| Grafana queries | 20 of 20 panel queries ran without error (items 8 and 9 are what remains) |
