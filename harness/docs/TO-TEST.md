# To test: what has not been proven live

Proven on the test setup: every PR gate on real pull requests (13 fire drills, including planted
secrets, SQL injection, vulnerable packages, a forged result file and an unsafe workflow), the
nightly and the advisory watch on a product repo's default branch with rows in Azure, alert rules,
SMS and voice paging, escalation to the backup, all 20 Grafana panel queries, a clean teardown and
rebuild with `setup.sh`, a docs-only install into a new resource group, the Full security scan on
this repo (clean, and with planted findings), and the local secret hook with Gitleaks 8.30.1.
The items below are covered only by unit tests, or not at all. Build work is in
[TODO.md](TODO.md); licences and access in [TO-CONFIGURE.md](TO-CONFIGURE.md).

Updated for 3.3.0 (December 2026).

## Not yet proven

| # | What | Why not tested yet | How to test |
|---|---|---|---|
| 1 | **Private repo without Code Security**: PR-03 shows as "Not running in this repo" | The test repos are public, so Code Security is on | On the private repo before buying, open a pull request and read the comment |
| 2 | **Private harness repo**: callers reach the reusable workflows and pull the harness image | Never run with both repos private | Make a copy of the harness private, grant Actions and package access, run the gate in a private product repo |
| 3 | **Repo baseline on a private repo on the Team plan** | Only applied to public test repos | `repo-baseline plan`, then `--apply`, then the nightly GH-BASELINE |
| 4 | **Setup in a different tenant, by a person new to it**, from the docs only | The rebuild and the second install were in the same test tenant | Follow SETUP-GUIDE from scratch; note every step that was unclear |
| 5 | **`setup.sh --add-repo` and a second install in one subscription** | Covered by dry runs and unit tests only | Connect a second repo to one install; then a second install next to the first, and check neither moves the other's exports or pages |
| 6 | **Teams notifications** end to end | No Teams channel connected | Connect the webhook, fail a check on the default branch, then fix it and see the RESOLVED message |
| 7 | **The code scanning ruleset rule blocks a merge, live** | CodeQL flagged the planted SQL injection in a drill, but the merge was held before the rule existed (3.1.3), for a reason not pinned down | With Code Security on, plant a CodeQL finding and confirm the merge box names the code scanning rule |
| 8 | **Grafana "All" filter** | Checked against the Grafana source, not live | Pick All on each filter and compare row counts |
| 9 | **Grafana panels with no data yet** (pages sent, advisory matches, suppressions, pinned components needing attention) and the portal links (alert, rule, Activity log) | No matching rows existed; links checked by building the URLs | After the first real page, advisory and suppression, check each panel and click each link type once |
| 10 | **Fork pull requests**: the comment falls back to the job summary | No fork pull request was opened | Open a pull request from a fork |
| 11 | **Gate date flip**: a warn gate starts blocking on its date | Unit tests only | Set a date to tomorrow on a test branch, re-run the next day |
| 12 | **Dependabot auto-merge** | Off by default | Turn it on for one harness job in `updates.yml`, wait for an update |
| 13 | **Dependabot bumps the harness pin** in a product repo (SHA and `# vX.Y.Z` together) and the gate comment on that pull request (marked VERIFY) | No harness release has been published since the product install | After the next release, wait for the `github-actions` job and read the pull request and its comment |
| 14 | **App Dependabot updates stay off** | A grouped app update pull request appeared while version updates were set to 0 (it carried a security fix) | Watch the next weekly run; only security groups should open for the app |
| 15 | **Code owner review with two real people** | Every test so far had one person in both roles | With two owners, open a pull request touching `.github/` and `.harness/` and confirm it needs the other's approval |
| 16 | **Sign-in alerts** | No sign-in rule exists yet (scheduled for 3.4, [ROADMAP-3.4.md](ROADMAP-3.4.md) item 1) and they need Entra ID P1 | After both, a test sign-in from a new location |
| 17 | **EST-04 FortiGate diff on a real backup** | Tested with sample files only | After the backup blob exists, change a setting and wait for the nightly |
| 18 | **Local secret hook on Windows** (Git for Windows, and the MSBuild snippet in Visual Studio) | Tested on macOS and Linux, and the snippet with the .NET SDK on Linux | On a Windows clone: build once, check `git config core.hooksPath`, stage a fake key and commit |
| 19 | **Full security scan on a real app** with a long history and many branches | Run on this repo only (about 75 commits) | Run it on the product repo; check the run time, the branch and tag columns and the counts against the first default-branch gate run |
| 20 | **Items marked "verify while building"** | Could not be tested read-only | See [ROADMAP-3.3.md](ROADMAP-3.3.md), section "Verify while building" |
| 21 | **Draft mode on a real pull request** (3.2.1) | Proven with unit tests and reproducers (a pull_request simulation) only | On the product repo with the 3.2.1 callers: a draft with a planted secret (blocked in the draft), a draft with a failing unit test (not run in the draft, caught when marked ready, cannot merge), and the billed minutes of a draft run against a full run |
| 22 | **The two-step release** (3.3.0): preflight, build, SBOM and provenance attestations, publish with `releasecheck verify` | Covered by unit tests on a fixture repo and read-only dry runs; the first live run is the 3.3.0 release itself | Run the release by the procedure in the harness README and verify the image with `gh attestation verify` |
| 23 | **Collectors and the three dashboards on a live workspace** (3.3.0) | Queries were parsed against an empty table of the 3.3.0 shape, not run on real rows | After the Azure upgrade to schema 3: each panel shows data where rows exist, header links open the other dashboards |
| 24 | **W-4b and W-4c silent-source rules, the main-verdict-missing rule** (3.3.0) | Run read-only against a workspace with fixtures, never fired live | Stop the Entra export in a test install, or kill a pr-gate verdict on main, and see the alert |
| 25 | **GH-ACCESS first night and a later change** (3.3.0) | Live read-only run with an admin token, not with `BASELINE_TOKEN` on the nightly | First nightly after the upgrade shows BASELINE (no Teams post); add a collaborator and see the finding the next night |

## Proven since the first list

| Was | Result |
|---|---|
| CodeQL on the planted SQL injection | CodeQL flagged `cs/sql-injection` in a drill (item 7 is what remains) |
| Nightly and advisory watch after the folder move | Both ran green on the product repo with rows in Azure |
| Setup in a different subscription | A docs-only install into a new resource group was done (item 4 narrowed to another tenant, by a new person) |
| Grafana queries | 20 of 20 panel queries ran without error (items 8 and 9 are what remains) |
