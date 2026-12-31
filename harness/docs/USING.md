# Security harness: how to use it

The usage half of the **Setup and usage guide**. It is for anyone on the team: a developer opening a
pull request, the person on call, the dev lead who owns the settings, and whoever installs or
upgrades the harness. The setup half is [SETUP-GUIDE.md](SETUP-GUIDE.md); on the local page it is one
journey in order (0 before you start, 1 GitHub, 2 Azure, 3 prove it works, 4 day to day, 5 upgrades),
built from `harness/setup-guide/journey.json` and `harness/azure/setup-questions.json`; every check is
in [CHECKS.md](CHECKS.md).

Three ways to read it, all from the same text:

- the local page `harness/setup-guide/index.html` (open it from disk; it works offline and sends
  nothing anywhere);
- in Claude Code, `/harness-setup` followed by a question ("how do I add a suppression?"), which
  answers from this file and the setup guide and names the section;
- this file on GitHub.

The page and the skill need the harness repo: clone it (read access is enough), or read this file on
GitHub at the release your repo is pinned to
(`https://github.com/<owner>/dotnet-azure-security-harness/blob/vX.Y.Z/harness/docs/USING.md`, the version
is in the `# vX.Y.Z` comment of your callers). The pull request comment's "how to read this" link
opens this guide there. In Claude Code, open a terminal in your clone of the harness repo, run
`claude`, then type `/harness-setup how do I ...?`.

On the local page every heading has an anchor: `#use-` for this file, `#setup-` for the setup guide,
`#checks-` for the checks reference, `#ref-` for the operator reference, `#step-<id>` for a setup step,
`#card-<name>` for a response card and `#check-<ID>` for a check, followed by GitHub's anchor of the
heading. Example: `harness/setup-guide/index.html#use-handling-a-false-positive-the-suppression-lifecycle`.

The deep reference for each topic is the operator guide, [harness/README.md](../README.md). This guide
says what you need to know and do, and links there for the detail. Role names in square brackets
stand for people: `[Dev lead]`, `[Security owner]` and `[Network owner]` are named per repo by
`repo-baseline init` in `.harness/owners.yml`; `[On call]` is whoever holds the numbers in `PAGE_SMS`
(or `CALL_SMS`, `CALL_VOICE`, `TEXT_SMS` when each paging level reaches other people; Azure setup); `[Entra admin]` is not recorded in any file, so name that person at the hand-over.

## 1. Overview: architecture and data flow

The harness has three places where things run.

| Where | What runs there | Who owns it |
| --- | --- | --- |
| The **harness repo** (this repo) | The reusable workflows, the harness code (the Python package `harnesslib`, shipped as a container image pinned by digest), the Azure templates and `setup.sh`, the templates a product repo copies, the docs. It also runs the three estate jobs once for every repo | [Security owner] and [Dev lead] (CODEOWNERS) |
| Each **product repo** | Seven short caller workflows (pinned to a harness release; two more, `self-improve.yml` and `self-improve-pr.yml`, only when the team switches self-improvement on), the settings folder `.harness/`, its own security tests | The product team |
| **Azure** (optional) | The results table `HarnessResults_CL`, the alert rules, the action groups that page, the four dashboards, the Azure and Entra starter kit | The Azure admin; the Azure and Entra part is the team's after install |

How data moves:

1. A workflow run in GitHub (gate, nightly, watch, estate job) writes its results to files, decides a
   verdict and uploads a **run archive** artefact. Pull request runs get no secrets and no cloud
   identity, so nothing leaves GitHub from a pull request except the pull request comment.
2. On the default branch, and in the scheduled jobs, the `notify` step sends each alert to its route
   (`.harness/alert-routes.yml`): a Teams post through `TEAMS_WEBHOOK_URL`, and a row in Azure
   (`HarnessResults_CL`) through the data collection rule, signed in with the GitHub identity
   `id-<stem>-github` (OIDC, no stored secret). Optional heartbeat pings go to UptimeRobot.
3. In Azure, alert rules read those rows and the Azure and Entra logs (Activity Log, Entra audit
   logs, optionally sign-in or VPN logs), and send pages (SMS and voice) or notices (e-mail, Teams)
   through the action groups. The dashboards read the same tables.

What leaves GitHub: result rows (check id, result, short detail, repo, run link, harness version; never
a secret value, never source code), Teams cards with the same text, heartbeat pings. What leaves Azure:
the SMS, voice and e-mail alerts, and Teams posts from the Teams Logic App. The harness never sends code,
tokens or contact details anywhere else. Advisory feeds (CISA KEV, Fortinet PSIRT, MSRC, .NET, ASP.NET Boilerplate, the
GitHub Advisory Database; NVD off by default) are only read.

Without Azure the harness still runs the full gate, the nightly and the watch, with Teams posts, job
summaries, run archives and an offline HTML dashboard; there is no SMS, voice or escalation, and a page
is a Teams post marked `[PAGE]`.

**Self-improvement (4.0.0, off by default).** The harness can also find its own gaps and breakages
(a file type no check covers, a Dependabot pull request that breaks the build, a check that keeps
reporting ERROR, a flaky test, a missed drill), open one issue per gap, have an AI write the fix in a
draft pull request, run the full gate on it until it is green, have an AI review it, and only then
ask people to review. It never merges, never approves and never changes settings or rulesets, and a
bot pull request can never weaken a check (HX-BOTPR). It does nothing until a repo admin switches it
on for that repo: [section 31](#31-self-improvement-the-harness-finds-and-fixes-its-own-gaps). With
self-improvement on, AI providers (GitHub Copilot, Anthropic, or Claude in Microsoft Foundry) receive
the parts of the repo a task needs, only after the team's written data approval.

## 2. Day-to-day developer workflow

### Opening a pull request: what the gate does

1. Open the pull request as a **draft** (Create draft pull request). Each push runs the quick checks:
   secrets and key files, Semgrep, the workflow and policy guards. The caller reports **Draft verdict**.
2. Fix what it finds (the pull request comment says what, where and how).
3. Mark it ready for review (`gh pr ready`). The full gate runs and reports **Final verdict**, the only
   required check. Every later push runs the full gate again.
4. Merge when "Final verdict" is green and the reviews the ruleset asks for are in.

Coding agents follow the same rule. Since 4.0.0 `python -m harnesslib agents-md --write` writes the
harness's agent instructions (these draft rules, how the repo builds and tests, what the gate checks
and the paths an agent may not change) into `AGENTS.md` ([Agent instructions](#agent-instructions-agents-md));
where it is not run, paste `harness/templates/agents/draft-pull-requests.md` (the file
`draft-pull-requests.md`) into `AGENTS.md`, `CLAUDE.md` or the Copilot instructions. Details:
[SETUP-GUIDE 1.13](SETUP-GUIDE.md#113-work-in-drafts-mark-ready-to-merge).

A pull request by an agent or a bot (an author of type Bot, or a login in the repo variable
`HARNESS_AGENT_LOGINS` or `HARNESS_FULL_DRAFT_AUTHORS`) always gets the full gate, as a draft too,
and HX-BOTPR judges it ([Agent pull requests and HX-BOTPR](#agent-pull-requests-and-hx-botpr)).

### Gate modes

Which checks run on a pull request, and which verdict it reports:

| Mode | When | What runs | Reports |
| --- | --- | --- | --- |
| **light gate** | A draft pull request (the caller passes `draft-quick-checks: true`), or a pull request into a branch that is not the default branch and is not listed in `HARNESS_GATE_BRANCHES`; never an agent pull request | The quick checks only: secrets and key files (PR-04, PR-04-KEYS), Semgrep (PR-02, PR-02-HX, PR-05), the workflow and policy guards (PR-09, WF-01, WF-02, HX-SUPPRESS, HX-BOTPR, HX-POLICY, HX-RESULTS). Other rows read "not run: draft" or "not run: light" | **Draft verdict** (green or red), never a pass |
| **full gate** | A pull request that is not a draft, into the default branch or a branch in `HARNESS_GATE_BRANCHES`; every push to the default branch; every agent pull request (author of type Bot, or a login in `HARNESS_AGENT_LOGINS` or `HARNESS_FULL_DRAFT_AUTHORS`), draft or not, whatever its base | Every check of the pull request gate | **Final verdict** (into the default branch, or a push); **Branch verdict** (into another listed branch: same checks and report, but it can never satisfy the default branch's ruleset) |

After the gate, the caller's `integrity-verdict` job reports the second required check: **Integrity
verdict (base checked)** (**Branch integrity verdict (base checked)** into another branch, **Draft integrity verdict (base checked)** on a draft). It
fails with "not run: fix the gate first" when the gate did not pass
([`addon-integrity.yml`](#addon-integrityyml), [INTEGRITY.md](INTEGRITY.md)).

Then, on a ready pull request whose gate passed, the caller's `beta` job runs the **beta checks**
(4.0.0-beta.7, [`beta.yml`](#betayml)): checks an agent built, which only warn until a person graduates
them to the gate. Its check "Beta checks / Beta checks (beta)" is never required and never changes a
verdict. It is skipped when there is no beta check to run, which is always the case in a product repo on
the stable channel.

The first job of every run, "Gate mode (light or full)", says which mode ran and why ("full: agent
pull request (author X)" for an agent). The light gate cannot be switched off: every pull request into
any branch gets at least the secret check. The mode comes from GitHub's event payload (the author's
login and type, the draft flag, the base branch), never from the pull request's content, labels,
branch name or title.

Each check then has a **rollout mode** in `.harness/rollout.yml`, which decides whether a finding
blocks:

| Rollout mode | Meaning |
| --- | --- |
| `block` | A finding blocks. The default for every gate not listed |
| `block-new` | A new finding blocks; findings in a dated baseline warn until `backlog_blocks_from`, then block too |
| `warn-until` (`warn-until:YYYY-MM-DD`) | Warns before the date, blocks from 00:00 on it. At most 90 days ahead |
| `warn` | Always warns, never blocks. Only for PR-09, PR-01-MED, PR-01-CA, PR-06, EST-04, EST-05, HX-COVERAGE and HX-FLAKY, with a note |

The lock table limits these: secrets, injection rules, gate wiring, the agent guard (HX-BOTPR), the
self-improvement health check (HX-SELFIMPROVE) and the estate checks always `block`. The table and
every rule: [README, rollout dates](../README.md#rollout-dates).

**A pull request cannot loosen a mode for itself** (4.0.0-beta.6, for a product repo with its settings
in `.harness/`; the harness repo itself is not covered, see the README). A failing check is decided with
the base commit's mode and with the pull request's mode, and it blocks if either blocks. A pull
request that moves a date later, sets `warn` or `block-new`, or removes an entry, together with any
other change, is therefore judged with the old mode; the new one counts from the next pull request
after it merges. A stricter mode applies at once. A pull request that changes only
`.harness/rollout.yml` is judged with its own modes, because it changes no code. So put a relaxation
(or a renewed date) in a pull request of its own. The comment's first lines name every loosening, for
example "This pull request loosens PR-06 (block -> warn-until:2027-03-01). The change counts from the
next pull request after this one merges. This run judged PR-06 with the base mode.", and for a
rollout-only pull request "... It adds no finding, so this run used the new modes. A code owner must
review it."

**The 4.0.0 checks start in warn mode.** The shipped `rollout.yml` sets PR-01-JS (npm audit), PR-10
(the app starts) and PR-11 (licences) to `warn-until:2027-01-21`. Before that date, change PR-01-JS
and PR-11 to `block-new` (new findings block; build-only packages and unknown licences keep warning):
a `warn-until` past its date is `block`, which would also block those. PR-10 is meant to block from
its date. HX-BOTPR, EST-10 and HX-SELFIMPROVE block; HX-COVERAGE and HX-FLAKY are reports (`warn`). A
`rollout.yml` that does not list a 4.0.0 check yet gets warn for HX-COVERAGE and HX-FLAKY and
`block-new` for PR-01-JS and PR-11, so an older settings folder does not turn red on the reports.

### Switching one check off (`enabled: false`)

A team can switch one check off for its repo, visibly, in `.harness/rollout.yml` (4.0.0), instead of
a mode:

```yaml
gates:
  PR-06: { enabled: false, owner: "[Dev lead]", note: "No unit test project yet; issue #12" }
```

`owner` and `note` are required and no mode goes with it. Every run then lists the check under "Not
running in this repo" (status NOT_RUN, reason `switched_off`, with the owner and note), never as a
pass. The switch is read from the base commit: a pull request that switches a check off is still
judged by that check, in the mode the base commit gave it (a check that warned there still only
warns; `block` when the base cannot be read), and the switch counts from the next pull request. This
holds even when the pull request changes only `rollout.yml` (4.0.0-beta.6: the rollout-only exception
for modes does not apply to `enabled: false`).

What can never be switched off (a configuration error that lists every problem at once): the secrets
checks (PR-04, PR-04-KEYS), the workflow hardening checks (WF-01, WF-02, HX-SUPPRESS, HX-BOTPR), the
build (PR-01, PR-01-CA), every check the lock table makes always block or whose new findings always
block, and every harness check (`HX-*`). Only a check that may warn for ever, or is optional in
`checks.yml`, can be switched off: today PR-01-MED, PR-06, PR-09, PR-07-BASICAUTH, the advisory
watches (`repo-watch`, `estate-watch`), EST-04, EST-05 and the optional 4.0.0 checks (PR-01-JS,
PR-10, PR-11, EST-10).

### Reading a verdict and the report

Start with the pull request's checks list. The job that found the problem is red; a job whose check is
still in warn mode stays green with a warning. Then read, in this order:

- **The pull request comment** (one comment, edited on every push): the verdict, the blocking checks
  with what is wrong, where (file and line) and how to fix it, the checks that could not run (ERROR),
  warnings with the date each starts blocking, and a table of every check. Earlier runs are folded
  below, newest first.
- **The run's Summary page**: the same fix-it summary, under "Results and fix-it summary" and the
  caller's verdict job.
- **The run archive** artefact (`harness-run-pr-gate-<run id>`): raw results, findings, the verdict as
  JSON and the report.

Results you will see:

| Result | Meaning | What to do |
| --- | --- | --- |
| PASS | Ran, found nothing that blocks | Nothing |
| BLOCK (bold FAIL) | Found something, and the gate is in a blocking mode | Fix it, or add a suppression |
| WARN | Found something, gate still in warn mode | Fix it before the date shown |
| ERROR | Could not run: a crash, a feed down, a token without permission. Never a pass | Re-run; if it repeats, see Troubleshooting |
| BASELINE | A first run recorded what exists today (GH-ACCESS, a new advisory feed) | Review what was recorded |
| NOT_CONFIGURED | An optional module is switched off | Nothing, unless you meant to switch it on |
| NOT_RUN | The check did not run in this mode ("not run: draft", "not run: light") | Mark the pull request ready, or merge into a full-gate branch |
| SKIPPED | A skipped test or check; fails the verdict unless `checks.yml` `skip_allowlist` lists it with a reason and expiry | Make it run |
| DRAFT | The light gate's quick checks passed (verdict exit 4); never a pass | Mark ready for the full gate |
| CONFIG_ERROR | A setting the harness refuses, for example a rollout mode the lock table does not allow (verdict exit 3) | Write the line the error names |

Two rows are the verdict's own, not checks in `checks.yml`:

- **HX-POLICY** (always blocks): an expired suppression or dated baseline, a suppression for a check that
  takes none, a missing `.harness/stack-manifest.yml`, an unknown settings key. Renew or fix the entry the
  row names.
- **HX-RESULTS** (always blocks): code in the pull request (a test, a build step, an MSBuild target)
  changed the harness's sealed result files. Remove that code; a re-run does not help. "Published no
  seal" instead means a job crashed before sealing: a re-run fixes it.

More in the comment: a pass with warned checks reads "PASSED WITH n WARNINGS" and gets the label
`harness: warnings`; from 14 days before a gate flips, a "Blocks soon" line names the date and the count.
The run summary of a verdict (the nightly's too) has a **Notices** list: lines a check asks to show on
every run, also when it passes (result key `NOTICE`, since 4.0.0-beta.4). Today EST-07 uses it: from 14
days before a code scanning hold ends (`harness/config/scan-holds.yml`) it counts the held alerts that
then start to count. (The agent-added dates HX-SELFIMPROVE listed retired in 4.0.0-beta.7; a graduated
check's or rule's date shows in "Blocks soon".)
Pull requests from forks (and Dependabot pull requests whose token stays read-only) get the report in the
job summary instead of a comment.

A trimmed example of the comment on a pull request with one blocking finding and one gate about to
flip (the wording of each row comes from the check's fix hint):

```text
### Security harness: FAIL: 1 check blocks this pull request

Commit 1a2b3c4, harness 3.4.1 (OWNER/dotnet-azure-security-harness). run summary · how to read this

**Blocks soon:** In 9 days (2027-01-11) PR-02 will block: 3 existing findings.
Fix them before then, or move the date in rollout.yml with a reviewed change (rollout dates).

**Blocking**

| Check | What is wrong | Where | Fix |
|---|---|---|---|
| PR-04 Secrets in code | A secret was found: generic-api-key | src/Api/appsettings.json:12 | Rotate it at the source today, remove it, read it from Key Vault |
```

A draft pull request gets a **Draft verdict** instead, with a line such as "Draft: quick checks
passed. The full security checks run when you mark this pull request ready for review (gh pr ready).
Merging needs the full checks." (or "Draft: 2 problems found, see below. ..."), and the rows that
did not run read "not run: draft".

"Final verdict" reads the result files, not the job colours: a missing result, a skipped test or a
crashed job fails it. Exit codes and every row type: [README, reading the verdict](../README.md#2-reading-the-verdict).

### Fixing a finding

Each check names a **response card** ([section 5](#5-response-cards)): what the finding means and the first thing to
do. The comment's fix text comes from `harness/config/fix-hints.yml`. Typical fixes:

- a secret (PR-04): treat it as leaked, rotate it at the source today, then remove it from the code.
  Since 4.0.0 each secret is one finding by a content fingerprint (rule, file, the matched text with
  the secret blanked out), never by line: a secret that moves is the same finding and still blocks,
  and the history and tree scans no longer count it twice;
- a vulnerable npm or yarn package (PR-01-JS): upgrade it and commit the updated lock file;
- a package licence (PR-11): replace the package, or record the team's decision as a dated PR-11
  suppression;
- the app does not start (PR-10, EST-10): run the startup smoke test locally (`dotnet test` on the
  `*.StartupSmokeTests` project) and read the exception;
- a vulnerable package (PR-01, PR-01-MED, PR-03): upgrade to the fixed version, then
  `dotnet restore --force-evaluate` to update the lock file;
- a code finding (PR-02, PR-02-HX, PR-05, PR-01-CA): read the rule message and change the code; PR-05
  wants `[AbpAuthorize(...)]` on the method or class;
- a failing test (PR-06, PR-06-SEC): a security test failing is a real finding, not a flaky test;
- an infrastructure finding (PR-07, PR-07-BASICAUTH): fix the Bicep in the infra folder;
- a workflow finding (WF-01, WF-02): undo the change, or follow the exact fix the comment gives.

To see the result before pushing, run the scanners locally ([Local tools](#local-tools-running-the-scanners-locally)).

### Handling a false positive: the suppression lifecycle

A finding that cannot be fixed yet, or is wrong, gets a time-limited exception. Secrets (PR-04) never
do: rotate them.

1. **Add** an entry to `.harness/suppressions.yml`: an `id` (next free `EX-YYYY-NNN`), the check, the finding (advisory id, rule, file or
   fingerprint, depending on the check), `severity`, `reason`, `compensating_control`, `owner`,
   `approved_by` (someone other than the owner), `created`, `expires` (at most 7 days for critical, 30
   for high, 90 for medium, 180 for low; PR-05 up to 365). PR-01 and PR-01-MED also need
   `nuget_advisory_url`. Checks that take an entry: PR-01, PR-01-MED, PR-01-CA, PR-01-JS (the GHSA
   id), PR-02 (one community rule finding by its fingerprint), PR-02-HX, PR-03, PR-04-KEYS, PR-05,
   PR-06, PR-06-SEC, PR-07, PR-11 (`nuget:<id>` or `npm:<name>`, optionally `@<version>`), EST-07.
2. **Review**: open a pull request. CODEOWNERS asks the [Security owner].
3. **Live**: the gate applies the entry on every run, only where it has a way to (the table of which
   check takes which finding is in [README, suppressions](../README.md#suppressions)). An entry for any
   other check fails HX-POLICY.
4. **Expiring**: 14 days before `expires` the entry is listed under "Suppressions expiring soon" in the
   summary and the dashboards.
5. **Expired**: on the date the verdict fails (HX-POLICY). Fix the finding, or renew the entry with a
   new review.

An entry in `.harness/suppressions.yml` (the finding's shape per check is in
[README, suppressions](../README.md#suppressions)):

```yaml
suppressions:
  - id: EX-2027-001
    check: PR-01
    finding: GHSA-xxxx-xxxx-xxxx
    severity: high
    reason: No fixed version yet; the vulnerable method is not called
    compensating_control: The endpoint that would reach it is behind the admin role
    owner: "[Dev lead]"
    approved_by: "[Security owner]"
    created: 2027-01-04
    expires: 2027-02-03
    nuget_advisory_url: https://github.com/advisories/GHSA-xxxx-xxxx-xxxx
```

**A false positive from a community Semgrep rule (PR-02).** `nosemgrep` comments are ignored
(Semgrep runs with `--disable-nosem`) and a `.semgrepignore` file is itself an HX-SUPPRESS finding.
What you can do:

1. **Change the code** so the rule no longer matches (often the clearest fix: a parameterised call, a
   safe API, a constant instead of a built string).
2. **A per-finding exception (4.0.0)**: a suppression with `check: PR-02` and `finding:` the finding's
   24-character fingerprint, shown as `suppress_fingerprint` on every PR-02 finding (the run's findings
   artefact). It needs `approved_by` (not the owner), a reason and an expiry (life by severity: 90
   days for medium). It covers one finding of a community rule only: a locked rule's finding is
   PR-02-HX and takes a PR-02-HX entry.
3. **Before PR-02's `backlog_blocks_from` date only**: add the finding to the dated Semgrep baseline
   (`.harness/baselines/semgrep.baseline.json`, written with `python -m harnesslib semgrep-baseline
   --merge`, [README, sizing the backlog](../README.md#sizing-the-backlog)). The gate reads the baseline
   from the pull request's own tree, so the same pull request can carry it; the code owners of the
   settings folder review it. The finding then warns as backlog instead of blocking. This only delays:
   on `backlog_blocks_from` (2027-01-11 in the shipped `rollout.yml`) the baseline's findings block
   too, and the baseline expires at most 90 days ahead.
4. **Ask the harness owner** to change or drop the rule in the harness (a harness release). A product
   repo cannot switch off one community rule; its own rules in `.harness/semgrep-rules/` only add.

A finding of PR-02-HX (the injection rules, always block) does take a suppression, by fingerprint
(`python -m harnesslib locked-findings` prints the entry).

Scanner-level suppressions do not count and are themselves findings (HX-SUPPRESS): `.gitleaksignore`,
`.semgrepignore`, `.checkov.yaml`, `NoWarn` of NuGet Audit codes, analyser rules switched off, and so
on. Backlog that you plan to fix goes into a dated baseline instead (`baselines:` in `rollout.yml`).
An advisory that does not affect you is recorded in `.harness/advisory-decisions.yml`; expected access
for GH-ACCESS in `.harness/accepted-access.yml`.

### The pre-commit hook (local secret hook)

A Git pre-commit hook runs Gitleaks on your staged changes with the same rules as PR-04, so a secret is
caught before it leaves your machine and never needs rotating. Since 3.4.0 it is part of every repo's
onboarding (`repo-baseline init` writes `.githooks/`, the `githooks.targets` import and a
`.gitattributes` that keeps LF line endings). When it finds a staged secret it **refuses the commit**
("COMMIT BLOCKED"): unstage it (`git restore --staged <file>`), remove it and keep the value in a secret
store; nothing has left your machine, so there is nothing to rotate unless it was pushed before. A false
positive goes to the harness owner (the rules are PR-04's). It **never blocks you for any other reason**:

- no Gitleaks installed, too old, or Gitleaks fails: it says so and lets the commit through;
- `git commit --no-verify` skips it for one commit (the gate then fails the pull request instead); `git config core.hooksPath .git/hooks` turns it off
  in one clone; `-p:HarnessGitHooks=false` stops a build from turning it on;
- a clone with its own hook or `core.hooksPath` is left alone.

The pull request gate is still the enforcement. Each developer installs Gitleaks 8.25 or later
(`brew install gitleaks`, `winget install --id Gitleaks.Gitleaks`, or a release binary). The first
local build turns the hook on through `Directory.Build.targets`; without that import run
`git config core.hooksPath .githooks` once. Install or refresh it with `harness/bin/install-hooks.sh`
with `--target <repo dir>` (`--msbuild` adds the build import; re-run after each harness upgrade);
`repo-baseline init --no-hooks` leaves it out. On Windows, commit the hook executable:
`git add --chmod=+x .githooks/pre-commit`. `repo-baseline verify` shows whether `.githooks/pre-commit` is on
the default branch (information only). Details: [README, Local secret hook](../README.md#local-secret-hook).

### Skip-CI markers are blocked

GitHub runs no workflow on a commit whose message holds a skip marker (skip ci, ci skip, no ci, skip
actions or actions skip, each in square brackets) or a `skip-checks: true` trailer, and a squash merge's
message is built from the pull request's title, body and commits. So WF-01 (`skip_ci_marker`, always
blocks) fails a pull request whose title, body or any commit message holds one, in any case or spacing.
Remove the marker; to write about one, leave out the brackets. Editing the title or body does not start
a new run: push a commit, or close and reopen the pull request. A Dependabot pull request that quotes
one in its release notes: edit its body, then close and reopen it. The nightly GH-GATEPROOF also
catches a merge that got past the gate this way.

### Local tools: running the scanners locally

- `harness/validate/run-local.sh <repo dir> <out dir> [<base ref>]` runs the pull request gate's checks
  with Docker, with the gate's own flags, and writes the results and the verdict to the output folder.
  `<repo dir>` is a checkout with the harness overlaid. Needs Docker and python3.12 with
  `harness/requirements.txt` installed (`PYTHON` picks the interpreter; `SKIP_DOTNET=1` skips the build
  and tests). Nothing is posted. PR-03, HX-SELFTEST, HX-ACTIONLINT and HX-SHELLCHECK have no local result.
- Gitleaks alone: the pre-commit hook, or
  `gitleaks git --pre-commit --staged --config .githooks/gitleaks.toml --redact`.
- Semgrep backlog sizing and the PR-02-HX fingerprints: `python -m harnesslib locked-findings` on a
  full Semgrep run ([README, rollout dates](../README.md#rollout-dates)).
- The **Full security scan** (Actions, "Full security scan (run by hand)") scans every commit of every
  branch for secrets and the whole tree with every current-code check. Run it at install and whenever
  you want the whole picture. Read the `Full security scan report` job summary (headline, "Do this
  first", findings by severity and area); the `full-scan-report` artefact holds `report.md`,
  `findings.csv`, `history-secrets.baseline.json` and `semgrep.baseline.json`. Rotate every secret found in
  history (or judge it not valid), then commit `.harness/baselines/history-secrets.baseline.json` in a
  pull request reviewed by the [Security owner] so later scans hide it. Findings never fail the scan.

### npm and yarn audit (PR-01-JS)

New in 4.0.0, pull request job "npm and yarn audit (PR-01-JS)", optional. It audits every
`package.json` with the lock file next to it (`package-lock.json`, `npm-shrinkwrap.json` or
`yarn.lock`, yarn 1 and yarn 2 or later) from the lock file only: nothing is installed and no install
script runs. Installed folders (`node_modules`, `wwwroot/lib` and similar) are skipped.

- A High or Critical advisory in a runtime package is a new finding; in a build-only package
  (`devDependencies`) it warns. Moderate and Low are not reported.
- A `package.json` with runtime dependencies and no lock file is a finding (`lock_file_missing`):
  commit the lock file (`npm install --package-lock-only`). A pnpm or bun lock is not read
  (`lock_file_not_read`).
- Audit switched off in `.npmrc` (`audit=false`) or `.yarnrc.yml` (`npmAuditIgnoreAdvisories`,
  `npmAuditExcludePackages`) is a finding (`audit_switched_off`).
- Yarn settings that would make yarn run a file from the repo are a finding too (`audit_switched_off`),
  and yarn is then not run at all: `yarn-path` in a `.yarnrc`, `yarnPath` or `plugins` in a
  `.yarnrc.yml`, and a `packageManager` in `package.json` that is not a plain `name@version` (a URL or a
  file). A yarn 2 or later repo set up with `yarn set version` commits `yarnPath`: remove it and name the
  version in `package.json` instead (`"packageManager": "yarn@4.5.0"`); corepack on the runner fetches
  that version. `.yarnrc.yml` is read as YAML, as yarn reads it, so any spelling of these keys counts,
  and a `.yarnrc.yml` that does not read as YAML is a finding too.
- A `.corepack.env` beside a yarn lock is a finding too and yarn is not run; the audit runs corepack
  with `COREPACK_ENV_FILE=0` and the public registry.
- The npm audit runs in a clean copy: the lock file and the `package.json` of every folder the lock
  names outside `node_modules` (each workspace, wherever it is, a link read through when it stays in
  the repo). A folder the lock names without its `package.json` is ERROR. A lock entry marked `dev`
  that runtime dependencies reach is audited as runtime. So
  the repo's `.npmrc` (a proxy, `strict-ssl=false`, another certificate authority) never decides where
  the audit request goes. Yarn reads its settings from the repo, so for a yarn lock a proxy or
  certificate setting in `.yarnrc.yml` (`httpsProxy`, `httpProxy`, `enableStrictSsl`, `caFilePath`,
  `networkSettings` and the like), `.yarnrc` or `.npmrc` (`https-proxy`, `proxy`, `strict-ssl`,
  `cafile`) is a finding (`audit_switched_off`). A runner that needs a proxy sets it in its own config.
- A `.yarnrc` is read as Yarn 1 reads it (`key value`, `key: value`, quoted keys, `a, b value`, a
  JSON line). A `--` line Yarn 1 would pass to `yarn audit` (`--audit.level`, `--audit.summary`,
  `--audit.groups`, `--level`, `--cwd`, ...) is a finding; network and output flags such as
  `--network-timeout` and command flags for other commands (`--install.frozen-lockfile`) are not. An
  audit summary that counts High or Critical advisories it does not list is ERROR.
- A repo with no `package.json` shows it as not configured. A yarn 2 or later repo needs corepack on
  the runner; without it the step reports ERROR `audit_could_not_run`, never a pass.
- An exception is a PR-01-JS suppression by GHSA id with an owner, a different approver and an expiry.

The audit always asks the public npm registry, whatever the repo's own registry setting, so a repo
setting cannot answer with an empty report. That means the names and versions of private packages
go to the public audit endpoint, as a plain `npm audit` does by default.

### The app starts: startup smoke (PR-10, EST-10)

New in 4.0.0, optional. PR-10 (pull request job "App starts (PR-10)") and EST-10 (the nightly, on
the default branch) build the app and start each host listed in `.harness/app.yml` `startup_smoke`.
They fail on a startup exception, a configuration key the app needs and the test settings do not give,
a service that cannot be built (every registered service is resolved, Castle Windsor handlers too for
ASP.NET Boilerplate), a health path that does not answer with a success, or the timeout. The check's
page: [PR-10 startup smoke](../github/pr-gate/PR-10-startup-smoke/README.md).

Which pull requests get PR-10 (`run_on`, read from the base commit):

| `run_on` | PR-10 runs on |
| --- | --- |
| `dependency-and-agent` (default) | Bot and agent pull requests (Dependabot, the harness's own fixes, a login in `HARNESS_AGENT_LOGINS`), plus a person's pull request that changes a startup file (`Program.cs`, `Startup*.cs`, `*Module.cs`, `appsettings*.json`) while `also_when_changed` is true |
| `all` | Every pull request |
| `'off'` | No pull request; EST-10 still runs every night |

Write `'off'` with quotes (YAML reads a bare `off` as false; the harness accepts that too). The
choice comes from the event payload's author only, never from labels, branch or title. A pull request
that is not selected shows PR-10 as "not run" with the reason, never as a pass. A draft is selected
like any other pull request, so an agent's draft (where its whole fix loop runs) gets PR-10 before it
is marked ready; a light run (a person's draft with `draft-quick-checks: true`) skips the job. A
person's pull request that breaks startup in another file is found by EST-10 the next night, unless
`run_on: all`.

To set it up, copy `harness/templates/tests/StartupSmokeTests/` into the solution as
`<App>.StartupSmokeTests` (`App.StartupSmokeTests.csproj`, `HarnessStartupSmoke.cs`, `SmokeSetup.cs`)
and reference the host project. `HarnessStartupSmoke.cs` is the harness's file: keep it unchanged (a
changed copy fails with `smoke_template_changed`, and the app never runs). Put the app's own setup in
`SmokeSetup.cs`: the entry point, plain test configuration values (never a real secret) and the
database swap. Then add `startup_smoke` with the host to `.harness/app.yml`. The project also runs
with the unit tests in PR-06, so its code compiles on every pull request. Agents may never change it
(`*.StartupSmokeTests` is agent-locked).

### Package licences and the SBOM (PR-11)

New in 4.0.0, optional, in the build job. After the restore the build writes a CycloneDX 1.6 SBOM
of the app's NuGet and npm packages (artefact `harness-sbom-build-test`, kept 90 days;
`python -m harnesslib licences --sbom-out <file>` writes it locally) and PR-11 judges each licence
against the central policy `harness/config/licences.yml` (denied, copyleft, allowed):

- a denied or copyleft licence in a shipped package is a new finding;
- an unknown licence (a licence file, an unknown URL, free text) and anything in a build-only
  package warn;
- an exception is a PR-11 suppression (`finding: nuget:<id>` or `npm:<name>`, optionally
  `@<version>`), approved by someone other than the owner, with a severity no lower than the finding
  (denied high, copyleft medium, unknown low).

Where the licence comes from: NuGet licences from the restored packages (the feed); npm licences from
the lock file the pull request carries, not checked against the registry (a reviewer sees a changed
licence field in the lock file's diff). A repo with no NuGet or npm package shows PR-11 as not
configured.

### Integrity verdict

From 4.0.0-beta.5, with the Integrity add-on installed, a second required check follows the gate:
**Integrity verdict (base checked)** (**Branch integrity verdict (base checked)** into another branch,
**Draft integrity verdict (base checked)** on a draft). It asks whether the pull request made the harness or the repo's protection weaker, and it runs
from the base branch's code, never the pull request's.

- **It says "not run: fix the gate first".** The gate did not pass. Fix the gate; the integrity checks
  run on the next push.
- **It fails with a check id (INT-...).** Open the job summary: it names the check, the file and what to
  do. A check that binds only agents passes or warns on a person's pull request.
- **Who may accept a change.** Only a person with write access, by the route INTEGRITY.md gives for
  that check. An agent never accepts its own change.

What each check does: [CHECKS.md, Integrity checks](CHECKS.md#integrity-checks-group-2) and
[INTEGRITY.md](INTEGRITY.md).

### Agent pull requests and HX-BOTPR

HX-BOTPR (4.0.0, always blocks) judges every pull request by an agent or a bot: an author of type Bot,
a login in `HARNESS_AGENT_LOGINS`, or a person's pull request on a branch the harness reserves for
agents (`harness-si/`, `copilot/`). Dependabot's own pull requests are not judged unless an agent
commit is on them. A commit that is already on the default branch (reviewed and merged there, such as in a
pull request that merges the default branch into another branch) does not count. Identity comes from the event payload and the API only; labels never count. In the
harness repo HX-BOTPR is decided by the base commit's code before any pull request code runs.

| Reason | What it means | What a person does |
| --- | --- | --- |
| `protected_path` | The change touches an agent-locked path: workflows and local actions, CODEOWNERS, agent instructions (`AGENTS.md`, `CLAUDE.md`, `.claude/`, `.github/agents/`, the Copilot instructions and hooks), `.gitattributes`, the settings that decide what blocks (`rollout.yml`, `suppressions.yml`, baselines, `self-improve.yml`, `self-improve-ignores.yml`, `flaky-tests.yml`), the startup smoke tests, the guard's own code, the Gitleaks configuration (secret detection rules: a person's change only, 4.0.0-beta.4) | A person makes that change in their own pull request, or closes the agent's |
| `outside_category` | A file the task's category does not allow; or (4.0.0-beta.7) a new `harness/config/checks.yml` entry, Semgrep rule id or custom Checkov check outside `harness/beta/` (any new file in a core rules folder or the Checkov custom-checks folder, and a new class in an existing custom check file), or an addition to a licence list (a new check or rule is a beta check, and a person graduates it with `python -m harnesslib.graduate`); or (4.0.0-beta.7) an agent change to an existing file under `harness/beta/`, a file outside the beta layout, or a beta check file that is not `stage: beta` and `mode: full` or sets `warn_until` | Close it, or narrow the task; a person graduates a beta check |
| `no_go_ahead` | The task needs a person's go-ahead on its issue | Give the go-ahead (below) if the change is wanted |
| `check_weakened` | The change weakens a check (the detail names the rule: a test deleted or skipped, or switched off another way (`test_alias_added`: a using alias, global alias, assembly-level attribute or type named like a test attribute; `conditional_added`: an `#if` or `#define` in a test source; `test_attribute_changed`; `test_build_changed`: a project or test run setting that drops tests; `tests_fewer`: fewer tests discovered, also a test commented out or its class made non-public or abstract), an existing harness file changed by a `new-gate` task other than a new extension point entry (an existing checks.yml entry gaining `requires:`, for example), a new `new-gate` Python file outside `harness/lib/harnesslib/`, a rollout date moved, a suppression or `continue-on-error` added, a scan scope narrowed, `stage_lowered`: a core check moved to beta, `warn_until_extended`: a check's `warn_until` added, moved later or its `added` moved later, `full_to_light` or `light_removed`: a check's gate mode changed, `ruleset_floor_lowered`: a `baseline.toml` ruleset floor lowered, `codeowners_weaker`: a CODEOWNERS line or owner removed, or a line with no owner added, the retired `harness/config/agent-added.yml` written again, ...) | Close it; the agent may not do that |
| `no_task` | No harness task issue matches the pull request | A person makes the change |

Two exceptions for workflows, in the harness repo only, each with a person's go-ahead on a
`new-gate` or `harness-fix` task: an agent may add values (never remove or change) to a code scanning
workflow's `with:` block or matrix, and, when the task's "May change:" line names the file, it may add
a workflow or add jobs and steps to one that is not locked, using only pinned actions from
`harness/config/agent-workflow-actions.yml`, no `run:` step and no secrets (SELF-IMPROVEMENT.md,
"Workflows an agent may add to"). The runner's guard refuses anything else before it is pushed. Agent hooks for
Copilot and Claude Code (`harness/selfimprove/hooks/`) refuse the same paths while the agent works;
they are a belt, HX-BOTPR is the control. A revert pull request the harness opened after a person's
`si-rollback` label is recognised when it is exactly the revert of that merge; a person reviews and
merges it.

### Example tests: integration and security

Two folders of model tests in the harness repo, not compiled there: copy what fits into your
solution and adapt it.

- `examples/security-tests/`: the PR-06-SEC models (endpoints open without login, data leaking
  between tenants, template secrets, unsafe production settings), plus since 4.0.0 account lockout, a
  low-privilege user who cannot call protected services, and a destination guard (`TestDatabaseGuard`)
  that refuses any database that is not a test database.
- `examples/integration-tests/` (4.0.0): integration tests for the critical paths (sign-in, tenant
  resolution, an EF Core query with the tenant filter, a key API with a low-privilege user), each
  marked `[Trait("Harness", "critical:<name>")]`. List the same names under `critical_paths` in
  `.harness/app.yml`: the coverage check (HX-COVERAGE) then names a critical path whose marked test is
  missing. They run in memory: that proves queries, filters, authorisation and the request pipeline,
  not SQL translation, raw SQL, migrations or transactions (use a SQL Server container with a
  test-named database and the guard for those). The csproj and the `critical_paths` snippet are in
  [examples/integration-tests/README.md](../../examples/integration-tests/README.md).

## 3. Scheduled jobs: nightly, watch and estate jobs

None of these ever blocks a merge. They post to Teams, write rows to Azure, and page for KEV matches.

| Job | Runs in | What it does |
| --- | --- | --- |
| `repo-nightly` | Every product repo and the harness repo | KEV sweep of the repo's own components (EST-01), .NET currency (EST-02), dependency rescan of the default branch (EST-06), Dependabot and GitHub security alerts with due dates (EST-07), repo settings drift (GH-BASELINE), who can access the repo (GH-ACCESS), the watch heartbeat (AW-HEARTBEAT), versions and updates (HX-VERSIONS), merges that had no real gate run (GH-GATEPROOF); since 4.0.0 coverage drift (HX-COVERAGE), flaky tests (HX-FLAKY), the app starts on the default branch (EST-10, own job), the self-improvement status row and, when `HARNESS_FINDING_ISSUES` is `on`, one issue per finding and the weekly backlog report |
| `self-improve` | A repo where self-improvement is switched on (off by default) | Weekly scan for gaps, task issues, agent pull requests until green, outcomes and the monthly lessons ([section 31](#31-self-improvement-the-harness-finds-and-fixes-its-own-gaps)) |
| `drills` | Harness repo only | Once a month, the live gate drills on the marked test repos and the estate drills; one Azure row per scenario, rule SI-5 when a drill was not blocked |
| `repo-watch` | Every product repo (every 4 hours) and the harness repo (once a day) | New advisories that match the repo's own components (`scope: repo`) in `.harness/stack-manifest.yml` (check `repo-watch`, named `advisory-watch` before 4.0.0). In a product repo a KEV match pages (W-6); other matches go to Teams. The harness repo's own repo watch and nightly never page (its estate jobs do). Estate components are skipped here and watched once by `estate-watch` |
| `estate-github` | Harness repo only | Once for the whole estate: KEV sweep of shared services (EST-01-ESTATE), every estate component a product repo lists is watched (EST-09), the GitHub organisation (GH-ORG, optional), every harness release is genuine (HX-RELEASE), the estate watch heartbeat (AW-HEARTBEAT-ESTATE) |
| `estate-azure` | Harness repo only | The only job that reads Azure, with the read-only estate identity: log exports in place and rows arriving (EST-08); optional FortiGate configuration diff (EST-04) and deployed runtime (EST-05) |
| `estate-watch` | Harness repo only | New advisories for shared services (`scope: estate`: Entra ID, Azure services, the FortiGate, GitHub Actions); its KEV matches page (W-6) |
| Collectors | Inside the nightly | Dependabot pull requests, Actions runs and each gate run's archive, for the dashboards |

Run any of them by hand: Actions, pick the workflow, **Run workflow**.

### Schedules and time zones

All schedules are in **UTC** (GitHub cron). Scheduled runs start off the hour, because GitHub delays
runs at the start of an hour; a run can still start a few minutes late.

| Workflow | Cron (UTC) | When |
| --- | --- | --- |
| `repo-nightly.yml` | `23 0 * * *` | Every night at 00:23 (same in the product caller template) |
| `repo-watch.yml` | `17 5 * * *` | Once a day at 05:17 in the harness repo; the product caller template runs `17 */4 * * *` (every 4 hours) |
| `estate-github.yml` | `53 0 * * *` | Every night at 00:53 |
| `estate-azure.yml` | `23 1 * * *` | Every night at 01:23 |
| `estate-watch.yml` | `47 */4 * * *` | Every 4 hours at minute 47 |
| `codeql.yml` | `41 1 * * 1` | Mondays at 01:41, plus pull requests and pushes |
| `mirror-scanners.yml` | `17 4 * * 1` | Mondays at 04:17, plus pushes that change the image pins |
| `ghcr-cleanup.yml` | `41 3 * * 0` | Sundays at 03:41 (lists only) |
| `self-improve.yml` | `41 3 * * 1` | Mondays at 03:41 (only while self-improvement is on; same in the product caller template) |
| `drills.yml` | `41 4 3 * *` | The 3rd of each month at 04:41 (harness repo only) |

Other clocks: `timezone_offset_hours` in `rollout.yml` decides "today" for every rollout date and
suppression expiry (default 0, UTC); `schedule.timezone` in `updates.yml` sets Dependabot's time zone;
`VPN_UTC_OFFSET` sets the VPN working hours (V-4). Azure alert rules evaluate every
`FREQUENCY_MINUTES` (default 15) or hourly. Dates in the docs are local time. Self-improvement counts
a day as the UTC calendar day, a week as the last 7 days and a month as the UTC calendar month.

### Coverage drift (HX-COVERAGE) and flaky tests (HX-FLAKY)

Two nightly reports, new in 4.0.0, that warn and never turn the nightly red on their own.

- **HX-COVERAGE** compares what the repo holds (languages, package ecosystems, infrastructure and
  pipeline files) with what its workflows, Dependabot file and `app.yml` actually cover, and also
  reports critical paths (`app.yml` `critical_paths`) without a marked test, untested controllers and
  application services, and projects outside the build. Example: a repo that gains a folder of files in a
  language or infrastructure format that none of its workflows scans gets a `coverage_gaps` finding
  naming the files and what would cover them. The facts about each tool are general and live in the harness
  (`harness/config/tool-capabilities.yml`), never per repo. Tune it with `app.yml` `coverage`
  (`min_files`, `exclude`). In a product repo it reads the harness's workflows at the pinned commit;
  while the harness repo is private and the job token cannot read it, the row is ERROR
  `inventory_incomplete`. With self-improvement on, each gap becomes a task issue.
- **HX-FLAKY** keeps the unit test results of every push to the default branch (Actions cache) and
  reports a test that passed and failed on the same commit, or keeps flipping, and a quarantine entry
  past its date. The harness opens one issue per flaky test (with self-improvement on). A person
  then fixes the test or quarantines it in `.harness/flaky-tests.yml` with a reviewed pull request
  (owner, reason, at most 30 days, never a security test). A quarantined test still runs and still
  blocks the gate; its failures only stop counting as a reason to start a dependency fix.

### Finding issues and the weekly backlog report

Off by default; switched by the repo variable `HARNESS_FINDING_ISSUES` (exactly `on`), independent
of self-improvement and of any AI. When on, the nightly's job `finding-issues` opens one issue per
nightly finding, with the label `harness-finding`:

- the owner from `.harness/owners.yml`, and a due date by severity: critical 7 days, high 14, medium
  30, low 90;
- at most 10 new issues a run; a finding seen again updates its issue;
- closed by the harness when a full run no longer finds it, reopened if it comes back; an issue a
  person closed as not planned stays closed.

On Mondays the same job keeps one **backlog report** issue current: suppressions and dated baselines
expiring, gates about to start blocking, accepted gaps expiring, dismissals due for review or expired,
snoozes ending, dismissals waiting for their ignores entry, open self-improvement tasks, overdue
finding issues and, when the repo runs a beta check, the beta checks ([`beta.yml`](#betayml)). It
comments only when something is due. The product repo's `repo-nightly.yml` caller
must grant `issues: write` for this (the 4.0.0 caller template does); without it GitHub refuses the
whole nightly run.

### Workflows reference

Every workflow file in `.github/workflows/`, its triggers and its inputs. A product repo calls the
reusable ones from short callers in `harness/templates/caller/` (same file names).

#### `pr-gate.yml`

The pull request gate ("Security gate"). Triggers: `workflow_call` only; the product caller runs it on
`pull_request` (opened, synchronize, reopened, ready_for_review) and `push` to the default branch.
Inputs: `settings-dir` (the settings folder, default `.harness`), `draft-quick-checks` (true in the
caller template: drafts run the light gate), `selftest` (harness repo only: the harness's own tests and
actionlint), `harness-image` (set by the release; never edit). Outputs: `verdict`, `draft-message`,
`fixit-summary`, `fixit-notes` and (4.0.0-beta.7) `beta-count`, the number of beta checks the caller's
`beta` job would run ([`beta.yml`](#betayml)). Secrets: `TEAMS_WEBHOOK_URL`, and
`HARNESS_RELEASE_TOKEN` only for a private harness repo (below). Its caller
job "Final verdict" is a required check, beside "Harness pin check / Pin not older than the base" and,
with the Integrity add-on, "Integrity verdict (base checked)". Since 4.0.0 the caller grants `issues: read` (HX-BOTPR
reads an agent pull request's task issue; without the grant GitHub refuses the whole run), and the
gate has the jobs "npm and yarn audit (PR-01-JS)" and "App starts (PR-10)", PR-11 in the build job
(with the SBOM artefact), HX-BOTPR in the policy job and the unit test results kept as the artefact
`harness-trx-build-test`. It reads the variables `HARNESS_AGENT_LOGINS` and
`HARNESS_FULL_DRAFT_AUTHORS` (agent pull requests always get the full gate). Since 4.0.0-beta.5 a step of the
unit test job reads the pull request's commits with the job's read-only token (`pull-requests: read`,
inside the caller's grant) before any app code runs, and PR-06 gets its answer, so a person's pull
request of an agent's commits gets the agent rule too. The caller may hold only `name`, `run-name`,
`on`, `permissions`, `concurrency` and `jobs` at the top (a workflow-level `env` or `defaults` fails
WF-01 and the pin check), and the `verdict` step names `shell: bash`: re-run `install-callers`.

#### `pin-check.yml`

The harness pin check (4.0.0-beta.5). Triggers: `workflow_call` only; the product caller
(`harness/templates/caller/pin-check.yml`, added by `install-callers`) runs it on
`pull_request_target` (opened, synchronize, reopened, edited, labeled, unlabeled) and nothing else; the
check refuses any other event. Secrets: `HARNESS_RELEASE_TOKEN`, only for a private harness repo (it also
reaches runs for pull requests from forks; it is used only to read the harness releases). For
`pull_request_target` GitHub takes the caller and its harness pin from the default branch, which the pull
request cannot change (the gate's caller comes from the pull request itself, so an older release's gate
would judge a pull request that pins one). It judges the pull request's merge commit, the commit its gate
runs on, reads the workflow files through the git database API with a read-only job token, and never
checks out its code. It fails when a harness pin there is not a published release or is no release
commit, when the pull request no longer calls the harness `pr-gate.yml` on `pull_request`, when another
job's name could report this check's name, and (unless the rollback is intentional) when a pin is older,
in release order, than the default branch's pin of the same harness workflow (WF-01's
`wf-harness-downgrade` is the same rule inside the gate) or when the pin check caller is removed or
changed (`wf-pin-check-caller`). A tree GitHub cannot list in full, a symlink or submodule where a
workflow file is, or a merge commit GitHub has not made yet is an error: re-run the check. A branch that
did change a pin back: pin the default branch's release, or rebase onto the default branch. Its check
"Harness pin check / Pin not older than the base" belongs in the default branch ruleset beside "Final
verdict", once the caller is on the default branch
([SETUP-GUIDE 1.8](SETUP-GUIDE.md#18-make-final-verdict-the-required-check)). The pin check and WF-01
refuse a job that could stand in for this check, and an organisation ruleset that requires the workflow
is the full answer. An intentional rollback of the
harness passes it: a pull request opened by a person (not a bot or agent login) with the label `harness-pin-rollback`, whose latest commit someone other than the author with write access or more approved (an approval of an earlier commit does not count; Triage can add labels, so the label alone is no approval). The approver is a person, as the author is (not a bot or a login in `HARNESS_AGENT_LOGINS` or
`HARNESS_FULL_DRAFT_AUTHORS`). An approval does not start the check: a person must then re-run the failed
check. Right after an upgrade on the default branch the check can fail by mistake (GitHub updates the
merge commit later): re-run it once. The label is created
by `repo-baseline plan --apply`. A rollback to a release before 4.0.0-beta.5 also removes
`pin-check.yml`, which the older gate refuses. In a public repository allow `pull_request_target` for
this file only (Settings > Actions > Policies), or the required check never starts. A merge queue:
`pull_request_target` does not run on `merge_group`, so a repo that uses a merge queue cannot keep this
check required there; leave the merge queue off (the harness rulesets do not use one).

#### `beta.yml`

The beta run (4.0.0-beta.7, the beta group). Triggers: `workflow_call` only. Input: `settings-dir`
(default `.harness`, the same as the gate's). No secrets and no `id-token`: the job holds `contents: read`
and `packages: read` only. The gate caller's job `beta` ("Beta checks") calls it at the same harness pin
as `pr-gate.yml`, after the gate's `verdict` job passed, on a pull request that is not a draft, and only
when the gate's policy job counted at least one beta check to run (the `pr-gate.yml` output
`beta-count`; the job is skipped at 0). The `beta` job comes from the core caller part
`harness/templates/caller/parts/beta.yml`, which `install-callers` adds to `pr-gate.yml`; the companion
fragment `harness/config/companion-calls.d/beta.yml` marks it optional, so a caller may leave it out, and
the pin check and WF-01 hold a caller that has it to the part and to the gate's pin. No job needs it.

Which beta checks run: in the harness repo, the beta checks of the pull request's own tree; in a product
repo, the beta checks of its pinned harness, and only when `.harness/updates.yml` says
`harness_channel: beta`. A product repo on the stable channel counts 0, so a stable team sees an
agent-built check only after a person graduated it. A beta check is one file,
`harness/beta/checks.d/<id>.yml`, with `runner: module`, `semgrep` or `checkov`; its code or rules sit
under `harness/beta/`: `lib/betachecks/<module>.py` (the id in lower case, with underscores for hyphens),
`rules/semgrep/<ID>/` or `rules/checkov/<ID>/`. This release ships no beta check.

How it runs (`python -m harnesslib.betarun run`): each check in its own container from a pinned image
(module checks in the pinned Python image of `harness/images/egress-proxy`; the Semgrep and Checkov images
for rules), with no network, no environment but `HOME`, every capability dropped, a read-only root, no
container log, the checkout and the beta folder read only, and one empty output folder, deleted once its
report is read. Each check has 2 minutes and the run 5, inside the job's 10. Each check runs only its own
files: a module check is one file, run as `python3 -I -B /beta/lib/betachecks/<module>.py --repo /repo
--out /out/findings.json` (isolated mode: no other beta file and no `PYTHON*` variable reaches it, so it
has Python's standard library only), and writes `{"findings": [{"file", "line", "message"}]}`; a rule
check gets only `rules/<runner>/<ID>/` (Checkov: only the ids that folder declares). A check that
crashes, times out or has no file is a notice. Findings are warning annotations; the job summary lists
the new ones (in a file the pull request changed) as plain text and counts the rest; the artefact
`beta-results` keeps the counts and up to 50 new findings per check for 30 days. The beta run reads the
scanned repo's own `.semgrepignore`, `.checkov.yaml` and `checkov:skip` comments, which the gate's scans
neutralise; HX-SUPPRESS reports those files first. The job is `continue-on-error` and always ends green, writes nothing the gate reads, and its check "Beta checks (beta)"
is a reserved name: any other job named so fails WF-01. repo-baseline verify fails a harness ruleset (branch or
review) that requires it (`ruleset.branch.beta_not_required`; other rulesets and classic branch protection
are not read), and its floor refuses it in `baseline.toml`. When beta checks exist, the gate run ends up to
10 minutes later, after the `beta` job.

What people see of the beta checks outside the pull request: the nightly's Notices list (on the
HX-SELFIMPROVE row, switched on or off) and the weekly backlog report (section "Beta checks") give one
line per beta check this repo runs: its id, its age from `added`, its new findings in the last 30 days
(from the `beta-results` artefacts of that window; "not known" when they could not be read or
downloaded), "no result in 30 days" when no beta run reported it in that window ("no result yet" in its
first 7 days), and "ready for a graduation decision" from 56 days after `added`. Graduation stays a person's action. With no beta check (or on the stable channel)
there is no line and no section, and nothing is read. The backlog report counts a beta check as due only
when it is ready for a decision or has no result. The counts are a hint: any job of a pull request run
can upload an artefact with that name, so only registered beta ids and whole numbers are read and no
text from an artefact is shown. Self-improvement never reads the beta job's conclusion: the judge of an
agent's attempt, its "gate green on the head commit" check before a pull request is marked ready, and the
Dependabot route treat a gate run that is red only because of the job "Beta checks / Beta checks (beta)"
as green. That holds only when every other job succeeded, was skipped or neutral, and "Final verdict" (or
"Branch verdict") succeeded; anything else keeps the run red.

Upgrading a product repo to 4.0.0-beta.7: in a person's own pull request run `install-callers --version
X --apply`, which adds the `beta` job to `pr-gate.yml`. Change no ruleset.

#### `addon-integrity.yml`

The integrity checks (Group 2, 4.0.0-beta.5; part of the Integrity add-on, which a later release moves
to its own repo). Triggers: `workflow_call` only. The gate caller's job `integrity` runs it after the
gate's `verdict` job passed, on `pull_request` only, at the same harness pin as `pr-gate.yml`. Those two
jobs come from the add-on's caller part (`harness/templates/caller/parts/addon-integrity.yml`), which
`install-callers` adds to `pr-gate.yml` when the add-on is installed; no core job needs them. Input:
`settings-dir` (default `.harness`). Outputs: `result` (pass, fail or error) and `table` (the check
table). It runs the harness code of the base commit on both commits of the pull request (the merge commit
and its first parent) and never runs the pull request's code. The caller job `integrity-verdict` reads
the result and is the second required check: "Integrity verdict (base checked)" ("Branch integrity verdict (base checked)" into another
base branch, "Draft integrity verdict (base checked)" on a draft). When the gate did not pass it fails with "not run: fix
the gate first"; it is never skipped. What each check does, who it binds and how a change is accepted:
[INTEGRITY.md](INTEGRITY.md). The pin check refuses a caller from 4.0.0-beta.5 on that does not run it at
the same pin with the part's jobs (no label excuses this). The add-on registers this through two
fragments the core reads: `harness/config/companion-calls.d/addon-integrity.yml` (the companion call)
and `harness/config/workflow-rules.d/addon-integrity.yml` (its reserved check names, canonical jobs and
its `pull_request_target` workflow). The parts run as `python -m harnesslib.integrity
light|lock|sentinel|unicode-report ...` (the add-on's own entry point, not the core CLI); a part this
release does not have exits 4 (NOT_BUILT), which the workflow reports as a failing row.

#### Settings: `harness/config/integrity.yml`

The Integrity add-on's settings (harness-owned): `version`, `checks` (each with `runs_in`, `mode`,
`module` and `binds`), `budget_s` (time limits), `lock_paths` (what the Integrity lock guards),
`new_fragment_paths` (a person's new plant fragment and script), `docs_only` and `docs_never` (which
changes count as docs only), `phrases_exempt` and `labels` (the `change` and `loosen` label names).

#### `addon-integrity-lock.yml`

The Integrity lock (harness repo only; never copied to a product repo). Triggers: `pull_request_target`
(opened, synchronize, reopened, edited, labeled, unlabeled, ready_for_review) and nothing else; it
refuses any other event. Its check "Integrity files unchanged (base checked)" runs the base branch's code,
reads the pull request through the API with a read-only token and never checks out its code. It fails
when the pull request changes the integrity files (`lock_paths` in `harness/config/integrity.yml`) and
the label `harness-integrity-change` was not added by a person with write access after the newest gate
run for the head commit. A reserved check name, a job that can write checks or statuses, and a
`pull_request_target` checkout of the pull request's code are never accepted. In a public repository
allow `pull_request_target` for this file (Settings > Actions > Policies), or the check never starts.

#### `gate.yml`

This repo's own caller of `pr-gate.yml`. Triggers: `pull_request` (any base branch, draft mode) and
`push` to `main`. For a pull request it builds the harness image from the pull request and runs the gate
with it (the integration test), with `selftest: true`.

#### `repo-nightly.yml`

The repo nightly check. Triggers: `schedule`, `workflow_dispatch` (run by hand) and `workflow_call`
(the product caller). Input: `settings-dir`. Secrets: `TEAMS_WEBHOOK_URL`, `HEARTBEAT_URL`,
`BASELINE_TOKEN`, `ESTATE_READER_TOKEN`. Environment: `harness-main`. Since 4.0.0 the caller grants
`issues: write` for the job `finding-issues`, which runs only when `HARNESS_FINDING_ISSUES` is `on`
([Finding issues](#finding-issues-and-the-weekly-backlog-report)); the job `startup-smoke` runs EST-10.

#### `repo-watch.yml`

The repo advisories watch. Triggers: `schedule`, `workflow_dispatch` and `workflow_call`. Inputs:
`settings-dir`, `baseline` (true: hold back the non-KEV history in one post on a first run; KEV and
paging matches still alert, and the run reports ERROR so it is never mistaken for a pass). Secrets:
`TEAMS_WEBHOOK_URL`, `ADVISORY_WATCH_HEARTBEAT_URL`.

#### `estate-github.yml`

Harness repo only, not reusable. Triggers: `schedule` and `workflow_dispatch`. Secrets:
`ESTATE_GITHUB_TOKEN` (GH-ORG, EST-09), `ESTATE_GITHUB_HEARTBEAT_URL`.

#### `estate-azure.yml`

Harness repo only. Triggers: `schedule` and `workflow_dispatch` (default branch only). Signs in with the
read-only estate identity (`AZURE_ESTATE_CLIENT_ID`) in the environment `harness-estate`. Secrets:
`ESTATE_DEPLOYMENTS_TOKEN` (EST-05), `ESTATE_AZURE_HEARTBEAT_URL`.

#### `estate-watch.yml`

Harness repo only. Triggers: `schedule` and `workflow_dispatch`. Input: `baseline` (as for the repo
watch). Secret: `ESTATE_WATCH_HEARTBEAT_URL`.

#### `codeql.yml`

CodeQL for C#, and JavaScript and TypeScript when the repo holds any (not in `node_modules` or
`bower_components`, not minified; script blocks in `.cshtml` views are not analysed). Triggers: `pull_request`, `push`, `schedule` and `workflow_call`. Runs only when
`HARNESS_CODE_SECURITY` is `true`; it reports to code scanning, not to the verdict. Since 4.0.0 it
analyses pull requests into the default branch and into `HARNESS_GATE_BRANCHES` (the caller template
has no branch filter).

#### `dependabot-auto-merge.yml`

Labels Dependabot pull requests (`security-update` or `routine-update`) and, only when `updates.yml`
allows it, turns on auto-merge. Triggers: `pull_request` and `workflow_call`. Inputs: `settings-dir`.

#### `full-scan.yml`

The Full security scan, by hand only. Trigger: `workflow_call` (the product caller runs it on
`workflow_dispatch`). Input: `settings-dir`. Never blocks, never scheduled.

#### `full-scan-harness.yml`

The same scan for the harness repo itself. Trigger: `workflow_dispatch`.

#### `code-scan-extra.yml`

Harness repo only, and only once a self-improvement task adds it: extra code scanning for the harness
repo's own files, added by an agent under the additive rule when the coverage check finds a gap a
listed scanning action can read. Triggers: `pull_request`, `push` (the default branch) and `schedule`
(cron `23 5 * * 1`, Mondays 05:23 UTC). Each job reads the code and writes code scanning results only
(`contents: read`, `actions: read`, `security-events: write`); no secrets. It reports to code scanning,
not to the verdict. A person reviews and merges the pull request that adds or extends it. A job it
adds gets no hold (4.0.0-beta.7): its alerts count for EST-07 from its first run. The python job of 23 Dec
2026 keeps its hold as a `harness/config/scan-holds.yml` entry (`where: harness`, harness repo only):
EST-07 holds its open alerts until 17 Feb 2027, then applies the normal deadlines. Since
4.0.0-beta.6 it also runs CodeQL `actions` on the workflows and composite actions (HX-COVERAGE found the
workflows had no pipeline scan). That language has no entry: its first run found no alerts, so its alerts
count for EST-07 at once.

#### `release.yml`

Releases a harness version in two approved steps. Trigger: `workflow_dispatch`. Inputs: `version` (as
in `harness/VERSION`, no leading v) and `step` (`build` or `publish`). Environment: `harness-release`
(each run waits for a reviewer).

#### `mirror-scanners.yml`

Copies the Docker Hub scanner images to ghcr.io so jobs do not hit Docker Hub's rate limit. Triggers:
`push` (when `harness/images` changes on `main`), `schedule` and `workflow_dispatch`.

#### `ghcr-cleanup.yml`

Lists old `ci-<commit>` test images that may be deleted; never deletes. Triggers: `schedule` and
`workflow_dispatch`. The package admin deletes from a laptop ([README, Package roles and
housekeeping](../README.md#ghcr-housekeeping)).

#### `self-improve.yml`

Self-improvement (4.0.0), reusable; the product caller `harness/templates/caller/self-improve.yml` has
one job that calls it. **Nothing runs unless the repo variable `HARNESS_SELF_IMPROVE` is exactly `on`**
(a job-level condition, so the run is skipped otherwise) and `.harness/self-improve.yml` says
`enabled: true`. Triggers:

- `schedule` (weekly): the scan with every detector, the health check and the status row. The scan
  also runs `si-secret-alerts` (environment `harness-self-improve`, no AI): the harness GitHub App's
  token, scoped to Secret scanning alerts: read, lists the secret scanning alerts (the secret hidden),
  and the gate's own Gitleaks command checks the commits they name. An alert Gitleaks does not report
  becomes an issue for a person (rotate first, then decide on a Gitleaks rule; never the secret in
  the issue). Without that App permission the job says what to grant and the detector does not run
  ([SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md#what-finds-the-work-detectors));
- `workflow_dispatch`, inputs `task` (`scan`, `manual`, `report` for the monthly lessons, `health`),
  and for `manual` either `category` and `text` (a short request) or `issue` (an existing issue
  number); a manual request counts only from a person in `go_ahead_by` (repo admins when empty), and
  one that is not taken (who asked, a category that is not one of the five, no text and no issue)
  says why in the detect step's log and the run's summary;
- `workflow_run` (completed): a gate run on an agent pull request (judge the attempt), a red gate run
  on a Dependabot pull request (the dependency fix), a red nightly (a check that keeps reporting
  ERROR);
- `issues` (labeled): `harness-go-ahead`, `harness-raise:attempts`, `harness-raise:budget`,
  `harness-improve`, `si:snooze`, `si:wontfix`. A person can only add a label that exists:
  `repo-baseline plan --apply` creates them all, and so does the first scan that finds something
  (the triage job, missing ones only); `doctor` and the health check name the missing ones;
- `issue_comment` (created): `/snooze`, `/wontfix` and `/replan`;
- `pull_request_target` (opened, synchronize, reopened, closed, labeled) on agent heads only
  (`harness-si/`, `copilot/`): approving the agent's held workflow runs after the guard passes (engine
  `cloud-agent`), recording the outcome, and `si-rollback`. It checks out the default branch only,
  never the pull request; WF-01 accepts `pull_request_target` only in the separate caller
  `self-improve-pr.yml`, alone (no other trigger: `wf-si-prt-split`), as a pinned call with no steps.
  GitHub blocks the event in public repositories until an owner's Actions policy allows it
  (SELF-IMPROVEMENT.md);
- `workflow_call`, inputs `settings-dir` (default `.harness`), `task`, `harness-image` (set by the
  release; never edit).

#### `self-improve-pr.yml`

Self-improvement for agent pull requests (4.0.0); the product caller
`harness/templates/caller/self-improve-pr.yml` has one job, a pinned call of the harness's
`self-improve.yml`, and the harness repo's own file calls `./.github/workflows/self-improve.yml`. Its
only trigger: `pull_request_target` (opened, synchronize, reopened, closed, labeled) on agent heads
(`harness-si/`, `copilot/`). It is a file of its own because GitHub blocks `pull_request_target` in
public repositories by default and a blocked run fails to start as a whole (`startup_failure`): here
that stops only these routes, never the scan or the judge. An owner allows the event with an Actions
policy (**Settings > Actions > Policies**, a "restrict events" rule that allows `pull_request_target`,
target the workflow `.github/workflows/self-improve-pr.yml` only (never the whole repository: a "restrict events" rule is an allowlist, and on the repository it would block every other event, the gate too); not yet tested live); `self-improve doctor` reports a blocked run. Skipped while self-improvement is
off. Agent-locked.

The AI jobs (`si-roles`, `si-code`, `si-review`) run in the environment `harness-self-improve` with
read-only repo permissions and only the credential of the provider the settings name
(`HARNESS_SI_COPILOT_TOKEN`, `HARNESS_SI_ANTHROPIC_API_KEY`, `HARNESS_SI_CLAUDE_OAUTH_TOKEN`, or the Azure sign-in through
`HARNESS_SI_AZURE_CLIENT_ID`, `HARNESS_SI_AZURE_TENANT_ID`, `HARNESS_SI_AZURE_SUBSCRIPTION_ID` and
`HARNESS_SI_FOUNDRY_RESOURCE`); they hold no GitHub write credential. A job with no AI (`si-push`,
`si-rollback`) pushes and opens pull requests with the harness GitHub App (`HARNESS_SI_APP_ID`,
`HARNESS_SI_APP_PRIVATE_KEY`); `si-judge` and `si-publish` (no AI either, also in the environment)
mark a pull request ready, and put it back to draft, with an App token scoped to Pull requests and
Contents write (GitHub refuses both calls without Contents write), or with
`HARNESS_SI_AGENT_TOKEN` for engine `cloud-agent`, so the final gate run starts; `si-assign` hands the
task to the Copilot cloud agent with `HARNESS_SI_AGENT_TOKEN`. The audit rows go to Azure from `si-send` (environment `harness-main`,
Azure identity only, never on `pull_request_target`). It also reads `HARNESS_SI_WRITER_LOGINS` and
`HARNESS_AGENT_LOGINS`. How it all fits: [section 31](#31-self-improvement-the-harness-finds-and-fixes-its-own-gaps).

#### `drills.yml`

The scheduled drills (4.0.0), harness repo only, not reusable. Triggers: `schedule` (monthly) and
`workflow_dispatch` with the input `only` (drill ids, comma separated, for example `D02,E01`; empty
runs every scheduled drill). Job `drills` runs in the environment `harness-drills` with the secret
`HARNESS_DRILL_TOKEN`: for each repo in the variable `HARNESS_DRILL_REPOS` it runs
`harness/validate/live/drills.sh --execute --scheduled` (refused unless that repo's default branch
holds `.harness/drill-target.yml` with `disposable_test_repo: true`, never a product repo), then
judges the newest estate job runs (read only). Job `report` (environment `harness-main`) sends one
Azure row per scenario (`source: drill`, check `DRILL-<id>`). The run is red on any FAIL or ERROR
row; a drill the gate let through (`not_blocked`) fires the e-mail rule SI-5. It takes about 1.5
hours. The owner's setup: [SETUP-GUIDE, Scheduled drills](SETUP-GUIDE.md#59-scheduled-drills-harness-repo-only).

## 4. Alerts and pages

### What reaches whom

| Route | How | When |
| --- | --- | --- |
| **Page: call** (wake-up list, `level: call`) | Voice call, SMS and e-mail (`ag-<stem>-page`), any hour. Without Azure: a Teams post marked `[PAGE]` | By default W-1, W-2, W-4c, V-6b, and the harness rule `teams-run-failed` |
| **Page: text** (wake-up list, `level: text`) | SMS and e-mail, no call (`ag-<stem>-page-text`), any hour. Without a text SMS number: as call | By default W-3, W-4, W-5, W-6 (with every GitHub-side page and `exploited-vulnerability-overdue`), V-3b |
| **Page the backup** | `ag-<stem>-page-backup` (only with escalation) | `page-not-acknowledged` (the escalation itself) and `escalation-run-failed` |
| **Notify** (not wake-up) | Teams and e-mail (`ag-<stem>-notify`), working hours | N-1 to N-10, V-0 to V-6, EST-08 and the other harness rules |
| **Summary** | Job summary, run archive and a row in Azure only | Pull request failures (the author sees the red check) |

The single list is `.harness/alert-routes.yml` (`harness/config/alert-routes.yml` in the harness
repo). Each wake-up item's level (call or text) is set there and changed by a reviewed pull request,
then a rerun of the rule's step ([README, paging levels](../README.md#paging-levels);
[SETUP-GUIDE 6.4b](SETUP-GUIDE.md#64b-change-the-paging-level-of-an-alert)); escalation covers both.
The Azure paging levels come from the harness clone's file (`harness/config/alert-routes.yml`, which
`setup.sh` reads); a product repo's copy in `.harness/` steers only its GitHub-side routes. A KEV match on a component the team runs (`kev-any-component`) pages; a critical advisory on an
internet-facing component that is not in KEV (`critical-internet-facing`) goes to Teams and is escalated
after 24 hours if nobody records a decision.

### Incident and page response: what to do when paged

1. **Acknowledge**: Azure portal, Monitor, Alerts, the alert, Change state, **Acknowledged** (or the
   Azure mobile app). You need Monitoring Contributor on the resource group (or subscription).
   With escalation on (`ESCALATION=yes`, off by default), a page not acknowledged or closed within
   `ESCALATION_WAIT_MINUTES` (15) pages the backup person, up to one rule interval later; without
   escalation nobody else is paged.
2. Read the alert's code (W-1, W-6, V-3b, ...) and find it in the table below: it names the owner and
   the first step.
3. Do the first step. If nobody can explain the change, treat it as an incident: contain first
   (remove the role, delete the credential, disable the account, roll back), then find who did it in the
   Activity Log or the Entra audit log.
4. Close the alert in Azure when it is handled (Change state, **Closed**). GitHub-side alerts resolve by
   themselves, with a `[RESOLVED]` Teams post, when the same check passes again.

**W-4 (monitoring changed) in five steps.** W-4 is the page a team gets most, because the harness's
own setup writes what it watches.

1. **Acknowledge** it (as above).
2. **Read who did it**: Azure portal, Monitor, Alerts, the alert, "See query results". Each row names
   the operation (`OperationNameValue`), the resource and the **Caller** (with `CallerIpAddress`).
3. **Expected**: the Caller is a teammate running `setup.sh` or `upgrade` right now. Close the alert.
4. **Not expected** (anyone else, or nobody owns up): treat it as an incident. Run
   `harness/azure/setup.sh status` (read only): it lists what is missing or has drifted.
5. **Restore** with the step that owns the resource, plan first (`setup.sh plan STEP`): an alert rule of
   the harness, `github-alerts` (a starter rule: `estate-alerts --rule NAME`, a bare rerun is refused once
   the kit is installed); an action group or a Logic App,
   `notify`; the data collection rule, the results table or a federated credential, `core`; an export,
   `estate-logs`. Each restore pages W-4 again (once per resource type it writes). Then look for the Caller's other actions in the
   Activity Log.

Expected pages: a harness `setup.sh` step or `upgrade` that writes alert rules, action groups, data
collection rules, tables, Logic Apps or diagnostic settings pages W-4 once per resource type it writes, by design; the export steps
and a teardown also page W-4c once. The plan says so; tell the on-call person first. Missed-run rules
fire once on a new install until the first rows arrive. The on-request silence rules (W-4b,
W-4c-silent) can fire in a quiet tenant whose export is intact.

Pages from harness rules: `exploited-vulnerability-overdue` (a KEV item past its KEV due date: apply the
fix or mitigation now, like W-6); `teams-run-failed` (the Teams Logic App could not post: alerts still
reach SMS and e-mail; check the Logic App's run history and the webhook); `page-not-acknowledged` and
`escalation-run-failed` page the backup (acknowledge the original alert; for a failed escalation check
the Logic App's run history and its roles).

### Alert routes reference

Wake-up (page, any hour; level as shipped, the file wins):

| Id | Level | What | Owner | First step |
| --- | --- | --- | --- | --- |
| W-1 | call | Privileged directory role added | [Entra admin] | Ask the actor to confirm now; unconfirmed: remove the role, revoke sessions |
| W-2 | call | Credential, secret or certificate added to an app or service principal | [Entra admin] | Confirm with the app owner; unconfirmed: delete the credential |
| W-3 | text | App Service or Function changed by an identity that is not the pipeline | [Dev lead] | Record the deployment details, redeploy the approved package, rotate the app's credentials |
| W-4 | text | Monitoring changed or deleted (diagnostic settings, rules, action groups) | [Security owner] | If nobody ran setup: restore with `setup.sh`, find who changed it |
| W-4c | call | The subscription's Activity Log export written or deleted | [Security owner] | `setup.sh estate-logs` restores it; find who changed it |
| W-5 | text | Production down for 5 minutes or more (the team's UptimeRobot monitor, or the optional App Insights web test rule `w5-site-down-<name>`) | [On call] | Check the last deployment, roll back if recent |
| W-6 | text | KEV match on a component we run or ship | [Network owner] for Fortinet, else [Security owner] | Read the KEV entry, record affected or not, mitigate by its due date |
| V-3b | text | VPN: a successful sign-in right after a burst of failures | [Network owner] | Treat the account as compromised until the user confirms |
| V-6b | call | FortiGate administrator login from outside the allowed countries | [Network owner] | Treat the account as compromised until confirmed |

Not wake-up (Teams and e-mail):

| Id | What | Owner |
| --- | --- | --- |
| N-1 | Pull request gate failure (a secret in a pull request: rotate the same day) | PR author; [Security owner] for secrets |
| N-2 | Nightly FAIL or ERROR | The check's owner (`checks.yml`) |
| N-3 | Exposure URL finding (Swagger, Hangfire; UptimeRobot keyword monitors or the optional rule `n3-exposed-<name>`) | [Dev lead] |
| N-4 | New user or guest invite | [Entra admin] |
| N-5 | Role assignment at resource group scope | [Entra admin] |
| N-6 | Key Vault access policy or RBAC change | [Security owner] |
| N-7 | Advisory match that is not in KEV | [Security owner]; [Network owner] for Fortinet |
| N-8 | Role assignment at subscription scope, new app registration or consent | [Entra admin] |
| N-9 | Critical advisory on an internet-facing component, not in KEV | [Security owner]; [Network owner] for Fortinet |
| N-10 | Dependabot alert overdue, or a failed Dependabot security update | [Security owner] |
| W-4b | Entra audit log went silent (on request only) | [Security owner] |
| W-4c-silent | Activity Log went silent (on request only) | [Security owner] |
| EST-08 | A log export is missing or no rows arrive | [Security owner] |
| V-0 | VPN log source silent | [Network owner] |
| V-1 | VPN sign-in from a country not allowed | [Network owner] |
| V-2 | VPN impossible travel | [Network owner] |
| V-3 | VPN repeated failures or password spray | [Network owner] |
| V-4 | VPN sign-in out of hours (off by default) | [Network owner] |
| V-5 | VPN sign-in from an unmanaged device (off by default) | [Network owner] |
| V-6 | A listed admin user signed in over VPN | [Network owner] |
| SI-1 | Self-improvement guard: an agent change touched a protected path or weakened a check, or a patch was refused before push | [Security owner] |
| SI-2 | Self-improvement misuse: a go-ahead or raise label from someone not allowed, a snooze or dismissal by a bot or non-writer, a merge by a harness identity, or activity while switched off | [Security owner] |
| SI-3 | Self-improvement limit reached: a task stopped on a limit, a spend or start limit reached, or three stopped tasks in a week | [Dev lead] |
| SI-4 | Self-improvement is on but its weekly run has not completed for 8 days | [Dev lead] |
| SI-5 | A scheduled drill passed the gate (not blocked) | [Security owner] |

First steps for the SI items: SI-1, read the task issue and the HX-BOTPR result and close the agent
pull request; SI-2, switch self-improvement off (`HARNESS_SELF_IMPROVE`), then check who holds the agent
tokens and the ruleset; SI-3, read the stop reason on the task issue and raise that issue's limit with a
raise label, or leave it for a person; SI-4, open the self-improve workflow runs and fix the failing
run or switch it off; SI-5, treat the gate as weakened until the check that should have blocked the
drill is fixed. Each is e-mail and Teams; to page one, move it to `wake_up` with a level in
`alert-routes.yml` (and redeploy `github-alerts`).

The full text with sources: [README, alert routes](../README.md#alert-routes).

### Azure alert rules reference

Each rule is named `alert-<stem>-<name>`; its display name starts with "Security harness:" and ends with
its code.

| Rule | Part | What fires it |
| --- | --- | --- |
| `page-not-acknowledged` | core (`notify`) | A page not acknowledged in time (with escalation); pages the backup group |
| `teams-run-failed` | core (`notify`) | The Teams Logic App failed to post; pages |
| `escalation-run-failed` | core (`notify`) | The escalation Logic App failed; pages the backup group |
| `w6-exploited-vulnerability` | github | A KEV row from GitHub (W-6): pages |
| `repo-watch-missed` | github | A repo's `repo-watch` has no completed run in 10 hours (30 for the harness repo and a repo in `DAILY_WATCH_REPOS`) |
| `repo-nightly-missed` | github | A repo's `repo-nightly` has no completed run in 26 hours |
| `collector-missed` | github | A nightly collector (Dependabot pull requests, Actions runs) sent no marker for 26 hours |
| `main-verdict-missing` | github | A gate run on a push to the default branch sent no result |
| `main-verdict-failed` | github | The gate failed on the default branch (deploys are held) |
| `finding-opened` | github | A new or changed critical or high finding from a scheduled job, or a scheduled check in ERROR |
| `item-overdue` | github | A tracked item passed its due date |
| `exploited-vulnerability-overdue` | github | A KEV item passed its KEV due date; pages |
| `w4-monitoring-changed` | github | W-4: a diagnostic setting, rule, action group, DCR, table, Logic App or federated credential written or deleted |
| `estate-jobs-missed` | github | An estate job has no completed run in time: `estate-github` and `estate-azure` 26 hours, `estate-watch` 10 hours |
| `si1-guard-violation` | github (4.0.0) | SI-1: a self-improvement row with a guard reason (`protected_path`, `check_weakened`, `patch_refused`) |
| `si2-misuse` | github (4.0.0) | SI-2: a misuse row (a refused go-ahead, raise, snooze, dismissal or rollback; a merge by a harness identity; activity while off) |
| `si3-cap-reached` | github (4.0.0) | SI-3: a task stopped on a limit, or new work waiting on a spend or start limit |
| `si3-stops-this-week` | github (4.0.0) | SI-3: three or more tasks stopped in the last 7 days (the nightly status row) |
| `si4-weekly-run-missed` | github (4.0.0) | SI-4: self-improvement is on and its weekly run is missing or older than 8 days |
| `si5-drill-not-blocked` | github (4.0.0) | SI-5: a scheduled drill row with outcome not blocked (`source: drill`, FAIL, severity high) |
| `w1-privileged-role-added` | Azure and Entra | W-1 |
| `w2-app-credential-added` | Azure and Entra | W-2 |
| `w3-app-changed-outside-pipeline` | Azure and Entra | W-3 (list the pipeline identities in `PIPELINE_CALLER_IDS`) |
| `n4-user-or-guest-added` | Azure and Entra | N-4 |
| `n5-role-assigned` | Azure and Entra | N-5 |
| `n6-key-vault-access-changed` | Azure and Entra | N-6 |
| `n8-app-or-consent-added` | Azure and Entra | N-8 |
| `w4c-activity-export-changed` | Azure and Entra | W-4c (an Activity Log alert, free) |
| `w4b-entra-audit-log-silent` | Azure and Entra, on request | W-4b |
| `w4c-activity-log-silent` | Azure and Entra, on request | W-4c-silent |
| `v0-vpn-source-silent` | VPN kit | V-0 |
| `v1-vpn-country-not-allowed` | VPN kit | V-1 (`VPN_ALLOWED_COUNTRIES`) |
| `v2-vpn-impossible-travel` | VPN kit | V-2 |
| `v3-vpn-repeated-failures` | VPN kit | V-3 |
| `v3b-vpn-success-after-failures` | VPN kit | V-3b (pages) |
| `v4-vpn-outside-work-hours` | VPN kit | V-4 (`VPN_WORK_HOURS`, off by default) |
| `v5-vpn-unmanaged-device` | VPN kit | V-5 (off by default; `entra-signin` only) |
| `v6-vpn-admin-user-signin` | VPN kit | V-6 (`VPN_ADMIN_USERS`) |
| `v6b-firewall-admin-login-outside-countries` | VPN kit | V-6b (pages) |
| `w5-site-down-<name>` | Azure and Entra, optional | W-5: an App Insights availability test per production URL (`productionUrls`, `appInsightsId` in `alerts.parameters.json`); pages |
| `n3-exposed-<name>` | Azure and Entra, optional | N-3: Swagger or Hangfire served in production (`exposureUrls`) |

The github rules are redeployed by every `upgrade`; the Azure and Entra and VPN rules are the team's
after install (tune them in `harness/azure/estate/alerts.parameters.json`, copied from
`alerts.parameters.example.json`: `privilegedGroups` for W-1, the web test URLs above; add your own in
`team-azure-alerts/`). Turn on an "on request" rule with `setup.sh estate-alerts --rule NAME`.

## 5. Response cards

Each check names one card in `harness/config/checks.yml`. The card says what to do first; the full card
text is in [README, response cards](../README.md#response-cards).

| Card | Checks | First step |
| --- | --- | --- |
| `secret-found` | PR-04, PR-04-KEYS, secret scanning alerts in EST-07 | Treat it as leaked: rotate at the source the same day, then remove it from the code and move it to Key Vault or a GitHub secret |
| `vulnerable-dependency` | PR-01, PR-01-MED, PR-01-JS, PR-03, PR-11, EST-06, EST-07 | Upgrade to the fixed version, regenerate the lock file; no fix: a suppression with a compensating control. PR-11: replace the package with a differently licensed one, or record the team's decision as a PR-11 suppression |
| `code-finding` | PR-01-CA, PR-02, PR-02-HX, PR-05 | Read the rule message and fix the code; PR-05: add the authorization attribute, or a PR-05 suppression plus the login allowlist line |
| `test-failure` | PR-06, PR-06-SEC, PR-10, EST-10, HX-FLAKY | A failing security test is a real finding; skipped tests fail too. PR-10 and EST-10: run the startup smoke test locally and fix the startup exception or the missing setting. HX-FLAKY: fix the test, or quarantine it in `flaky-tests.yml` for at most 30 days |
| `iac-finding` | PR-07, PR-07-BASICAUTH | Fix the Bicep; for basic auth add the two `basicPublishingCredentialsPolicies` children |
| `runtime-behind` | PR-09, EST-02 | Raise `global.json` to the newest SDK of the band, or move off an unsupported channel |
| `gate-drift` | WF-01, WF-02, GH-BASELINE, HX-RELEASE, HX-SUPPRESS, HX-SELFTEST, HX-ACTIONLINT, HX-SHELLCHECK, GH-GATEPROOF, HX-BOTPR, HX-COVERAGE, HX-SELFIMPROVE | Someone weakened a workflow, a repo setting or a release: undo it; GH-BASELINE: `repo-baseline plan`, then `--apply`. HX-BOTPR: an agent change was refused, close the pull request or make the change yourself ([reasons](#agent-pull-requests-and-hx-botpr)). HX-COVERAGE: cover the named files or exclude them in `app.yml` `coverage`. HX-SELFIMPROVE: a merge by a harness identity or activity while off is an incident (switch it off); stale instructions: `agents-md --write` |
| `access-change` | GH-ACCESS, GH-ORG | Ask whoever added the access; unexpected: remove it and treat as an incident; expected: accept it in `accepted-access.yml` (GH-ORG: `estate.yml` `github_org`) |
| `advisory-match` | repo-watch, EST-01, estate-watch, EST-01-ESTATE | KEV: see W-6 (mitigate now). Otherwise N-7 or N-9: record affected or not in `advisory-decisions.yml`, which stops the 24-hour escalation of a critical match |
| `watch-missed` | AW-HEARTBEAT, AW-HEARTBEAT-ESTATE | Check whether the watch was disabled or failed, run it by hand |
| `fortigate-change` | EST-04 | Confirm with the [Network owner]; revert if not approved |
| `unknown-deployment` | EST-05 | Treat like W-3 |
| `log-export-missing` | EST-08 | Find who removed or redirected the export; restore with `setup.sh estate-logs` |
| `manifest-gap` | EST-09 | Add the shared service to the harness repo's manifest with `scope: estate` |
| `versions-behind` | HX-VERSIONS | Fix the missed update job, merge the waiting security update, list new components in `harness/versions.yml`, rotate an expiring token |

HX-POLICY and HX-RESULTS are verdict rows, not checks in `checks.yml`; they are explained under
"Reading a verdict and the report".

## 6. Dashboards

With Azure, four dashboards (Azure Monitor dashboards with Grafana, free in the portal), each named by
what it shows:

| Dashboard | Resource | What you use it for | Deployed by |
| --- | --- | --- | --- |
| **Action needed** | `<DASHBOARD_NAME>-action-needed` | Start here every morning: open findings, overdue items, pages, suppressions expiring, gates about to block | `setup.sh github-dashboards`, redeployed by every upgrade |
| **Harness health** | `<DASHBOARD_NAME>-health` | Is the harness itself working: missed runs, ERRORs, versions and updates, drifted harness resources; since 4.0.0 a **Self-improvement** row (per repo: on or off, open tasks, stops in 7 days, the last weekly run, spend, limits) and since 4.0.0-beta.4 an **Issues** row (the harness's own issues by state and category, which need a person and why, age, opened and closed per week, agent pull request outcomes, attempts, review rounds and spend per task) | `setup.sh github-dashboards` |
| **Pull requests and Actions** | `<DASHBOARD_NAME>-prs-actions` | Gate runs, Dependabot pull requests, Actions usage | `setup.sh github-dashboards` |
| **Azure and Entra** | `<DASHBOARD_NAME>-azure-entra` | Azure and Entra alerts, the log tables' newest rows, the W-4c watch | `setup.sh estate-dashboard`, then the team's |

Find them in the portal under Monitor, Dashboards with Grafana (tag `security-harness`), or from the links
`harness/azure/setup.sh status` prints. Give the team Reader on the resource group and Monitoring Reader on the subscription (the alert tables
read Azure Resource Graph) to see them ([SETUP-GUIDE 3.2](SETUP-GUIDE.md#32-team-access)).

Without Azure: each nightly and watch run uploads `dashboard/dashboard.html` in its run archive. Download
it and open it in a browser; it is one file with no external requests. Never publish it with GitHub Pages.

## 7. Who to ask

| Question | Ask |
| --- | --- |
| A red check on my pull request | The fix text in the comment; then the check's owner in `harness/config/checks.yml` ([Dev lead] or [Security owner]) |
| A secret was found | [Security owner], the same day |
| A suppression, a rollout date or a gate setting | [Security owner] and [Dev lead] (both are code owners of `.harness/`) |
| A page I do not understand | The owner named in the alert routes table above; [Security owner] when in doubt |
| Entra roles, users, apps | [Entra admin] |
| The FortiGate, VPN or a Fortinet advisory | [Network owner] |
| Azure setup, rights, the dashboards | The Azure admin who installed the harness |
| The harness itself (a bug, a new check, a release) | The harness repo's code owners (`.github/CODEOWNERS`) |

The real people behind each role are in `.harness/owners.yml` of each repo.

## 8. Settings reference

Every setting: what it does, its default, where it is set and when to change it. Secrets are listed by
name only; their values never go in a file, a document or a chat.

### Repository and organisation variables

Set in GitHub: Settings, Secrets and variables, Actions, Variables. `repo-baseline` and `setup.sh` set
most of them; do not set the tier variables by hand.

| Variable | What it does | Default | Set by | When to change |
| --- | --- | --- | --- | --- |
| `HARNESS_CODE_SECURITY` | `true`: CodeQL runs, the ruleset gets the code scanning rule, PR-03 dependency review runs, the nightly reads code scanning alerts | off | repo-baseline from `tier` in `baseline.toml` | When GitHub Code Security is bought, or the repo is public |
| `HARNESS_SECRET_PROTECTION` | `true`: the nightly reads secret scanning alerts; repo-baseline verifies push protection | off | repo-baseline from `tier` | When GitHub Secret Protection is bought, or the repo is public |
| `HARNESS_GATE_BRANCHES` | Base branches whose pull requests get the full gate besides the default branch (comma separated names or globs such as `feature/**`) | `main` | `repo-baseline init` asks; `[harness_variables] gate_branches` | When the team merges into long-lived branches that should be fully checked |
| `HARNESS_AZURE_CLIENT_ID` | Client id of `id-<stem>-github`, the identity that writes result rows (named `AZURE_CLIENT_ID` before 4.0.0) | none | `setup.sh core` / `add-repo` | Never by hand |
| `HARNESS_AZURE_TENANT_ID` | Tenant id | none | `setup.sh core` | Never by hand |
| `HARNESS_AZURE_SUBSCRIPTION_ID` | Subscription id | none | `setup.sh core` | Never by hand |
| `AZURE_MONITOR_DCR_ENDPOINT` | The data collection rule's ingestion endpoint | none | `setup.sh core` | Never by hand |
| `AZURE_MONITOR_DCR_ID` | The data collection rule's immutable id | none | `setup.sh core` | Never by hand |
| `HARNESS_AZURE_SCHEMA` | The results table's schema version (4 since 4.0.0; self-improvement rows need 4) | none | `setup.sh core` | Never by hand |
| `AZURE_ESTATE_CLIENT_ID` | Client id of the read-only `id-<stem>-estate-reader` (environment `harness-estate`, harness repo only) | none | `setup.sh core-reader` | Never by hand |
| `HARNESS_AGENT_LOGINS` | Logins of coding agents and machine users (comma or space separated): their pull requests always get the full gate and HX-BOTPR; they can never give a go-ahead, snooze or dismiss | none | `[harness_variables] self_improve` in `baseline.toml` | When an agent identity is added; also add the harness App's `<slug>[bot]` login |
| `HARNESS_FULL_DRAFT_AUTHORS` | Logins whose draft pull requests get the full gate anyway | none | `[harness_variables] self_improve` | When a person or tool opens drafts that must be fully checked |
| `HARNESS_INTEGRITY_BASES` | Harness repo only: the bases besides the default branch whose own code may judge the Integrity lock and the integrity verdict (exact branch names, comma separated, no globs; any other base fails them, harness/docs/INTEGRITY.md) | none | set by the owner | When pull requests go into a protected long-lived branch such as `feature/v4` |
| `HARNESS_FINDING_ISSUES` | `on`: the nightly opens one issue per finding and keeps the weekly backlog report | off | `[harness_variables] self_improve` in `baseline.toml`, or by hand | When the team wants findings as issues ([Finding issues](#finding-issues-and-the-weekly-backlog-report)) |
| `HARNESS_SELF_IMPROVE` | The self-improvement master switch: exactly `on` runs it | off | `setup.sh self-improve on` / `off` only | [Section 31](#31-self-improvement-the-harness-finds-and-fixes-its-own-gaps) |
| `HARNESS_SI_APP_ID` | The harness GitHub App's id (engine `runner` pushes with it) | none | `[harness_variables] self_improve` | When the App is created |
| `HARNESS_SI_WRITER_LOGINS` | The harness App's bot login(s) (`<slug>[bot]`): only comments and records by these, or the workflow token, count as the harness's own | none | `[harness_variables] self_improve` | When the App is created or renamed |
| `HARNESS_SI_AZURE_CLIENT_ID`, `HARNESS_SI_AZURE_TENANT_ID`, `HARNESS_SI_AZURE_SUBSCRIPTION_ID` | The Azure sign-in of provider `foundry` (OIDC, no secret) | none | `[harness_variables] self_improve` | With provider `foundry` |
| `HARNESS_SI_FOUNDRY_RESOURCE` | The Microsoft Foundry resource name for provider `foundry` | none | `[harness_variables] self_improve` | With provider `foundry` |
| `HARNESS_SI_ANTHROPIC_FEDERATION_RULE_ID`, `HARNESS_SI_ANTHROPIC_ORGANIZATION_ID` | Reserved for key-less sign-in to the Anthropic API (provider `claude`); not built in 4.0.0 | none | `[harness_variables] self_improve` | Never in 4.0.0: the doctor reports them as a problem |
| `HARNESS_SI_CLAUDE_OAUTH_TOKEN_CREATED` | The day (YYYY-MM-DD) the Claude subscription token was made; `doctor`, `status` and HX-SELFIMPROVE warn 30 days before its one-year end | none (a note asks for it) | `[harness_variables] self_improve` | With provider `claude-subscription`, each time the token is renewed |
| `HARNESS_AGENT_RUNNER` | The runner of the self-improvement AI jobs (si-roles, si-code, si-review): `ubuntu-latest`, `ubuntu-26.04` (the agent image's Ubuntu release; any other `ubuntu-*` is refused), or a `harness-agent-*` label (kept for the 4.1 self-hosted runners; never on a pull request event). The AI command line runs there in a container whose only way out is the AI provider. When `ubuntu-latest` moves to a new release, the jobs stop before any AI call until a person moves the agent image | `ubuntu-latest` | By hand | To pin the runner (`ubuntu-26.04`), or for the 4.1 self-hosted runners |
| `HARNESS_DRILL_REPOS` | Harness repo only: the disposable test repos the scheduled drills run on (`OWNER/REPO`, space separated) | none | By hand | [SETUP-GUIDE 5.9](SETUP-GUIDE.md#59-scheduled-drills-harness-repo-only) |

`HARNESS_GATE_BRANCHES` takes commas or spaces between patterns; a `!` pattern is ignored with a
warning. A repo variable overrides an organisation variable of the same name. `HARNESS_AZURE_TENANT_ID` and
`HARNESS_AZURE_SUBSCRIPTION_ID` are also set on the `harness-estate` environment, with `AZURE_ESTATE_CLIENT_ID`.
The harness's variables carry harness names (4.0.0), so a repo's own `AZURE_CLIENT_ID`, `AZURE_TENANT_ID` and
`AZURE_SUBSCRIPTION_ID` (the repo's own deploys) are never read, changed or deleted by setup or teardown.

### Secrets (names only)

| Secret | Where | What for | Required? |
| --- | --- | --- | --- |
| `TEAMS_WEBHOOK_URL` | Environment `harness-main` (and the harness repo for the estate jobs) | Teams posts from the gate, nightly, watch and estate jobs | Required without Azure; recommended otherwise |
| `HEARTBEAT_URL` | `harness-main` | UptimeRobot heartbeat of the nightly | Optional |
| `ADVISORY_WATCH_HEARTBEAT_URL` | `harness-main` | Heartbeat of the repo watch | Optional |
| `HARNESS_RELEASE_TOKEN` (4.0.0) | The product repo, twice: an Actions secret and a Dependabot secret of the same name (`gh secret set HARNESS_RELEASE_TOKEN --app dependabot -R OWNER/REPO`; a run Dependabot starts gets Dependabot secrets only). The pr-gate caller passes it by name | Only for a private harness repo: a fine-grained token with Contents: read on the harness repo alone. WF-01 reads the harness releases with it in that one step (the job token cannot read another private repo); without it WF-01 is ERROR there | Only when the harness repo is private |
| `BASELINE_TOKEN` | `harness-main` (or a repo secret) | The nightly's reader token: GH-BASELINE, GH-ACCESS, EST-07 | Recommended (without it parts show ERROR) |
| `ESTATE_READER_TOKEN` | `harness-main` | A separate token for the alerts read (EST-07) | Optional |
| `ESTATE_GITHUB_TOKEN` | Environment `harness-main`, harness repo | GH-ORG and EST-09 | For those checks |
| `ESTATE_DEPLOYMENTS_TOKEN` | Environment `harness-estate`, harness repo | EST-05 (Deployments: read) | For EST-05 |
| `ESTATE_GITHUB_HEARTBEAT_URL` | Harness repo | Heartbeat of `estate-github` | Optional |
| `ESTATE_AZURE_HEARTBEAT_URL` | Harness repo | Heartbeat of `estate-azure` | Optional |
| `ESTATE_WATCH_HEARTBEAT_URL` | Harness repo | Heartbeat of `estate-watch` | Optional |
| `HARNESS_SI_COPILOT_TOKEN` | Environment `harness-self-improve` only | Provider `copilot` outside an organisation (a fine-grained token with Copilot Requests) | Only then; an organisation's repo uses the job token |
| `HARNESS_SI_AGENT_TOKEN` | Environment `harness-self-improve` only | Engine `cloud-agent`: a person's fine-grained token (selected repos; Metadata read; Actions, Contents, Issues, Pull requests read and write) | With `cloud-agent` |
| `HARNESS_SI_ANTHROPIC_API_KEY` | Environment `harness-self-improve` only | Provider `claude` with a key | With `claude` |
| `HARNESS_SI_CLAUDE_OAUTH_TOKEN` | Environment `harness-self-improve` only | Provider `claude-subscription`: a token from `claude setup-token`, tied to the person who made it and their Claude plan's limits; lasts one year | With `claude-subscription` |
| `HARNESS_SI_APP_PRIVATE_KEY` | Environment `harness-self-improve` only | The harness GitHub App's private key (engine `runner`) | With `runner` |
| `HARNESS_SI_VARS_TOKEN` | Environment `harness-self-improve` only | A fine-grained token with Variables: read on the repo, nothing else: the self-improvement jobs read `HARNESS_SELF_IMPROVE` now with it, so switching off stops a run in progress | Optional; without it switching off acts from the next run |
| `HARNESS_DRILL_TOKEN` | Environment `harness-drills`, harness repo | The scheduled drills on the test repos (fine-grained, those repos only: Contents, Pull requests and Workflows read and write; Actions and Metadata read) | For the drills |

A self-improvement secret at repo or organisation level is refused: repo-baseline's
`secrets.self_improve` row fails and `self-improve doctor` names it, because a workflow on a pull request
branch could read it. Put them in the environment only.

Permissions of each token: [SETUP-GUIDE Appendix B](SETUP-GUIDE.md#appendix-b-every-variable-and-secret).

### Environments

| Environment | Where | Purpose |
| --- | --- | --- |
| `harness-main` | Every repo | The scheduled jobs' secrets and the Azure write login; deployment branch: the default branch only |
| `harness-estate` | Harness repo | The `estate-azure` job's read-only Azure login and `ESTATE_DEPLOYMENTS_TOKEN`; default branch only |
| `harness-release` | Harness repo | The release workflow; each run waits for a reviewer |
| `harness-self-improve` | Every repo where self-improvement may run | The AI and push credentials (`HARNESS_SI_*` secrets); deployment branch: the default branch only, never more. repo-baseline creates it |
| `harness-drills` | Harness repo | `HARNESS_DRILL_TOKEN` for the scheduled drills; default branch only |

### Workflow inputs

| Input | Workflows | What it does | Default |
| --- | --- | --- | --- |
| `settings-dir` | pr-gate, repo-nightly, repo-watch, full-scan, dependabot-auto-merge, self-improve | The settings folder in the calling repo | `.harness` |
| `draft-quick-checks` | pr-gate | Drafts run the light gate and report "Draft verdict" | false in the workflow, true in the caller template |
| `selftest` | pr-gate | Harness repo only: the harness's own tests (HX-SELFTEST), actionlint (HX-ACTIONLINT) and ShellCheck on its shell scripts (HX-SHELLCHECK) | false |
| `baseline` | repo-watch, estate-watch | First run: hold back the non-KEV history in one post | false |
| `version`, `step` | release | The version to release; `build` or `publish` | none |
| `task` | self-improve | `scan`, `manual`, `report` (monthly lessons), `health` | `scan` |
| `category`, `text`, `issue` | self-improve (`workflow_dispatch`, `task: manual`) | A person's request: a category and a short text, or an existing issue number | empty |
| `only` | drills | Drill ids to run (for example `D02,E01`); empty: every scheduled drill | empty |
| `harness-image` | pr-gate, repo-nightly, repo-watch, full-scan, dependabot-auto-merge, self-improve | Set by the release to the pinned image; never edit | empty |

### setup.env keys (Azure setup answers)

`harness/azure/setup.env` (gitignored, mode 600) holds the answers `setup.sh` reads; the local page writes
it. Every key, its question, help and check come from `harness/azure/setup-questions.json`; the
step-by-step part of this guide shows each asked key as a field. "Recorded" keys are written by setup
itself so a later run finds the same resources: never change them by hand.

| Key | What it does | Default | When to change |
| --- | --- | --- | --- |
| `SUBSCRIPTION_ID` | The subscription to install into | the current `az` one | Always set |
| `TENANT_ID` | The tenant (recorded) | recorded | Never |
| `LOCATION` | Region of a new resource group | `eastus` | Your region |
| `RESOURCE_GROUP` | The resource group; every other name derives from it | `rg-harness` | A second install, your naming |
| `WORKSPACE_MODE` | `new` creates the workspace; `existing` uses `WORKSPACE_ID` | `new` | To reuse a workspace |
| `WORKSPACE_NAME` | The workspace name (recorded) | recorded | Never |
| `WORKSPACE_ID` | Existing workspace resource id | empty | With `WORKSPACE_MODE=existing` |
| `RETENTION_DAYS` | Workspace default retention (AzureActivity, AuditLogs) | 30 | Longer audit history (costs more) |
| `HARNESS_TABLE_RETENTION_DAYS` | Days to keep harness rows | 365 | Longer trends |
| `HARNESS_ACTIVITY_RETENTION_DAYS` | AzureActivity retention | workspace default | Longer Activity Log history |
| `FREQUENCY_MINUTES` | How often harness and starter rules run: 5, 10 or 15 | 15 | 5 for faster pages (costs more) |
| `EMAILS` | Alert e-mail addresses for every action group (page, page-text, backup, notify) | none | Always set; new ones must confirm within 30 minutes |
| `PAGE_SMS` | On-call SMS numbers, `countrycode:number`, for every paging level | none | Always set; when the on-call person changes |
| `PAGE_VOICE` | On-call voice numbers (asked only when an `alert-routes.yml` item is at level call) | same as `PAGE_SMS` | Different numbers for calls |
| `CALL_VOICE` | Who the call level rings | empty: `PAGE_VOICE` | Calls should reach other people than `PAGE_VOICE` |
| `CALL_SMS` | Who the call level texts | empty: `PAGE_SMS` | Call-level texts should reach other people |
| `TEXT_SMS` | Who the text level texts (`ag-<stem>-page-text`) | empty: `PAGE_SMS` | Text-level alerts should reach other people |
| `BACKUP_SMS` | Backup SMS numbers (escalation only) | empty | With escalation |
| `BACKUP_VOICE` | Backup voice numbers | same as `BACKUP_SMS` | With escalation |
| `USE_TEAMS` | Post Azure alerts to Teams through a Logic App | no | When the team lives in Teams (needs `TEAMS_WEBHOOK_URL` in your shell) |
| `ESCALATION` | Escalation Logic App: page the backup when nobody acknowledges | no | Recommended for real on-call |
| `ESCALATION_WAIT_MINUTES` | Minutes before escalating | 15 | Team policy |
| `PIPELINE_CALLER_IDS` | Deploy pipeline identities W-3 ignores | empty (every deploy pages) | Set before going live |
| `GITHUB_REPO` | The repo the GitHub identity trusts | the repo `gh` sees | Always set |
| `DAILY_WATCH_REPOS` | Other repos whose watch runs once a day (longer missed-run window); the harness repo is added by itself | empty | For product repos that run the watch daily |
| `GITHUB_ENVIRONMENT` | The GitHub environment of the harness jobs | `harness-main` | Rarely |
| `IDENTITY_NAME` | `id-<stem>-github` (recorded) | recorded | Never |
| `DCR_NAME` | `dcr-<stem>-results` (recorded) | recorded | Never |
| `AG_PAGE_NAME` | `ag-<stem>-page` (recorded), level call | recorded | Never |
| `AG_PAGE_TEXT_NAME` | `ag-<stem>-page-text` (recorded), level text | recorded | Never |
| `AG_BACKUP_NAME` | `ag-<stem>-page-backup` (recorded) | recorded | Never |
| `AG_NOTIFY_NAME` | `ag-<stem>-notify` (recorded) | recorded | Never |
| `LOGIC_TEAMS_NAME` | `logic-<stem>-teams` (recorded) | recorded | Never |
| `LOGIC_ESCALATION_NAME` | `logic-<stem>-escalation` (recorded) | recorded | Never |
| `DASHBOARD_NAME` | Start of the dashboard names (2 to 16 characters) | `security-harness` | Two installs in one group |
| `ACTIVITY_LOG_EXPORT` | Export the Activity Log to the workspace | yes | No only if another export already sends it |
| `ACTIVITY_LOG_SETTING` | The Activity Log export's name (recorded) | recorded | Never |
| `ACTIVITY_LOG_SETTING_CREATED` | Whether setup created that export (recorded; teardown deletes only its own) | recorded | Never |
| `ACTIVITY_LOG_IN_WORKSPACE` | Whether the Activity Log reaches the workspace (recorded; W-4 depends on it) | recorded | Never |
| `ENTRA_EXPORT` | Export Entra audit logs (Entra ID Free is enough) | yes | No when the team cannot get an Entra admin |
| `ENTRA_SETTING` | The Entra export's name (recorded) | recorded | Never |
| `ENTRA_SETTING_CREATED` | Whether setup created it (recorded) | recorded | Never |
| `ENTRA_SIGNIN_LOGS` | Also export SignInLogs (needs Entra ID P1 or P2) | no | For the VPN `entra-signin` source |
| `MISSED_RUN_RULES` | Turn on the missed-run rules now | yes | No on a brand new install, then yes once rows arrive |
| `SECURITY_ALERT_RULES` | Rules for open critical or high findings and overdue items | yes | Rarely |
| `RECOMMENDED` | Use the recommended settings (never asked; `--advanced` asks every key) | yes | Never |
| `ESTATE_PARTS` | `all` installs the Azure and Entra starter rules and dashboard; `none` skips them | all | When another team owns Azure alerting |
| `ESTATE_REPO` | The repo that runs the estate jobs (the harness repo) | empty: no `estate-jobs-missed` rule, and `core-reader` refuses; never a product repo | Set to the harness repo |
| `ESTATE_ENVIRONMENT` | The estate jobs' GitHub environment | `harness-estate` | Rarely |
| `ESTATE_READER_IDENTITY_NAME` | `id-<stem>-estate-reader` (recorded) | recorded | Never |
| `USES_FORTIGATE` | Does the team run a FortiGate? Turns on the FortiGate questions | no | Yes when it does |
| `FORTIGATE_OWNER` | Who patches the FortiGate (owner of FortiOS advisories) | empty | With a FortiGate |
| `FORTIOS_VERSION` | Installed FortiOS version | empty (every FortiOS advisory matches) | Set it, and after every firmware upgrade |
| `FORTIGATE_BACKUP_STORAGE_ACCOUNT` | Storage account of the configuration backups (EST-04) | empty (EST-04 off) | To turn on the nightly configuration diff |
| `FORTIGATE_BACKUP_CONTAINER` | Blob container of the backups | `fortigate-backups` | Your container |
| `FORTIGATE_BACKUP_PREFIX` | Folder of the backups in the container | empty | Your folder |
| `VPN_LOG_SOURCE` | VPN sign-in source: `none`, `entra-signin`, `fortigate-syslog`, `fortigate-cef` | none | When the VPN kit is wanted; run `estate-vpn` again to switch |
| `VPN_ENTRA_APP` | The VPN's Entra enterprise app (display name) | empty | `entra-signin` only |
| `VPN_OPTIONAL_RULES` | Turn on `out-of-hours` (V-4) and `unmanaged-device` (V-5) | empty | When wanted |
| `VPN_FORWARDER_MACHINE` | Resource id of the Linux syslog forwarder | empty | FortiGate sources |
| `VPN_FORWARDER_ASSOCIATED` | The machine setup associated with the forwarder rule (recorded) | recorded | Never |
| `VPN_ALLOWED_COUNTRIES` | Countries VPN sign-ins may come from (V-1, V-6b) | empty | Set for V-1 |
| `VPN_ADMIN_USERS` | VPN users whose every sign-in is reported (V-6) | empty | Admin accounts |
| `VPN_WORK_HOURS` | Working hours for V-4, `HH-HH` local time | empty | With V-4 |
| `VPN_UTC_OFFSET` | Offset from UTC for `VPN_WORK_HOURS` | empty | With V-4 |
| `TEAMS_WEBHOOK_URL` | A secret: read from your shell for `USE_TEAMS`, never saved | not saved | Never put it in `setup.env` |

<a id="keep-setup-env"></a>

**Keep this file.** `upgrade`, `add-repo`, `notify` (on-call changes) and `teardown` all read it. It is
gitignored, so it exists only on the machine where setup was run. Keep a copy in the team's password
manager or secret store (it holds phone numbers and e-mail addresses, no passwords), and name its
keeper in the hand-over.

**When it is lost**, no command rebuilds it (TODO row 60), but most of it can be written again:

1. Copy `harness/azure/setup.env.example` to `harness/azure/setup.env` (mode 600) and set
   `SUBSCRIPTION_ID`, `RESOURCE_GROUP`, `GITHUB_REPO` (the first repo connected) and, for an existing
   workspace, `WORKSPACE_MODE` and `WORKSPACE_ID`; `DASHBOARD_NAME` if it was changed. Every resource
   name is derived from the group, and a name the file does not hold is derived again.
2. Check the names: `harness/azure/setup.sh status` (read only) lists every resource in the group, and
   `harness/azure/setup.sh plan core` prints the names it would use, each marked `setup.env` or `new`
   (derived). A derived name that is not in the status list was set by hand at install: put the real
   name from the status list in the file under the key the plan names (`WORKSPACE_NAME`,
   `IDENTITY_NAME`, `DCR_NAME`, `AG_PAGE_NAME`, `AG_PAGE_TEXT_NAME`, `AG_BACKUP_NAME`, `AG_NOTIFY_NAME`,
   `LOGIC_TEAMS_NAME`, `LOGIC_ESCALATION_NAME`).
3. Write the contacts again (`PAGE_SMS`, `PAGE_VOICE`, `EMAILS` and the level and backup numbers) from
   the action groups in the portal (Monitor, Alerts, Action groups). Setup never prints them in full.
4. Set the other answers you had changed from the default (escalation, Teams, FortiGate and VPN keys,
   `DAILY_WATCH_REPOS`).
5. The export records are lost for good. `status` shows `estate-logs` as not installed until it runs
   again: `setup.sh plan estate-logs`, then `estate-logs` finds the exports that exist and records
   `ACTIVITY_LOG_SETTING`, `ENTRA_SETTING` and `ACTIVITY_LOG_IN_WORKSPACE` again. Do this before an
   `upgrade` or `github-alerts`: rule W-4 is created from `ACTIVITY_LOG_IN_WORKSPACE`. The exports then
   count as found, not created, so a later `teardown all` leaves them in place.
6. Before any apply, run `setup.sh plan STEP` for the step and read it: a change you did not expect
   means a value is still wrong. **Never run `notify`, or an `upgrade` that redeploys notify, before the
   contacts are back**: it would replace the receivers with what the file says.

Every `FORTIGATE_*` and `VPN_*` key is asked only when `USES_FORTIGATE=yes`; a yes also asks
`FORTIGATE_OWNER` and `FORTIOS_VERSION`. How to find the VPN sign-in method, whether the tenant has Entra ID P1 and the FortiOS version: "Things
you may need to find out first" in the step-by-step part of this guide.

### Setup questions

`setup.sh` asks only six things on a first install (subscription, resource group, region when the group
is new, alert e-mails, on-call SMS, GitHub repo) plus "Does the team run a FortiGate?"; every other key
has a recommended default (`RECOMMENDED`), and `--advanced` asks all of them. The local page asks the same
questions with the same checks.

`repo-baseline init` (each repo's GitHub settings) asks its own questions. Since 4.0.0-beta.5 it also asks the
questions below. In a repo that already has a `baseline.toml`, init refuses to rebuild it from the template (that
would drop the team's edits; `--rebuild` does it on purpose). There, `repo-baseline code-owners --owners
LOGIN[,LOGIN] [--fallback LOGIN] [--repo OWNER/REPO]` adds or updates only `[code_owners]` and the generated
CODEOWNERS block, and keeps every other line:

| Question | Recorded in | Notes |
| --- | --- | --- |
| Code owners (GitHub logins, at least 1) | `[code_owners] owners` in the repo's `baseline.toml` | People only: a bot, the self-improvement App, the Copilot cloud agent or a login in `HARNESS_AGENT_LOGINS` or `HARNESS_SI_WRITER_LOGINS` is refused, and each owner needs write access. They own the integrity and settings paths, in a generated block at the end of `.github/CODEOWNERS` |
| Fallback (only with one owner) | `[code_owners] single_owner_fallback` | `bypass` (default): the owner may bypass the review ruleset only, never the required checks, and `repo-baseline verify` lists each use. Or a second reviewer's login, named on the integrity paths too. At hand-over, add a second owner with `repo-baseline code-owners` |

### setup.sh commands and flags

Run from the root of the harness repo, signed in with `az login` and `gh auth login`. `plan` and the
read-only commands change nothing.

| Command | What it does |
| --- | --- |
| `harness/azure/setup.sh all` (or no command) | First install: core, notify, estate-logs, github-alerts, github-dashboards, estate-alerts, estate-dashboard (the last two skipped with `ESTATE_PARTS=none`), one plan, one yes. `estate-vpn` and `core-reader` are never part of `all` |
| `harness/azure/setup.sh plan [STEP]` | The plan only, nothing changed; exit 3 when something is REFUSED |
| `harness/azure/setup.sh core` | Results table, workspace, GitHub identity, GitHub variables |
| `harness/azure/setup.sh notify` | Action groups, Teams and escalation Logic Apps, paging-health rules |
| `harness/azure/setup.sh estate-logs` | Activity Log and Entra audit exports |
| `harness/azure/setup.sh github-alerts` | The harness alert rules |
| `harness/azure/setup.sh github-dashboards` | Action needed, Harness health, Pull requests and Actions |
| `harness/azure/setup.sh estate-alerts` | The Azure and Entra starter rules |
| `harness/azure/setup.sh estate-dashboard` | The Azure and Entra dashboard |
| `harness/azure/setup.sh estate-vpn` | Optional VPN sign-in rules from `VPN_LOG_SOURCE` |
| `harness/azure/setup.sh core-reader` | Optional read-only identity of the estate jobs |
| `harness/azure/setup.sh upgrade` | After a harness release: the github part, and core or notify when their revision rose |
| `harness/azure/setup.sh add-repo OWNER/REPO` | Connect one more product repo |
| `harness/azure/setup.sh teardown github\|harness\|all` | Remove a part (asks for the resource group name); bare: deletes nothing |
| `harness/azure/setup.sh status` | What is installed, each step's deployed revision beside this release's (core and notify record it), drift, next step, dashboard links |
| `harness/azure/setup.sh doctor` | Tools, sign-in, subscription, providers, rights per step |
| `harness/azure/setup.sh access snapshot` / `access check` | Your role assignments before and after setup |
| `harness/azure/setup.sh self-improve settings` | 4.0.0, GitHub only: asks the self-improvement answers and writes each repo's `.harness/self-improve.yml` (and, with engine `cloud-agent`, the two Copilot files) into `self-improve-staged/OWNER/REPO/` next to `setup.env`, for a person to merge by pull request |
| `harness/azure/setup.sh self-improve on` / `off` | Sets the master switch `HARNESS_SELF_IMPROVE`. `on` is refused unless the default-branch `.harness/self-improve.yml` is valid, says `enabled: true` and has the data approval (and, for engine `cloud-agent`, `baseline.toml` records two code owners); `off` is never refused |
| `harness/azure/setup.sh self-improve status` / `doctor` | Per repo: switch, provider, engine, start policy, roles, credentials (names only), limits, startup smoke, harness channel; `doctor` adds the problems and exits 1 when a repo that is on has one |
| `harness/azure/setup.sh self-improve identity` | 4.0.0-beta.5, read only: the agent identity floor per repo. FAIL when the self-improvement App has the Workflows or Administration permission, is a code owner or is a ruleset bypass actor, or when the Copilot engine is chosen with one code owner. A permission it cannot read is ERROR: on a personal account, set `HARNESS_SI_APP_KEY_FILE` to your local copy of the App's private key |
| `harness/azure/setup.sh self-improve-foundry` | Optional, plan only: the what-if of the Microsoft Foundry resource and model deployment for provider `foundry` (deploys nothing; the owner approves the cost and deploys) |

| Flag | Meaning |
| --- | --- |
| `--config F` | The answers file (default `harness/azure/setup.env`) |
| `--yes` | No questions, no confirmation (answers from the file) |
| `--dry-run` | Show the plan, change nothing |
| `--advanced` | Ask every setting |
| `--rule NAME[,NAME]` | `estate-alerts`: deploy exactly these starter rules (`web-tests`: the W-5 web tests) |
| `--replace` | `estate-dashboard`: overwrite the team's dashboard with the shipped one |
| `--overwrite-drift` | Allow overwriting a harness rule, dashboard or action group changed in the portal, or one whose drift record is missing; on `all` or `upgrade` it covers every step of the run |
| `--lower-retention` | Allow a lower retention (deletes older rows) |
| `--remove-stale-rules` | Allow deleting rules whose log source no longer reaches the workspace |
| `--keep-github` | `teardown`: keep the GitHub variables and environment |
| `--confirm-group NAME` | `teardown` with `--yes`: the resource group name, typed |
| `--snapshot FILE` | `status`: write a snapshot of the install |
| `--repo OWNER/REPO` | `self-improve`: act on this repo only (repeat for more) instead of `SI_REPOS` |
| `--all-repos` | `self-improve`: act on every repo in `setup.env` (`SI_REPOS` and `GITHUB_REPO`) |
| `--live` | `self-improve doctor`: one tiny AI call per role, with the credentials in your own shell, to prove each model id and effort |

Each step's rights, side effects and the exact commands are in the step-by-step part of this guide and
[SETUP-GUIDE 2.2](SETUP-GUIDE.md#22-run-the-commands).

### Settings files a team edits

A product repo's settings live in `.harness/` (copied from `harness/templates/settings/`); the harness
repo's defaults are in `harness/config/`. Every change goes through a reviewed pull request (CODEOWNERS
owns `.harness/`). Files marked "harness only" cannot be overridden by a product repo.

#### `app.yml`

Where the app lives. Keys: `root` (folder with the solution), `global_json` (the SDK pin), `infra_dir`
(the Bicep folder Checkov scans, or `none`), `test_globs` (unit test projects), `security_test_projects`
(PR-06-SEC patterns); optional `solution`, `nuget_config`, `require_unit_tests`, `projects_not_built`,
`anonymous_allowlist_file`. Scope keys are read from the base commit: a change applies from the next
pull request.

4.0.0 keys, all optional:

- `startup_smoke`: the hosts PR-10 and EST-10 start. `run_on` (`dependency-and-agent` by default, `all`,
  or `'off'` quoted), `also_when_changed` (true), `hosts` (each: `project`, `mode` `test-project` or
  `process`, `health_path` `/health`, `timeout_seconds` 120 and at most 900, `database` `none`,
  `sqlite-inmemory` or `sql-container`, `env` with plain values only). See
  [The app starts](#the-app-starts-startup-smoke-pr-10-est-10).
- `critical_paths`: named code paths that must have a test marked `[Trait("Harness", "critical:<name>")]`
  (`name`, `files` globs, optional `contains`, optional `example`); HX-COVERAGE names a missing one.
- `coverage`: HX-COVERAGE's tuning: `min_files` (3), `exclude` (extra vendored or generated paths),
  `collect` (false; changed-line coverage from Cobertura on main pushes).

#### `rollout.yml`

Gate modes and dates. Keys: `timezone_offset_hours` (what "today" means), `default` (must be `block`),
`gates` (one mode per check, with `owner` and `note`; or, since 4.0.0, `enabled: false` with `owner`
and `note` to switch a check off: [Switching one check off](#switching-one-check-off-enabled-false)),
`baselines` (dated baselines for Semgrep, Checkov and workflows, each with `expires`).

#### `suppressions.yml`

Time-limited exceptions. Key: `suppressions` (the list; see the suppression lifecycle above).

#### `alert-routes.yml`

What pages and what waits. Keys: `wake_up`, `not_wake_up` (the routes tables above), `github` (which
checks and sources may page (`page_allowed_checks`, `page_allowed_sources`), the routes for severity,
workflow, pass and error results (`teams` or `summary`, never `page`), and `retry` (`max_attempts` 3)),
`advisory_watch` (`page_when`: `kev-any-component`; `notify_when`: `critical-internet-facing`, escalated
after `escalate_if_open_hours` 24; escalation of watch errors). Change routes only in a reviewed pull
request; a new route needs a matching Azure rule to page.

#### `estate.yml`

Nightly settings. Keys: `kev` (`max_catalogue_age_days` 14, `min_entries` 1000), `dotnet_currency`
(`grace_days` 0, `eol_warn_days` 60), `github_alerts` (`deadlines` in days: KEV 2, critical 7, high 30,
medium 90; `closed_lookback_days` 30; nothing else: code and secret scanning alerts are read when the tier
variables are true, and any other key is a configuration error; the open alerts of a code scanning analysis that `harness/config/scan-holds.yml` holds are
held until its end date, listed as held, and warned about from 14 days before: from that date these
deadlines apply as for every other scan), `advisory_watch_heartbeat` (the watch workflow and its 10-hour window; in the harness repo also
`estate_watch_heartbeat` for `estate-watch`), `versions` (HX-VERSIONS limits: `behind_warn_days` 60,
`token_warn_days` 14). Change a deadline only with the [Security owner]; the defaults suit most teams. In the harness repo only: `repos` (the product repos), `log_exports`
(EST-08), `fortigate_diff` (EST-04), `deployed_runtime` (EST-05), `github_org` (GH-ORG), `hx_release`
(HX-RELEASE: `min_version`, the first release tag it checks; default 3.4.0); enabled in a
product repo they are a configuration error.

#### `updates.yml`

Dependabot policy. Keys: `semgrep_rules` (`live` fetches the rule packs each run), `schedule` (interval,
day, time, timezone, cooldown, pull request limits; default weekly, Monday, 06:00 UTC, `cooldown_days` 7,
limits 5 for harness jobs and 3 for app jobs), `jobs` (per update job: `kind`, `auto_merge` default `off`,
`app_version_updates` default `weekly`, `app_security_updates` always `on`). Must match
`.github/dependabot.yml`: change both in one pull request.

`harness_channel` (4.0.0): `stable` (the default) or `beta`. Set it with the command, not by hand, once
the callers are in place (a first install sets it by hand while copying the settings, SETUP-GUIDE
1.1): run
`PYTHONPATH=. python3.12 -P -m harnesslib.channel set --repo-dir /path/to/product-repo --channel beta` (or
`stable`) from `harness/lib` of a harness clone; it writes the key and pins the callers in one change for
a pull request ([Beta releases](#beta-releases-opt-in)). Since 4.0.0-beta.7 the beta channel also runs
the pinned harness's beta checks, which only warn ([`beta.yml`](#betayml)); the stable channel runs none. WF-02 and HX-VERSIONS fail a beta pin on the
stable channel.

#### `self-improve.yml`

Self-improvement settings (4.0.0), read from the default branch only; copy
`harness/templates/settings/self-improve.yml` (or let `setup.sh self-improve settings` write it). Every
key is optional; a key left out takes the harness default (`harness/config/self-improve.yml`). Keys:
`version`, `enabled` (false), `provider`, `code_engine`, `start`, `roles`, `categories`, `per_issue`,
`limits`, `go_ahead_by`, `handoff_to`, `data` (`approved_by`, `approved_on`, `never_send` globs of files
never sent to an AI), `accepted_gaps` (signal, owner, reason, expiry at most 180 days ahead),
`missed_secrets` (`enabled`, default true, the missed-secret detector's own switch; `issues_per_scan`,
default 5, 1 to 20, its cap of new issues per scan; a switched-off category does not silence it). Harness
only: `agent_editable_workflows` (the workflow exceptions for agents in the harness repo, with a
go-ahead: `code-scanning` and `additive`), never read from a repo's own file. Every key and value:
[Section 31](#31-self-improvement-the-harness-finds-and-fixes-its-own-gaps). Agent-locked.

#### `self-improve-ignores.yml`

Dismissed self-improvement suggestions (4.0.0). Key: `dismissed`, a list of `fingerprint` (24
characters, from the issue), optional `signal`, `reason`, `by` (a person), `date`, optional `review_by`
(default and maximum one year after `date`). `/wontfix` on the issue posts the entry to paste; a person
adds it by a reviewed pull request. Secrets, workflow hardening and build suggestions cannot be
dismissed. Agent-locked.

#### `flaky-tests.yml`

Quarantined flaky tests (4.0.0, HX-FLAKY). Key: `quarantined`, a list of `test` (class and method),
`project`, `owner` (a person), `reason`, optional `issue`, `added`, `expires` (at most 30 days after
`added`). Never a test in a security test project. A quarantined test still runs and still blocks; an
expired entry is reported again. Agent-locked.

#### `licences.yml`

Harness only (`harness/config/licences.yml`, 4.0.0): PR-11's licence policy. Keys: `allowed`,
`copyleft`, `denied` (SPDX ids; a pattern may end in `*`), `findings` (what each kind counts as:
`denied` and `copyleft` new, `unknown` backlog) and `urls` (licence URLs older packages give, mapped to
SPDX ids). A repo records a decision about one package as a PR-11 suppression.

#### `stack-manifest.yml`

What the team runs, for the advisory watch and EST-01. Key: `components` (products, versions,
`match` patterns, `kev_product_patterns`, `kev_canary`, `managed_by: vendor`, `scope: estate`).
Required in a product repo: without it HX-POLICY blocks every pull request.

#### `advisory-decisions.yml`

Affected or not, per advisory and component. Key: `decisions` (each with owner, `approved_by`, `date`,
`expires` at most 365 days later).

#### `accepted-access.yml`

Expected access for GH-ACCESS. Keys: `accepted` (each entry with owner, approver and expiry) and the
`baseline_recorded_at` marker the first nightly asks you to commit.

#### `guard.yml`

Allowlists. Keys in `.harness/guard.yml`: `harness_anonymous_allowlist` (methods allowed without login,
each with a PR-05 suppression) and `key_file_allowlist` (key files that may stay, each with a PR-04-KEYS
suppression). Harness only: `key_file_extensions`, `pem_private_key_marker`,
`content_checked_key_extensions`, `ca_security_rule_pattern`.

#### `checks.yml`

Harness only. Keys: `workflows` (every check per workflow, with owner, response card, job and title) and
`skip_allowlist` (checks allowed to report SKIPPED, each with a reason and expiry).

Since 4.0.0-beta.7 a check entry may also carry `mode` (pull request gate: `light` for the quick checks
that run in the light and the full gate, `full` for the full gate only; left out means `full`; it
records what the gate runs and changes nothing on its own), `stage` (`core`, the default; the folder
decides it) and, on a core check, `warn_until` with `added`: a check that `rollout.yml` does not list
warns until that date and blocks from it. The date is at most 90 days after `added` and at most 90 days
ahead of the run's day; `added` is the day the entry became core (for a graduated check, the day it
graduated) and is never later than tomorrow. A `rollout.yml` line wins, a check the lock table keeps
blocking may not have one. `python -m harnesslib.graduate` writes it for a graduated check (by default
`added` + 56 days, [Graduation](SELF-IMPROVEMENT.md#graduation)).

Two add-only fragment folders hold one check per file, named after its id: `harness/config/checks.d/<id>.yml`
(a core check: the same keys plus `workflow`, the `checks.yml` section it belongs to) and
`harness/beta/checks.d/<id>.yml` (a beta check: `stage: beta`, `mode: full`, `added`, `issue` and
`runner`, one of `module`, `semgrep` or `checkov`; no `warn_until`, `job` or `workflow`). A fragment
never redefines an id that `checks.yml` or another fragment has (ids are unique ignoring case), a
fragment id is letters and digits in parts joined by single hyphens (at most 40 characters, never
HX-POLICY or HX-RESULTS), and a `stage` that does not match its folder is refused. A fragment folder
holds nothing else: no keep file, no link. A beta check never feeds a verdict: no gate expects it, and its result in a gate
artifact is refused (HX-RESULTS). Both are configuration errors with the line to write instead.

#### `agent-workflow-actions.yml`

Harness only, agent-locked. The actions an agent may add to a workflow in the harness repo (additive
rule). Keys: `version`, `actions` (each: `uses`, `inputs` with the pattern each value must match,
`list_inputs`, `require`, `new_jobs_only`) and `pins` (`action`, `sha`: a commit id allowed besides
those the base commit's workflows already pin). A person adds an action by a reviewed pull request.

#### `coverage-exclusions.yml`

Harness only, agent-locked (4.0.0-beta.5). Paths of the harness repo that HX-COVERAGE never reports as
a gap: its templates, fixture app and test fixtures, the PR-07 canary and the sentinel scan corpus. Keys:
`version` and `harness_repo` (each: `path`, a glob; `why`; `areas`, optional since 4.0.0-beta.6: any of
`build-scope`, `ecosystem`, `infrastructure`, `entry-point`, default the first two). Read from the harness
tree, and only when the repo is the harness repo; every other area still reads these paths. A product repo tunes its own inventory with
`app.yml` `coverage` `exclude` instead. A person changes the list by a reviewed pull request
(SELF-IMPROVEMENT.md, "What finds the work").

#### `rules.d/`

Harness only, agent-locked (4.0.0-beta.7, DECISIONS-4.0 J5). One file per graduated rule check,
`harness/config/rules.d/<ID>.yml`, written by `python -m harnesslib.graduate`: its existing findings
warn until `warn_until`, new findings block at once ("(new rule, blocks from <date>)"), even in a locked
check. Keys: `id` (the graduated beta check's id, also the file name), `check` (PR-02, PR-02-HX, PR-05
or PR-07), `added`, `issue`, `warn_until` (at most 90 days after `added` and 90 days ahead of the run),
`rules` (Semgrep `harness-<name>` or Checkov `HX_<NAME>` ids, each in one file only), `note`. Read from
the harness's own config only; a file that does not load is a configuration error. A person changes one
by a reviewed pull request with the `harness-integrity-change` label.

#### `scan-holds.yml`

Harness only, agent-locked. Code scanning analyses whose open alerts EST-07 holds for 56 days from
`start` (alerts created on or after `start` only). Keys: `version`, `holds` (each: `category`, `start`,
`where`, `note`). `where: every` (the default) holds a harness category (`harness-codeql/<language>`) in
every repo; `where: harness` holds the harness repo only and is the one place a workflow job's default
category (`.github/workflows/<file>:<job>/language:<language>`) is allowed (4.0.0-beta.7: the extra
python scan's hold, moved from the retired `agent-added.yml`, ends 17 Feb 2027).

`agent-added.yml` (4.0.0-beta.4, D14) is retired in 4.0.0-beta.7: a harness copy that still has
`harness/config/agent-added.yml` gets a configuration error naming where each entry goes (a check's
date to `checks.d/<ID>.yml` `warn_until`, a rule's to `rules.d/<ID>.yml`, a scan's to `scan-holds.yml`).

#### `fix-hints.yml`

Harness only. The fix text in the pull request comment. Keys: `rules`, `tests`, `reasons`, `checks`,
`dependabot`.

#### `locked-rules.yml`

Community Semgrep rules that move into PR-02-HX (always blocks) on their dates. Key: `steps`. A product
repo may add rule ids in `.harness/locked-rules.yml` (`add:`), never remove one.

#### `release.yml`

Harness repo only (`harness/config/release.yml`): how a release is attested. Keys: `attestation`
(`required`, or `unavailable` once the harness repo is private without GitHub Enterprise Cloud) and
`attestation_unavailable_reason`.

#### `versions.product.yml`

Harness only: what HX-VERSIONS tracks in a product repo (the harness release in its callers). Key:
`components`. The harness repo itself uses `harness/versions.yml`.

#### `owners.yml`

Written by `repo-baseline init`: the people behind `[Dev lead]`, `[Security owner]` and `[Network owner]`
for CODEOWNERS and the alerts. Re-run `init` (or edit it in a pull request) when people change.

Optional `routes:` (4.0.0, kept when `init` runs again): who is assigned a self-improvement issue and who
reviews its pull request, by path. Each rule has `paths` (globs), optional `category`, `assignee` (a
role or a login) and `reviewers`; the first that matches wins. Without it: `dependency-fix`,
`missing-test` and `repo-config` go to the [Dev lead], `new-gate` and `harness-fix` to the [Security
owner]. A bot or agent login is never routed to.

#### `baselines/` and `semgrep-rules/`

`.harness/baselines/`: the dated baselines (`semgrep.baseline.json`, `checkov.baseline.json`, from the
templates) and `history-secrets.baseline.json` (old secrets already rotated, from the Full security scan).
Each is a reviewed change; `expires` lives in `rollout.yml`. `.harness/semgrep-rules/` (optional): the
product's own Semgrep rules, run with PR-02.

#### `baseline.toml`

The repo settings `repo-baseline` applies and verifies (GH-BASELINE). Top-level keys: `tier` (`free`,
or `ghas` when GitHub Secret Protection and Code Security are bought; sets `HARNESS_CODE_SECURITY` and
`HARNESS_SECRET_PROTECTION`), `plan` (the GitHub plan: `free`, `pro`, `team`, `enterprise`; rulesets and
environments on a private repo need pro or better, required reviewers need enterprise),
`expected_visibility` (`private`), `default_branch_fallback` (offline runs only), `config_path_in_repo`
and `settings_path_in_repo` (where this file and `.harness/` live, for CODEOWNERS), `check_id`
(`GH-BASELINE`). Tables: `[repo]`, `[harness_variables]` (`gate_branches`, the source of
`HARNESS_GATE_BRANCHES`), `[security]`, `[branch_ruleset]`, `[tag_ruleset]`, `[environments]` (one
table per environment, such as `[environments.prod]`), `[actions]`, `[access]`, `[oidc]`, `[codeowners]`,
`[code_owners]` (4.0.0-beta.5: the code owners of the integrity and settings paths and, with one owner, the
fallback; `repo-baseline init` writes it), `[labels]` (since 4.0.0 `self_improve = true` creates the self-improvement labels). 4.0.0 also adds
`[harness_variables] self_improve` (values for `HARNESS_AGENT_LOGINS`, `HARNESS_FULL_DRAFT_AUTHORS`,
`HARNESS_SI_WRITER_LOGINS`, `HARNESS_FINDING_ISSUES` and the `HARNESS_SI_*` ids; never a secret and never
the master switch), the environment `harness-self-improve` (default branch only; a config that widens it
is refused) and `deploy_branch_patterns` on an environment (more branches it deploys from; never on
`harness-main` or `harness-self-improve`). `BASELINE_TOKEN` then also needs Secrets: read (names only)
for the `secrets.self_improve` row. Change `tier` and `plan` when the team buys a GitHub plan or add-on. Written by `repo-baseline init` with
`.harness/owners.yml`. The `repo-baseline` tool, run from the product checkout with the harness release
tree beside it: `init` (asks the owners and branches, writes `baseline.toml`, `owners.yml`, CODEOWNERS
and the hook; `--no-hooks`, `--harness-source`), `plan` (shows the difference; `--apply` applies it),
`verify` (GH-BASELINE's check), `oidc` (prints the federated credential subject), `generate`. `--config`
goes before the subcommand. Applying a weaker setting than the floor needs `--allow-weaker`.
Details: `harness/github/repo-baseline/README.md`.

#### Other files a team copies

- The callers in `harness/templates/caller/`: `pr-gate.yml`, `repo-nightly.yml`, `repo-watch.yml`,
  `codeql.yml`, `dependabot-auto-merge.yml`, `full-scan.yml` and (4.0.0) `self-improve.yml`, each pinned
  to a release. `self-improve.yml` is skipped until `HARNESS_SELF_IMPROVE` is `on`.
- `harness/templates/dependabot/dependabot.yml` to `.github/dependabot.yml`.
- `harness/templates/githooks/`: `pre-commit`, `githooks.targets`, `.gitattributes` (the local secret
  hook, installed by `install-hooks.sh`).
- `harness/templates/agents/draft-pull-requests.md` for coding agents, and
  `harness/templates/agents/self-improve-agent.md`, the source of the block `agents-md --write` puts in
  `AGENTS.md` (do not copy it by hand).
- Engine `cloud-agent` only: `harness/templates/copilot/copilot-setup-steps.yml` to
  `.github/workflows/copilot-setup-steps.yml` and `harness/templates/copilot/harness-self-improve.agent.md`
  to `.github/agents/harness-self-improve.agent.md` (`setup.sh self-improve settings` stages both).
- `harness/templates/tests/StartupSmokeTests/` (`App.StartupSmokeTests.csproj`, `HarnessStartupSmoke.cs`
  unchanged, `SmokeSetup.cs` the team's) for PR-10 and EST-10.
- `harness/templates/settings/self-improve.yml`, `self-improve-ignores.yml` and `flaky-tests.yml` (4.0.0).
- `examples/integration-tests/` and `examples/security-tests/`: model tests to adapt
  ([Example tests](#example-tests-integration-and-security)).
- `team-azure-alerts/` (harness repo root): the team's own Azure alert rules; the harness never reads it.
- `setup.env` (Azure answers, gitignored); the FortiGate answers also go to the harness repo's
  `stack-manifest.yml` and `estate.yml` (by pull request).

## 9. Recommended setups

| Setup | What you get | What it needs | Cost |
| --- | --- | --- | --- |
| **Minimal: GitHub only** | The pull request gate with every check, the local secret hook, the Full security scan, the nightly and the watch with Teams posts and the offline dashboard | Part 1 of the setup guide: the callers, `.harness/`, `repo-baseline`, "Final verdict" required, `TEAMS_WEBHOOK_URL` (required without Azure, or the watch stays red on its first match) and `BASELINE_TOKEN`. No Azure | GitHub Actions minutes only |
| **Standard: plus Azure alerts and dashboards** | Minimal plus Azure: SMS and voice paging, the harness alert rules, the three GitHub dashboards | Minimal, then the Azure steps `core`, `notify`, `github-alerts`, `github-dashboards` (`estate-logs` for W-4) | About USD 6 to 10 a month in Azure at 15-minute rules, plus SMS and voice cents |
| **Full: plus Azure and Entra, VPN and FortiGate** | Standard plus the Azure and Entra starter rules and dashboard, the estate jobs in the harness repo, optionally the VPN kit and the FortiGate onboarding | Every Azure step, `core-reader`, an Entra admin for the export, a Global Administrator once for EST-08's Entra read; FortiGate answers | About USD 9 to 13 a month at 15 minutes (about USD 20 at 5 minutes), plus about USD 3.50 and a small forwarder VM (USD 8 to 10) for the VPN kit |

Recommended for a real team: **Standard** on day one, **Full** once the Entra admin is available. Turn on
escalation (`ESCALATION=yes`) as soon as there is a backup person. Leave auto-merge off until the gate
has run green for a few weeks.

## 10. How the harness is installed

- **What lives where.** The harness repo holds everything that runs; a product repo holds seven callers
  (two more, `self-improve.yml` and `self-improve-pr.yml`, only when the team switches self-improvement on), `.harness/` and its own
  security tests ([README, central harness](../README.md#central-harness)).
- **Release tag and image.** Each release is a tag `vX.Y.Z` on a reviewed commit, with a container image
  `ghcr.io/<owner>/dotnet-azure-security-harness:X.Y.Z` pinned by digest in that release's workflows. The
  harness code always runs from that image, never from the product repo.
- **Callers pinned to a version.** Each caller calls the harness workflow at the release's full commit
  SHA with a `# vX.Y.Z` comment. HX-VERSIONS fails a pin that is not a release; WF-01 fails a call to a
  branch, a tag or another repo.
- **Installing in a product repo**: copy the callers (`harness/bin/install-callers`) and settings, run `repo-baseline init`, set the
  secrets and variables, open the pull request, make "Final verdict" required ([SETUP-GUIDE part
  1](SETUP-GUIDE.md#1-github)).
- **Azure**: `harness/azure/setup.sh` once per install, then `add-repo` per product repo (SETUP-GUIDE
  part 2, or the step-by-step part of this guide).
- **Which harness a product repo calls.** The caller templates name the harness as the placeholder
  `OWNER/HARNESS`; the copy step fills in the owner/repo of your harness clone. Each release records
  the repo it was built from (the image's `SOURCE`), and WF-01 accepts only callers of that repo, so a
  renamed harness or another organisation's copy works without a code edit
  ([Renaming the harness repo](#renaming-the-harness-repo)).

**Private harness checklist.** Only when the harness repo is private (the steps are in [README,
central harness](../README.md#central-harness) and [TO-CONFIGURE](TO-CONFIGURE.md); proving it live
is TODO row 9 in [TODO.md](TODO.md)):

1. Harness repo, Settings, Actions, General, Access: allow the organisation's (or the owner's)
   repositories, so callers can use the reusable workflows.
2. Read access for each product repo to the harness image package and the five `scanners/<tool>`
   packages: Package settings, Manage Actions access (or make the packages public).
3. Dependabot access to the private harness repo (organisation settings, Code security, Dependabot,
   "Grant Dependabot access to private repositories"), or no harness-bump pull request arrives.
4. The estate tokens read every product repo they check: `ESTATE_GITHUB_TOKEN` (Contents: read on
   the repos in `.harness/estate.yml` `repos:`, EST-09) and `ESTATE_DEPLOYMENTS_TOKEN` (Deployments:
   read, EST-05); see [Secrets](#secrets-names-only).
5. Each product repo gets the secret `HARNESS_RELEASE_TOKEN` **before** the harness repo goes private:
   a fine-grained token with Contents: read on the harness repo only, stored twice, as an Actions
   secret and as a Dependabot secret (`gh secret set HARNESS_RELEASE_TOKEN -R OWNER/REPO` and
   `gh secret set HARNESS_RELEASE_TOKEN --app dependabot -R OWNER/REPO`). Check that the pr-gate
   caller passes it (the 4.0.0 template does). Without it WF-01 reads no harness release and is ERROR
   on every pull request, Dependabot's too ([TO-CONFIGURE](TO-CONFIGURE.md)).

### One harness per organisation

The harness repo is a library that each organisation owns. Product repos call its reusable workflows
pinned by commit SHA, and every gate runs in the product repo; the harness repo itself lists the
product repos only in `.harness/estate.yml`, for its read-only estate jobs.

- **One organisation, one harness repo** for all its product repos. A private harness repo needs
  Settings, Actions, General, Access set to "Accessible from repositories in the organization"
  (the private harness checklist above).
- **Another organisation gets its own copy, never a shared one.** Self-improvement opens its
  new-gate and harness-fix pull requests in the harness repo; the estate list, the Azure install,
  the alert routes, the tokens and the GitHub App, the data approval and the release approvers all
  belong to one organisation; and agents never get write access to another organisation's harness.
- **Making the copy (with history, without tags).** A fork of a public repo cannot be private, and
  "Use this template" gives a repo with one new commit and no shared history: git then refuses to
  merge a later release of the original ("refusing to merge unrelated histories"), so a template
  copy can never take updates. GitHub's importer copies every tag, and the original's `v*` tags would
  clash with your own releases and fail your HX-RELEASE for ever. Make the copy from a stable release
  instead, into a new empty private repo. A release tag is not on the original's `main`: it is the
  released `main` commit plus one commit that pins the original's harness image in the reusable
  workflows. Copy and merge that `main` commit, the tag's parent `vX.Y.Z^`, never the tag itself (the
  pin would make your gate pull the original's image, and every later merge would conflict on it). Take
  stable releases only: a beta may be cut from another branch and share no `main` history.

  ```bash
  git clone --no-tags --single-branch --branch vX.Y.Z https://github.com/OWNER/dotnet-azure-security-harness harness   # OWNER: the original
  cd harness
  git diff --stat 'vX.Y.Z^' vX.Y.Z       # only the image pin lines in .github/workflows/
  git checkout -b main 'vX.Y.Z^'         # the released main commit, without the pin
  git tag -d vX.Y.Z                      # the clone keeps that one tag locally: drop it
  git remote remove origin
  git remote add origin https://github.com/example/dotnet-azure-security-harness   # example: your organisation
  git push origin main
  ```

  The copy has the full history and no tag. Then reset the original's own settings before the first
  run, in one reviewed pull request: `.harness/estate.yml` (`repos:` names the original's product
  repos; set `hx_release.min_version` to your first own release, so HX-RELEASE checks only your own
  tags), `.harness/baseline.toml` (required reviewers, visibility and the lines marked as test repo
  settings), `.github/CODEOWNERS` (the original's owners), `.harness/stack-manifest.yml` (your shared
  services) and `.harness/accepted-access.yml`. Then install it as for a first install
  ([SETUP-GUIDE](SETUP-GUIDE.md)), including the first mirror run, package access and the
  environments, and cut your own first release `vX.Y.Z` from your `main`: the callers name your copy
  through `install-callers`, and your releases record its own name ([Which harness a product repo
  calls](#10-how-the-harness-is-installed)).
- **Taking updates from the original.** Add the original as a remote that never brings tags, fetch
  one release tag into a ref of its own, merge the tag's parent (the released `main` commit, without
  the image pin) on a branch and open a pull request:

  ```bash
  git remote add --no-tags upstream https://github.com/OWNER/dotnet-azure-security-harness
  git fetch --no-tags upstream refs/tags/vX.Y.Z:refs/upstream/vX.Y.Z
  git checkout -b update-vX.Y.Z main
  git merge 'refs/upstream/vX.Y.Z^'
  ```

  Never `git fetch upstream --tags`: the original's `vX.Y.Z` would take the name your own release of
  that version needs (`git tag -a` refuses an existing tag, and `install-callers` reads the local
  tag). After the merge, cut your own release of that version ([Harness release
  process](#24-harness-release-process-and-versioning)) and follow its CHANGELOG "Upgrading from"
  steps. Keep your own changes small and in your own files (your `.harness/`), so these merges stay
  easy. Tested with git on local repos with the release shape (a pin commit on top of `main`): the
  import, a release of the copy, and a merge of the original's next release whose own settings the
  copy keeps; and on this repo's real history (copy at `v3.4.1^`, merge of `v3.4.3^`: no conflict, no
  pinned image line).
- **Giving back.** A generic improvement goes to the original as a normal pull request. Nothing flows
  automatically in either direction.

## 11. How the harness updates

1. **A new release** is made in the harness repo (release process below). Read its `harness/CHANGELOG.md`
   entry: "Breaking changes" and "Upgrading from" say what a team must do; patch releases are fixes,
   minor releases add checks or options, major releases need a change from the team. **Follow the
   order that "Upgrading from" gives.** When it gives none: Azure first (step 4), then merge the bump in
   each product repo. A release that raises the results table's schema needs `setup.sh core` first: a
   caller on the new release sends no rows to Azure until `HARNESS_AZURE_SCHEMA` is high enough (the
   run's notify step says so).
2. **Each product repo gets a Dependabot harness-bump pull request** from its `github-actions` update
   job: it moves the callers' SHA and `# vX.Y.Z` comment. It is an ordinary pull request, gated by the
   repo's own "Final verdict". Check the release first (`harnesslib.releasecheck verify`, [README,
   Verifying a harness release](../README.md#verifying-a-harness-release)), then merge.
3. **Settings changes** the CHANGELOG lists (a new key, a new caller line, a renamed caller) never go
   onto the Dependabot pull request's branch: one commit that is not Dependabot's makes it an agent's
   pull request, which the integrity checks never pass. When the release needs them, a person makes a
   new branch from the default branch, runs `install-callers --version X --apply` there (it moves the
   pin too), adds the settings changes, opens their own pull request and closes the Dependabot one.
   Re-run `install-hooks.sh` so the hook's rules follow the gate.
4. **Azure** (Contributor on the resource group; Owner when the release changed core or notify): from a
   clone of the harness at the new tag, with the install's `harness/azure/setup.env` copied in (mode
   600; [keep this file](#keep-setup-env)), run `harness/azure/setup.sh plan upgrade`,
   then `upgrade`. It redeploys the github part (rules and dashboards), and core or notify only when
   their revision rose; it pages W-4 once per resource type it writes. A harness rule or dashboard edited in the portal is
   **drift**: the plan shows a table and refuses until you pass `--overwrite-drift` (on `upgrade` or `all`
   the flag covers every step of the run). A deployed step without its drift record (its write failed,
   or the step was deployed before records existed) is refused the same way: check Harness health,
   "Harness resources: last change"; if nobody changed them, run once with `--overwrite-drift`. An
   action group changed in the portal: put the receivers you want in `setup.env` first. The Azure and Entra
   part is never touched by an upgrade: new starter rules are listed as available, to add with
   `estate-alerts --rule NAME`. An install from before 3.4.0 is not upgraded: install 3.4.0 fresh into a
   new resource group. With Claude Code: `/harness-setup upgrade` walks through the plan and asks for
   your yes ([SETUP-GUIDE 2.15](SETUP-GUIDE.md#215-upgrade-the-harness-in-azure)).

Updates in the harness repo (its own Dependabot pull requests, merged changes) do not change installed
repos until a release is cut and each repo merges its bump.

To move a repo to a new release by hand (instead of Dependabot's pull request), run
`harness/bin/install-callers --repo-dir APP` from a harness clone at the new tag, then `--apply`.
It re-pins the callers the repo has and keeps their other lines (the default branch, your edits),
adds callers the new release brings (not `self-improve.yml` unless `--self-improve`), and lists
each caller that differs from the new template so you can compare (new permissions or inputs).
A caller that calls another harness repo is left alone; after the harness repo was renamed or
moved, add `--replace-source OLD_OWNER/OLD_REPO`. For a beta it also writes `harness_channel: beta`
in the same change. Once that change is committed, running it again changes nothing (before the
commit it is refused for uncommitted changes). A caller the team renamed (any workflow file that
calls a harness workflow) is re-pinned where it is, and its template is not added beside it; a
caller that calls another harness repo is listed as `other` and left alone, and when no caller calls
this harness at all the run is refused with the `--replace-source` hint.

**After each upgrade** with self-improvement or agents in use, run `python -m harnesslib agents-md
--write` again and merge the change ([Agent instructions](#agent-instructions-agents-md)).

**Upgrading to 4.0.0** (breaking): follow the CHANGELOG entry "Upgrading from 3.4.x" step by step and
in its order (Azure and the renamed `HARNESS_AZURE_*` variables first, from a clone of the release, then
the harness repo, then each product repo); it is the one list. In short, for a product repo: the
`pr-gate.yml` caller must grant `issues: read` and the `repo-nightly.yml` caller `issues: write` (a
caller without them makes GitHub refuse the whole run), the callers move with `install-callers`
(above), `repo-baseline plan --apply` creates the labels and the environment `harness-self-improve`,
the new `rollout.yml` entries and CODEOWNERS lines are added, and the check id is renamed from
`advisory-watch` to `repo-watch` in `alert-routes.yml`. The new checks start in warn mode until 2027-01-21
([Gate modes](#gate-modes)).

**Upgrading from 4.0.0-beta.2 to 4.0.0-beta.3**, for a product repo on the beta channel, in this order:

1. Before the upgrade, search your own workflows (not the harness callers) for `${{ github.event...`
   or `${{ github.head_ref }}` inside a `run:` script. WF-02 now reports that as expression injection
   (`wf-expression-injection`) and a new WF-02 finding blocks, the upgrade pull request first. Move
   each value to the step's `env:` and use the variable in the script, or record the existing ones with
   `harnesslib wf-baseline`.
2. `install-callers --version 4.0.0-beta.3 --apply` (above) re-pins the callers. In both
   self-improvement callers (`self-improve.yml`, `self-improve-pr.yml`) it also adds the line
   `HARNESS_SI_VARS_TOKEN: ${{ secrets.HARNESS_SI_VARS_TOKEN }}` under `secrets:` (`secret` in its
   output): an environment secret reaches a harness job only when the caller passes it by name. A
   caller kept by hand needs that line added the same way; `self-improve doctor` names a caller that
   lacks it.
3. Optional: the owner makes a fine-grained token with Variables: read on this repo, nothing else,
   and stores it as the secret `HARNESS_SI_VARS_TOKEN` of the environment `harness-self-improve`, never
   at repo level ([Two switches](#two-switches-both-off-by-default)). Without it nothing breaks:
   switching off acts from the next run.
4. No App permission changes; the other callers need no change by hand.
5. With self-improvement in use, run `python -m harnesslib agents-md --write` and merge the change
   ([Agent instructions](#agent-instructions-agents-md)): without the block in `AGENTS.md` the
   nightly HX-SELFIMPROVE fails.
6. The first gate run after the upgrade is the first run of the new yarn audit path for a repo with
   `yarn.lock`: expect the same findings as before. An ERROR there means the audit could not run.
7. Open self-improvement issues follow the detector on the next scan while no work has started on
   them: an issue whose scope changed gets the new scope, a reset plan (the plan role is asked again)
   and loses a go-ahead given for the old scope; an issue-only issue an earlier beta opened moves to
   the person's state (`harness-needs-human`). A task that started keeps its scope. Stopped draft pull
   requests from beta.2 are not migrated: close them, or take them over.

**Upgrading from 4.0.0-beta.3 to 4.0.0-beta.4**, for a product repo on the beta channel, in this order
(the harness repo and the Azure install first: step 4 is a redeploy):

1. `install-callers --version 4.0.0-beta.4 --apply` (above) re-pins the callers. No caller gains a
   line this time.
2. With self-improvement in use, run `python -m harnesslib agents-md --write` and merge the change by a
   person's pull request ([Agent instructions](#agent-instructions-agents-md)): the locked path list
   changed (`agentadded.py`, the Gitleaks configuration). Without it the nightly HX-SELFIMPROVE fails
   `agent_instructions_stale` while self-improvement is on.
3. The harness GitHub App needs one more repository permission, **Secret scanning alerts: Read**, for
   the missed-secret detector. Add it in the App's settings (Permissions and events), then accept the
   changed permissions on each installation (Settings > GitHub Apps > the App > Configure). Without it
   the weekly scan shows a notice and a red step annotation every week, and that detector does not
   run; everything else works.
4. Redeploy the dashboards: `setup.sh upgrade` (or `setup.sh github-dashboards`, revision 8), from a
   clone of the release. Without it the Harness health dashboard has no **Issues** row. `setup.sh
   upgrade` always redeploys `github-alerts` and `github-dashboards`, and `core` or `notify` too when
   their revision rose (`setup.sh status` shows core's and notify's deployed revision beside this release's);
   `setup.sh github-dashboards` alone is the narrow path that writes the dashboards and nothing else.
   `setup.sh upgrade` pages W-4 (monitoring changed) once in any case, because it redeploys the alert
   rules; `setup.sh github-dashboards` alone does not page.
   No other Azure template changed for an estate already at schema 4 (`HARNESS_AZURE_SCHEMA` 4 on the
   repos, the 4.0.0 core): the new issue rows use columns its results table has. An estate still on the
   3.x core (`HARNESS_AZURE_SCHEMA` 3) runs `setup.sh core` first (or `setup.sh upgrade`, which does it
   because the core revision rose): without it the **Issues** and **Self-improvement** panels show an
   error (their columns are not in the table). The core deployment writes the data collection rule and
   the results table, so W-4 (monitoring changed) pages the on-call owner once with a text: tell them
   before you run it.
5. Nothing to set for the missed-secret detector: `missed_secrets` in `.harness/self-improve.yml` is on
   by default (`enabled: true`, `issues_per_scan: 5`), so issues for a person start with the first
   weekly scan after step 3 (at most `issues_per_scan` a scan, never counted against `issues_per_run`).
   Alerts already resolved as a false positive, used in tests or won't fix are not raised;
   `missed_secrets.enabled: false` switches the detector and its `si-secret-alerts` job off.
6. `HARNESS_SI_WRITER_LOGINS` must hold the App's bot login (`<app-slug>[bot]`), as the gate already
   needs: the nightly status now reads it to count the issues the App opened.
7. A repo that wants another mode for a check an agent added lists the id in `.harness/rollout.yml`
   (an unlisted agent-added check is block-new until its date, then counts like any other check).
8. Read the nightly summary's new **Notices** list ([Reading a verdict and the report](#reading-a-verdict-and-the-report)):
   from 14 days before an agent-added date, and for every date a person stretched, it names the
   check and the date. A task left `harness-working` by a switch-off in beta.3 is handed over (or
   resumed by a new go-ahead) at the next decision on its issue: nothing to do by hand.

**Upgrading from 4.0.0-beta.4 to 4.0.0-beta.5**, for a product repo on the beta channel:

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
   pull request ([Agent instructions](#agent-instructions-agents-md)): from `harness/lib` of a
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

**Upgrading from 4.0.0-beta.5 to 4.0.0-beta.6**, for a product repo on the beta channel:

1. Bump the pin with `install-callers --version 4.0.0-beta.6 --apply`, as above.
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

**Upgrading from 4.0.0-beta.6 to 4.0.0-beta.7**, for a product repo on the beta channel and for a
harness copy:

1. Bump the pin with `install-callers --version 4.0.0-beta.7 --apply`, as above.
2. A product repo with self-improvement in use: run `python -m harnesslib agents-md --write` and merge
   it. The locked list changed (`agentadded.py` is gone, `harness/config/rules.d/**` is new);
   HX-SELFIMPROVE reports `agent_instructions_stale` until then.
3. A harness copy: delete `harness/config/agent-added.yml` if it is still there (the 4.0.0-beta.4
   registry is retired with no read-only release, and a copy that has it gets a configuration error in
   every verdict). Move each entry a person added: a check's date to `warn_until` in its
   `harness/config/checks.d/<ID>.yml`, a rule's date to a `harness/config/rules.d/<ID>.yml` file, a
   scan's hold to a `harness/config/scan-holds.yml` entry.
4. Dashboards or queries that read the result reason `agent_rule_window` now read `rule_window`.
5. An agent's new check or rule is now a beta check under `harness/beta/` that never blocks until a
   person graduates it, and a code scanning job an agent adds gets no hold (its alerts count for EST-07
   from its first run). Steps 7 and 8 of the 4.0.0-beta.4 upgrade (an agent-added check is block-new
   until its date; the nightly names agent-added dates) no longer apply.
6. Open self-improvement tasks whose plan writes an `agent-added.yml` entry name a retired file:
   re-plan them (`/replan`) before the next go-ahead.

### Beta releases (opt in)

A harness beta is a pre-release `vX.Y.Z-beta.N`. Betas never reach a repo on the stable channel
(the default): Dependabot proposes only final releases to a stable pin, and WF-02 and HX-VERSIONS fail a
beta pin on the stable channel. To try betas in one repo, from `harness/lib` of a harness clone:

```bash
cd dotnet-azure-security-harness/harness/lib
PYTHONPATH=. python3.12 -P -m harnesslib.channel set --repo-dir /path/to/product-repo --channel beta
```

`-P` keeps the current folder off Python's import path, so `PYTHONPATH=.` is what finds `harnesslib`.
The harness repo is the image's `SOURCE` file, else the clone's github.com `origin` remote; with neither
the command stops (exit 3): pass `--source OWNER/dotnet-azure-security-harness`. Move the pins to the beta and set
`harness_channel: beta` in the same pull request: the command does both in one change, and a beta pin
without the channel is refused by the gate (WF-02).

It writes `harness_channel: beta` to `.harness/updates.yml` and pins the callers at the newest release
(a beta, or a newer final), changing files only; open a pull request with the change. A newer beta is
reported by the nightly HX-VERSIONS row; run the command again to take it. Back to stable:
`set --channel stable` pins the newest final release, and never moves a repo to an older version (on a
beta newer than every final, wait for the final). `show` prints the current channel; `--dry-run` changes
nothing. Exit codes: 0 done, 1 refused, 2 could not look up the releases, 3 configuration problem.

### Renaming the harness repo

The harness repo's name is a property of the release, not of the code: the release build records the
repo that built it in the image (`SOURCE`), and WF-01 accepts only callers of that repo. The image
and its scanner copies are named after it too. GitHub does not redirect a reusable workflow call after a rename, so a
renamed harness repo needs a new release, and every product repo changes its callers by hand
(Dependabot only moves the SHA, never the repo name). 3.4.1 is that release for the rename to
`OWNER/dotnet-azure-security-harness`; its CHANGELOG entry has the exact steps.

1. **Callers.** In each caller `uses:` line, change the repo name and pin the commit of the first
   release built under the new name (v3.4.1 for this rename). For a new install the copy step fills
   the name from the harness clone's `origin` remote ([SETUP-GUIDE 1.1](SETUP-GUIDE.md#11-copy-the-callers-and-settings-in)). An older release fails WF-01 on the new
   name; the old name does not start at all.
2. **Actions allowlist.** Change the harness pattern in `.harness/baseline.toml`
   (`[actions] patterns_allowed`, `<new name>/.github/workflows/*@*`), then re-apply it with
   `repo-baseline --config .harness/baseline.toml plan --repo OWNER/REPO --apply`.
3. **Azure.** Federated credentials carry the repo name. Set `ESTATE_REPO` in `setup.env` to the new
   name, run `setup.sh add-repo <new name>` and `setup.sh core-reader` (delete the estate reader's
   old credential first: it trusts one only), then delete the old-name credentials.
4. **Images.** New releases go to `ghcr.io/<owner>/<new name>` and its `scanners/<tool>` copies.
   Releases from before the rename stay at the old package name. Run "Mirror scanner images to
   ghcr.io" once on `main`, and make each new package readable by the callers (public, or Actions
   access per product repo for a private harness repo).
5. **HX-RELEASE.** A tag made before the rename pins the image under the old name, so it can never
   match the new one. In the harness repo's `.harness/estate.yml` set `hx_release: min_version:` to
   the first release built under the new name (`"3.4.1"` for this rename); older tags are listed as
   not checked.

## 12. Dependabot

Two separate things, often confused:

- **The harness's own Dependabot** (in the harness repo): keeps the harness's pins current (actions,
  Python packages, scanner images). Its pull requests are reviewed and merged in the harness repo, then
  ship in the next release.
- **The product repo's Dependabot** (`.github/dependabot.yml` copied from
  `harness/templates/dependabot/dependabot.yml`, policy in `.harness/updates.yml`): three update jobs,
  weekly on Monday 06:00 UTC. `github-actions` is the harness job, always on: it brings the
  harness-bump pull request. `nuget` and `npm` are app jobs: security updates always on (grouped, never
  auto-merged), version updates weekly by default (`app_version_updates: off | weekly | monthly`). For
  NuGet, `Abp*` and `Microsoft.*` majors are ignored (planned upgrades), which can hold back a security
  fix that needs a new major: EST-07 then reports the alert. App jobs have no major group.
- The harness repo's own `.github/dependabot.yml` has seven jobs (`github-actions`, `pip-harness`,
  `pip-tools`, `docker-scanners`, `docker-harness`, `nuget`, `npm`), daily at 06:00 with a 7-day cooldown.
  The tests and HX-VERSIONS check that `dependabot.yml` and `harness/config/updates.yml` agree, not how
  many jobs there are, so a new entry with its matching job is an additive change.

**How to turn it on per repo**: Settings, Code security, turn on Dependabot alerts and Dependabot
security updates (repo-baseline sets and verifies them), commit `.github/dependabot.yml` and
`.harness/updates.yml`, then check that the update jobs ran (Insights, Dependency graph, Dependabot).

**How it creates pull requests**: security updates arrive as soon as a fix exists, grouped per job
(`<job>-security`; npm split into production and development); version updates arrive on the schedule in
`updates.yml`, grouped (`<job>-minor-patch`, `<job>-major`, and the NuGet groups `nuget-abp`,
`nuget-microsoft`, `nuget-test-tools`), after a 7-day cooldown. The `dependabot-auto-merge` workflow labels
each one `security-update` or `routine-update`. The gate runs on them like on any pull request.

**Auto-merge rules**: off by default (`auto_merge: off` per job). With `patch` or `patch-and-minor`, the
workflow arms GitHub auto-merge, which merges only after "Final verdict" and the required approvals.
Never auto-merged: majors, unknown update types, scanner images, app security groups, pull requests not
from Dependabot, and any repo where "Final verdict" is not required. Also needs "Allow auto-merge" in the
repo settings and `allow_auto_merge = true` in `baseline.toml`.

HX-VERSIONS checks every night that the update jobs run, that `updates.yml` and `dependabot.yml` agree,
and that no manifest is uncovered. EST-07 reports open Dependabot alerts with due dates whether or not a
pull request exists. Full detail: [README, versions and updates](../README.md#versions-and-updates) and
[SETUP-GUIDE 1.4](SETUP-GUIDE.md#14-dependabot).

## 13. FortiGate

The FortiGate is an estate component: it is watched once, from the harness repo.

- **Onboarding settings**: `USES_FORTIGATE=yes`, `FORTIGATE_OWNER`, `FORTIOS_VERSION` (Dashboard, Status,
  System Information in the FortiGate web interface, or `get system status`), and for EST-04 the backup
  storage keys. They belong in the harness repo's `.harness/stack-manifest.yml` (component
  `fortigate-vpn`; an empty version is `version: unknown`, which matches every FortiOS advisory) and
  `.harness/estate.yml` (`fortigate_diff`), by pull request: `setup.sh` reads only `setup.env`, the
  local page prints the lines to paste, and the `/harness-setup` skill opens the pull request after
  your yes ([SETUP-GUIDE
  2.20](SETUP-GUIDE.md#220-fortigate-onboarding)).
- **What the estate watch does**: `estate-watch` reads the Fortinet PSIRT feed and CISA KEV every 4 hours
  and matches the FortiOS version; `EST-01-ESTATE` sweeps KEV every night.
- **The KEV pages**: a FortiOS entry in KEV pages the [Network owner] (W-6) at any hour. Apply the vendor
  workaround now (a KEV page is not tracked, so a decision file entry changes nothing for it). A non-KEV
  match goes to Teams (N-7, or N-9 for a critical internet-facing one, escalated after 24 hours unless
  `advisory-decisions.yml` records a decision).
- **EST-04 backup diff**: schedule configuration backups on the FortiGate to a host that copies them into
  the storage container; the estate reader gets Storage Blob Data Reader on it (`setup.sh core-reader`).
  Every night EST-04 compares the two newest backups; an unapproved change of a watched section is
  `fortigate-change`. A storage account closed to public networks cannot be read from a GitHub-hosted
  runner. Keep `kev_canary` on at least one estate component, or EST-01-ESTATE is ERROR.
- **VPN sign-ins**: the optional VPN kit (`setup.sh estate-vpn`, `VPN_LOG_SOURCE`), with rules V-0 to
  V-6b ([harness/azure/estate/VPN.md](../azure/estate/VPN.md)).

## 14. Paid GitHub features

| Feature | Plan | What it adds | Without it |
| --- | --- | --- | --- |
| Rulesets and environments on a private repo | GitHub Team or higher | The required "Final verdict", code owner review, the `harness-main` environment | Public repos get them on Free |
| GitHub Code Security | Per active committer (free on public repos) | CodeQL (`codeql.yml`), the ruleset's code scanning rule, dependency review (PR-03), code scanning alerts in EST-07 | `HARNESS_CODE_SECURITY` off: no CodeQL, no PR-03; Semgrep, NuGet Audit and the analysers still run |
| GitHub Secret Protection | Per active committer (free on public repos) | Push protection, secret scanning alerts in EST-07 | `HARNESS_SECRET_PROTECTION` off: Gitleaks (PR-04) and the local hook still catch secrets |
| Required reviewers on a private repo's environments | GitHub Enterprise | A person approves each production deploy and each harness release | `repo-baseline verify` shows NOT_CONFIGURED; tag rulesets and `releasecheck` still guard releases |
| Artifact attestations on a private repo | GitHub Enterprise Cloud | Attested release images | Set `attestation: unavailable` in `release.yml` when the harness repo goes private |
| Organisation required workflows | Organisation plan | The gate cannot be switched off by a pull request | GH-GATEPROOF detects it every night instead |

`repo-baseline` sets both tier variables from `tier` in `baseline.toml` (`free` or `ghas`); each
variable can also be forced in `[harness_variables]` (`secret_protection`, `code_security`), default
`auto`: on with `ghas` or on a public repo.
Details: [SETUP-GUIDE 0.3](SETUP-GUIDE.md#03-licences-and-plans) and 1.5, [README section
4](../README.md#tier-switches).

## 15. Identities and permissions

| Identity | Where | Roles | Why |
| --- | --- | --- | --- |
| `id-<stem>-github` (user-assigned managed identity) | Azure, one federated credential per connected repo (`harness-main`) | Monitoring Metrics Publisher on the results DCR only | Writes result rows; it can read nothing |
| `id-<stem>-estate-reader` | Azure, one federated credential for the harness repo's `harness-estate` environment | Monitoring Reader on the subscription, Log Analytics Reader on the workspace, Storage Blob Data Reader on the FortiGate backup container (when set), Reader at `/providers/Microsoft.aadiam` (granted once by a Global Administrator) | EST-08, EST-04: reads only |
| Escalation Logic App (system identity) | Azure | Monitoring Reader on the subscription, Monitoring Metrics Publisher on the DCR | Reads alert state, writes its delivery rows |
| `BASELINE_TOKEN` / `ESTATE_READER_TOKEN` | GitHub secret | Fine-grained token, read only | The nightly's readers |
| `ESTATE_GITHUB_TOKEN`, `ESTATE_DEPLOYMENTS_TOKEN` | GitHub secrets, harness repo | Read only | GH-ORG, EST-09, EST-05 |
| The job token (`GITHUB_TOKEN`) | Every job | Least privilege per job; pull request jobs read only | Set by GitHub |
| The harness GitHub App (4.0.0, self-improvement engine `runner`) | Installed on the repos; `HARNESS_SI_APP_ID` (variable), `HARNESS_SI_APP_PRIVATE_KEY` (environment `harness-self-improve`) | Contents write, Pull requests write, Issues write, Actions read, Metadata read; Workflows write only on the harness repo; never Administration or Actions write | Pushes the checked patch to `harness-si/` branches and opens the draft pull request; marks it ready and puts it back to draft (a token scoped to Pull requests and Contents write: GitHub refuses both calls without Contents write), so the final gate run starts; its jobs run no AI |
| `HARNESS_SI_AGENT_TOKEN` (4.0.0, engine `cloud-agent`) | Environment `harness-self-improve` | A person's fine-grained token (a dedicated machine user with a Copilot seat is best): selected repos, Metadata read, Actions, Contents, Issues and Pull requests read and write | Starts the Copilot cloud agent (GitHub accepts no App token for that); never in a job that runs AI or pull request code |
| The self-improvement AI credential | Environment `harness-self-improve` | Copilot: the job token (`copilot-requests: write`) or `HARNESS_SI_COPILOT_TOKEN`; Claude: `HARNESS_SI_ANTHROPIC_API_KEY`; Claude subscription: `HARNESS_SI_CLAUDE_OAUTH_TOKEN`; Foundry: OIDC, Cognitive Services User on one resource | The model calls; no GitHub write |
| `HARNESS_DRILL_TOKEN` (4.0.0) | Environment `harness-drills`, harness repo | Fine-grained, the drill test repos only | The scheduled drills |
| The person running setup | Their own sign-in | Per step (SETUP-GUIDE 2.1); temporary rights removed after `access check` | Setup never stores their credentials |

No harness identity can merge in practice (the ruleset needs a code owner approval none of them can
give), none can change rulesets or settings, and HX-SELFIMPROVE fails and alerts (SI-2) if a merge by one
of them is ever seen.

Nobody, Claude included, ever needs your password or a token: you sign in yourself.

## 16. Azure resources

Every resource type the templates in `harness/azure/` create:

| Type | What |
| --- | --- |
| `Microsoft.OperationalInsights/workspaces` | The Log Analytics workspace `log-<stem>` |
| `Microsoft.OperationalInsights/workspaces/tables` | The results table `HarnessResults_CL` |
| `Microsoft.OperationalInsights/workspaces/savedSearches` | The `HarnessSignin()` parser of the VPN kit |
| `Microsoft.Insights/dataCollectionRules` | The results DCR `dcr-<stem>-results`; the VPN forwarder rule |
| `Microsoft.Insights/diagnosticSettings` | The Activity Log export |
| `microsoft.aadiam/diagnosticSettings` | The Entra audit (and optional sign-in) export |
| `Microsoft.Insights/actionGroups` | `ag-<stem>-page`, `ag-<stem>-page-text` (only with a text SMS number), `ag-<stem>-page-backup`, `ag-<stem>-notify` |
| `Microsoft.Insights/scheduledQueryRules` | The log alert rules (`alert-<stem>-<name>`) |
| `Microsoft.Insights/activityLogAlerts` | W-4c, the Activity Log export watch |
| `Microsoft.Insights/metricAlerts` | `RunsFailed` alerts on the Logic Apps |
| `Microsoft.Insights/webtests` | Optional exposure tests (Swagger, Hangfire) |
| `Microsoft.Logic/workflows` | `logic-<stem>-teams` and `logic-<stem>-escalation` |
| `Microsoft.ManagedIdentity/userAssignedIdentities` | `id-<stem>-github`, `id-<stem>-estate-reader` |
| `Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials` | One per connected repo (OIDC, no secret) |
| `Microsoft.Authorization/roleAssignments` | The roles in section 15 |
| `Microsoft.Dashboard/dashboards` | The four dashboards |
| `Microsoft.Dashboard/dashboards/dashboardDefinitions` | Each dashboard's panels |
| `Microsoft.Storage/storageAccounts` | Not created: the team's own account with the FortiGate backups, read as `existing` to grant the role |
| `Microsoft.Storage/storageAccounts/blobServices` | Its blob service (read only, as above) |
| `Microsoft.Storage/storageAccounts/blobServices/containers` | The backup container: Storage Blob Data Reader for the estate reader (EST-04) |
| `Microsoft.CognitiveServices/accounts` | Optional, never deployed by 4.0.0: the Microsoft Foundry (AI Services) account for self-improvement provider `foundry`, key auth off. `setup.sh plan self-improve-foundry` shows its what-if; the owner approves the cost and deploys |
| `Microsoft.CognitiveServices/accounts/deployments` | Optional, as above: the one Claude model deployment in that account |

Every resource is tagged `workload=security-harness`, `harness-install=<stem>`, `harness-part` and
`managed-by`; `harness/azure/setup.sh status` lists them, with drift.

## 17. Secrets and token rotation

- **Reader tokens** (`BASELINE_TOKEN`, `ESTATE_READER_TOKEN`, `ESTATE_GITHUB_TOKEN`,
  `ESTATE_DEPLOYMENTS_TOKEN`) are fine-grained personal access tokens or a GitHub App. HX-VERSIONS warns
  14 days before one expires. Rotate: create the new token with the same read permissions, then
  `gh secret set NAME --env harness-main` (or the scope in the secrets table), and run the nightly by
  hand. A GitHub App is better for a team: not tied to one person.
- **`TEAMS_WEBHOOK_URL`**: a bearer secret. Rotate by creating a new Workflows webhook, updating the
  GitHub secret and, with Azure Teams posts, running `setup.sh notify` with the new value in your shell
  (`read -rs TEAMS_WEBHOOK_URL && export TEAMS_WEBHOOK_URL`), then `unset TEAMS_WEBHOOK_URL`.
- **Heartbeat URLs**: replace the secret when the UptimeRobot monitor changes.
- **Self-improvement credentials** (`HARNESS_SI_COPILOT_TOKEN`, `HARNESS_SI_AGENT_TOKEN`,
  `HARNESS_SI_ANTHROPIC_API_KEY`, `HARNESS_SI_APP_PRIVATE_KEY`, `HARNESS_SI_CLAUDE_OAUTH_TOKEN`) and `HARNESS_DRILL_TOKEN`: rotate in the
  provider (or the App's settings), then `gh secret set NAME --env harness-self-improve` (`--env
  harness-drills` for the drill token). Never at repo level. `setup.sh self-improve doctor` confirms the
  names are present; a token's expiry is not visible to the harness, so note it in the team's calendar
  (the Claude subscription token is the exception: set `HARNESS_SI_CLAUDE_OAUTH_TOKEN_CREATED` and the
  harness warns 30 days before its one-year end).
- **Azure**: there is no stored Azure secret. The identities use federated credentials (OIDC).
- **A secret found in code** is leaked: rotate it at the source the same day (`secret-found`).

## 18. Cost

| Item | Cost a month |
| --- | --- |
| GitHub Actions | Minutes per pull request and night; drafts run only the quick checks |
| Harness alert rules (`github-alerts`) | About USD 5.50 at 15 minutes, about USD 9.50 at 5 minutes |
| Azure and Entra starter rules (`estate-alerts`) | About USD 3.50 at 15 minutes; W-4c is free |
| Paging path (`notify`) | About USD 0.10 per Logic App alert; SMS and voice a few cents each |
| VPN kit | About USD 3.50 for the rules; a forwarder VM about USD 8 to 10 |
| Log Analytics | Harness rows are small (cents); AuditLogs and AzureActivity depend on the tenant; retention beyond 31 days about USD 0.10 per GB |
| Escalation | One more rule (`page-not-acknowledged`), about USD 0.50 |
| UptimeRobot heartbeats | Heartbeat monitors need a paid UptimeRobot plan |
| Dashboards | Free |
| GitHub Code Security, Secret Protection | Per active committer (see section 14) |
| Self-improvement (off by default) | AI spend capped by `limits` (default at most USD 10 a day and USD 50 a month per repo) and `budget_usd` per issue; plus Actions minutes (`actions_minutes` per issue). |
| Harness rules SI-1 to SI-5 | Six more log rules in `github-alerts` (4.0.0); `setup.sh plan github-alerts` prints their cost |
| Scheduled drills | About 1.5 hours of Actions a month in the harness repo |

Each `setup.sh plan` prints the cost of exactly the rules it is about to create. Prices are list prices;
check them for your region.

## 19. Onboarding a new product repo

1. Follow [SETUP-GUIDE part 1](SETUP-GUIDE.md#1-github): copy the callers and `.harness/`, fill in
   `app.yml`, `stack-manifest.yml` and `rollout.yml`, run `repo-baseline init`, set the secrets and the
   `harness-main` environment.
2. Run the Full security scan and set the rollout dates from its counts.
3. Open the onboarding pull request, merge it, run `repo-baseline --config .harness/baseline.toml plan
   --repo OWNER/APP --apply`, then `verify`.
4. Connect Azure: `harness/azure/setup.sh add-repo OWNER/APP` from the harness repo (pages W-4 once).
5. Add the repo to the harness repo's `.harness/estate.yml` `repos:` and any shared service it uses to the
   harness repo's `stack-manifest.yml` with `scope: estate` (EST-09).
6. Once Teams is connected, run the repo watch by hand once. Its first run is red by design (ERROR
   `state_reset`, one Teams post that holds back the old history; KEV matches still page). The same
   happens after a lost Actions cache.
7. After the first nightly: review the GH-ACCESS baseline and commit `baseline_recorded_at`.
8. 4.0.0: write the agent instructions (`agents-md --write`), add the startup smoke test project and
   `startup_smoke` ([SETUP-GUIDE 1.14](SETUP-GUIDE.md#114-the-400-checks-npm-audit-the-app-starts-licences)).
   Self-improvement and finding issues stay off unless the team decides otherwise
   ([SETUP-GUIDE 1.15](SETUP-GUIDE.md#115-self-improvement-optional-off-by-default)).

## 20. Onboarding a new developer

1. Clone the harness repo and open `harness/setup-guide/index.html` (or read `harness/docs/USING.md` on
   GitHub at your release). Read [section 2](#2-day-to-day-developer-workflow) and
   [section 5](#5-response-cards) (ten minutes).
2. Install Gitleaks 8.25 or later; build the solution once so the pre-commit hook turns on.
3. Open pull requests as drafts; mark them ready when done.
4. Know where the response cards are ([section 5](#5-response-cards)) and who to ask
   ([section 7](#7-who-to-ask)).
5. With on-call duty: get Monitoring Contributor on the harness resource group, install the Azure mobile
   app, and read [Incident and page response](#incident-and-page-response-what-to-do-when-paged). Add the person's number with `PAGE_SMS` and
   `setup.sh notify` ([SETUP-GUIDE 6.4](SETUP-GUIDE.md#64-rotate-the-on-call-person)).

## 21. Offboarding and teardown

- **A person leaves**: remove their numbers and address from `setup.env` and run `setup.sh notify`;
  rotate any token they created; remove their GitHub access and update `.harness/owners.yml` and
  CODEOWNERS; GH-ACCESS shows what is left.
- **A person leaves** with the `setup.env` copy: make sure the team still has it
  ([keep this file](#keep-setup-env)).
- **A product repo leaves** (no command does this yet; these steps come from reading the code, not from
  a live test). In this order:
  1. **Repo admin, the ruleset first.** In the product repo, Settings, Rules, ruleset
     `baseline-default-branch`: remove the required check "Final verdict" (and the code scanning rule
     if CodeQL goes too), or delete the ruleset. It has no bypass actor, so otherwise no pull request
     can merge once the callers are gone: nothing reports "Final verdict" any more. The tag rulesets
     (`baseline-release-tags`, `baseline-release-tag-creation`) can stay.
  2. **One pull request** that deletes the harness callers in `.github/workflows/` (seven since
     4.0.0, with `self-improve.yml`; with engine `cloud-agent` also `copilot-setup-steps.yml` and
     `.github/agents/harness-self-improve.agent.md`), the harness block in `AGENTS.md`, `.harness/`,
     `.githooks/` with its import in `Directory.Build.targets`, the harness lines in
     `.github/CODEOWNERS` and, if unwanted, `.github/dependabot.yml`.
  3. **Repo admin**: run `setup.sh self-improve off --repo OWNER/REPO` first if it was on; delete the
     `harness-main` and `harness-self-improve` environments (their secrets go with them), uninstall the
     harness GitHub App from the repo, any repository
     secrets of the same names, the variables setup wrote (`HARNESS_AZURE_CLIENT_ID`,
     `HARNESS_AZURE_TENANT_ID`, `HARNESS_AZURE_SUBSCRIPTION_ID`, `AZURE_MONITOR_DCR_ENDPOINT`,
     `AZURE_MONITOR_DCR_ID`, `HARNESS_AZURE_SCHEMA`) and the other `HARNESS_*` variables.
  4. **In the harness repo**: remove the repo from `.harness/estate.yml` `repos:` and from
     `DAILY_WATCH_REPOS` in `setup.env`. If it is the install's `GITHUB_REPO`, set `GITHUB_REPO` to
     another connected repo. Delete its federated credential (`setup.sh status` lists them, named
     `github-<owner>-<repo>-<environment>-<hash>`, environment `harness-main` by default):
     `az identity federated-credential delete -g <resource group> --identity-name id-<stem>-github -n <name>`.
     Then `harness/azure/setup.sh github-alerts`, so the missed-run rules stop expecting the repo (both
     page W-4 once).
  5. **Each developer**: `git config --unset core.hooksPath` in their clone.
- **Removing Azure parts**: `harness/azure/setup.sh teardown github` (rules and dashboards of the github
  part), `teardown harness` (the GitHub part and the core part), `teardown all` (everything, the Azure and
  Entra part too). A bare `teardown` names the three targets and deletes nothing. It asks for the resource
  group name; with `--yes` it needs `--confirm-group NAME`. `--keep-github` keeps the GitHub variables.
  The Entra read role at `/providers/Microsoft.aadiam` is removed by a Global Administrator with the
  command teardown prints.

## 22. Logs and retention

| What | Where | Kept |
| --- | --- | --- |
| Harness rows | `HarnessResults_CL` | `HARNESS_TABLE_RETENTION_DAYS` (365) |
| Activity Log | `AzureActivity` | `HARNESS_ACTIVITY_RETENTION_DAYS`, else the workspace default (`RETENTION_DAYS`, 30) |
| Entra audit and sign-in logs | `AuditLogs`, `SigninLogs` | Workspace default |
| VPN sign-ins | `Syslog` (FortiGate syslog), `CommonSecurityLog` (only with Microsoft Sentinel), or `SigninLogs` | Workspace default |
| Run archives | GitHub artefacts of each run | 90 days (pr-gate, repo-nightly, estate-github, estate-azure); 30 days (repo-watch, estate-watch) |
| Dashboard history and the watch and alert state | The Actions cache | 30 days of records; GitHub evicts a cache entry unused for 7 days, which resets the state (the watch then reports ERROR `state_reset` once) |
| Delivery records | `deliveries.jsonl` in the run archive and `RecordType=delivery` rows | As above |

Retention is never lowered unless you pass `--lower-retention`. Example queries:
SETUP-GUIDE, [Confirm rows arrive](SETUP-GUIDE.md#211-confirm-rows-arrive) and [Where results live](SETUP-GUIDE.md#65-where-results-live).

## 23. Testing the harness

- **Unit tests**: `(cd harness && python -m pytest -q)` plus the advisory watch and repo-baseline suites;
  in the harness repo they run on every pull request as HX-SELFTEST.
- **Planted scenarios** (`harness/validate/plants/run.py`): every security fix has a plant that was
  BYPASSED before the fix and BLOCKED after.
- **The release suite** (`harness/validate/release-suite.sh`): T1 the three unit suites, T2 the plants,
  T7 the docs check (`docs_check.py`) and this guide's staleness and coverage tests.
- **Live tiers** (test repos and test installs only, each step confirmed by the owner):
  `harness/validate/live/drills.sh` (T3, gate drills), `azure.sh` (T4, the Azure install, with
  `rules_kql.py`, `panel_queries.py` and `vpn_kql.py` read-only against the workspace), `release.sh` (T5)
  and `upgrade.sh` (T6, upgrade path and fresh install).
- **The fire drill** after an install: [SETUP-GUIDE part 5](SETUP-GUIDE.md#5-how-to-test-fire-drill).
- **The scheduled drills** (4.0.0, harness repo): `drills.yml` runs the live gate drills and the estate
  drills once a month on disposable test repos and sends one Azure row per scenario; a drill the gate
  did not block fires SI-5 ([`drills.yml`](#drillsyml), owner setup in
  [SETUP-GUIDE 5.9](SETUP-GUIDE.md#59-scheduled-drills-harness-repo-only)).

How to run each: [TESTING.md](TESTING.md).

## 24. Harness release process and versioning

`harness/VERSION` holds one semver value, shown in every summary, row and dashboard. Every change adds a
`harness/CHANGELOG.md` entry: patch for a fix, minor for a new check or option, major when a team must
change something. Until the hand-over a release may still carry breaking changes, listed under "Breaking
changes" and "Upgrading from".

A release has four steps; before step 2 the release suite must pass on the merge commit
(`harness/validate/release-suite.sh --jobs 3` with `HARNESS_DOCS_DENYLIST` set; `--quick` is never a
release pass). (1) Merge the change with VERSION and CHANGELOG. (2) **Build**: run `release.yml` step
`build` (approved in `harness-release`; builds and attests the image). (3) **Tag**: a repo admin pastes
the tag command from the build summary (`harness/bin/pin-image.sh` pins the image, the tag is pushed only
after `releasecheck verify` says OK; tags are permanent). (4) **Publish**: run `release.yml` step
`publish`. Details: [README, Releasing the harness](../README.md#releasing-the-harness).

## 25. Scripts and tools reference

| Script | For | What it does |
| --- | --- | --- |
| `harness/azure/setup.sh` | Azure admin | The Azure setup, upgrade, status and teardown (section 8) |
| `repo-baseline` (`harness/github/repo-baseline/repo-baseline`) | Repo admin | `init`, `plan`, `plan --apply`, `verify`, `oidc`: repo settings, rulesets, environments, CODEOWNERS |
| `install-hooks.sh` (`harness/bin/`) | Dev lead | Installs or refreshes the local secret hook in a product repo |
| `mirror-images.sh` (`harness/bin/`) | Harness maintainer | Copies the scanner images to ghcr.io (the `mirror-scanners` workflow runs it) |
| `pin-image.sh` (`harness/bin/`) | Repo admin, release step 3 (tag) | Writes the released image pin into the workflows |
| `run-local.sh` (`harness/validate/`) | Developer | Runs the gate's checks locally with Docker |
| `docs_check.py` (`harness/validate/`) | Maintainer | Links, anchors, dashes and denied names in the docs |
| `release-suite.sh` (`harness/validate/`) | Maintainer | Every offline test tier on one commit (`--quick`, `--jobs N`, `--tier T1,T2,T7`, `--out DIR`; `PYTHON`, `HARNESS_DOCS_DENYLIST`) |
| `harness/validate/plants/run.py` | Maintainer | The planted scenarios |
| `drills.sh`, `azure.sh`, `release.sh`, `upgrade.sh` (`harness/validate/live/`) | Owner, test installs only | Live tiers T3 to T6 |
| `rules_kql.py`, `panel_queries.py`, `vpn_kql.py` (`harness/validate/live/`) | Maintainer | Read-only checks of the alert rules, dashboard panels and VPN parsers against a workspace |
| `build.py` (`harness/setup-guide/`) | Anyone changing the guide | Rebuilds `index.html` from its sources (`--check` compares) |
| `progress.py` (`harness/setup-guide/`) | The Claude skill | Writes the live progress the page shows |
| `inventory.py` (`harness/setup-guide/`) | Maintainer | Lists everything the guide must cover (the coverage test uses it) |
| `build_dashboard.py` (`harness/azure/dashboards/`) | Maintainer | Generates the four dashboards' JSON |
| `questions.py` (`harness/azure/lib/`) | Maintainer | Reads `setup-questions.json`; `--write-example` regenerates `setup.env.example` |
| `make_samples.py` (`harness/github/repo-baseline/`) | Maintainer | Regenerates the repo-baseline samples (`--check` compares) |
| `python -m harnesslib agents-md` (`--write`, `--check`) | Dev lead | Writes or checks the harness's agent instructions block in `AGENTS.md` ([Agent instructions](#agent-instructions-agents-md)) |
| `PYTHONPATH=. python3.12 -P -m harnesslib.channel` (from `harness/lib`; `show`, `set --channel beta\|stable`) | Dev lead | Opts a repo in or out of beta releases ([Beta releases](#beta-releases-opt-in)) |
| `python -m harnesslib licences --sbom-out FILE` | Developer | Writes the CycloneDX SBOM of the build locally |

Job-internal scripts (`setup-job.sh`, `notify.sh`, `archive-digest.sh`, `image-tree-check.sh` (the
release's and the gate's check that the built harness image holds exactly the source tree, since
4.0.0 beta.5), `req-check.sh` (refuses a requirements file that is not plain ASCII, holds a
coding comment or names anything but versions and hashes, before every `pip install -r`, since 4.0.0
beta.5), and since 4.0.0 the self-improvement helpers `ai-role.sh`, `si-route.sh`,
`si-start-record.sh`, `si-parent.sh`, `si-exclude.sh`, `si-dependabot.sh`) are run by the workflows,
never by people. The agent hooks in
`harness/selfimprove/hooks/` are loaded by Copilot and Claude Code inside the self-improvement jobs.

## 26. Troubleshooting and FAQ

| Problem | Fix |
| --- | --- |
| "Final verdict" fails with "missing result" | A job crashed or was skipped; open the run, read the first red job, re-run. [SETUP-GUIDE 7.7](SETUP-GUIDE.md#77-final-verdict-fails-with-missing-result) |
| "Final verdict" stays "expected" | Only a pull request that is not a draft, into the default branch, reports it: mark the draft ready. Pull requests into other branches report "Branch verdict" or "Draft verdict". A pull request retargeted to the default branch (GitHub does this when its base branch is deleted after a merge) starts no run: push a commit, or close and reopen it |
| PR-01 fails with NU1004 or "lock file out of date" | `dotnet restore --force-evaluate`, commit the lock file ([7.9](SETUP-GUIDE.md#79-pr-01-fails-with-nu1004-or-lock-file-out-of-date)) |
| PR-06 or PR-06-SEC ERROR `no_trx_files`, or `no_security_tests_found` | Name the security test project `*.SecurityTests` or add it to `security_test_projects` ([7.8](SETUP-GUIDE.md#78-pr-06-or-pr-06-sec-error-no_trx_files-or-pr-06-sec-fail-no_security_tests_found)) |
| WF-01 `skip_ci_marker` | Remove the skip marker from the title, body or commit messages; push a commit |
| ERROR from missing token permissions | Give `BASELINE_TOKEN` the read permissions in Appendix B ([7.3](SETUP-GUIDE.md#73-error-from-missing-token-permissions)) |
| `AADSTS700213` or "No matching federated identity record found" | The repo is not connected or the subject changed: `setup.sh add-repo` ([7.1](SETUP-GUIDE.md#71-aadsts700213-or-no-matching-federated-identity-record-found)) |
| Rows do not arrive in `HarnessResults_CL` | [7.2](SETUP-GUIDE.md#72-rows-do-not-arrive-in-harnessresults_cl) |
| Scheduled workflows stopped running | A public repo with 60 days of no activity: re-enable them ([7.10](SETUP-GUIDE.md#710-scheduled-workflows-stopped-running)) |
| W-3 fires for every deploy | Set `PIPELINE_CALLER_IDS` ([7.12](SETUP-GUIDE.md#712-rule-w-3-fires-for-every-pipeline-deploy)) |
| Entra rules never fire | The Entra export is missing: `setup.sh estate-logs` ([7.11](SETUP-GUIDE.md#711-entra-rules-never-fire)) |
| A setup plan says REFUSED | Read the line: it names the cause and the fix (drift, a stale rule, a lower retention, a name in use) |
| I was paged while someone ran setup | Expected: W-4 pages once per resource type a setup step writes. Acknowledge it |
| An e-mail receiver gets no alerts | The 30-minute confirmation code was missed: run `setup.sh notify` again |
| EST-07 ERROR `no_codeql_analysis_on_default_branch` | Clears after CodeQL's first run on the default branch |
| GH-ACCESS FAIL `baseline_marker_missing` | Commit the `baseline_recorded_at` line the detail gives |
| The watch stays red with no Teams channel | Without Azure a match must reach Teams: set `TEAMS_WEBHOOK_URL` |
| Every caller fails to start, or the image pull is denied | The harness repo went private: allow Actions access from the product repos and give each repo Read on the harness image and the `scanners/*` packages (TO-CONFIGURE, "Private harness repo") |
| The watch is red with `state_reset` | Expected on the first run and after a lost Actions cache ([SETUP-GUIDE 7.4](SETUP-GUIDE.md#74-the-actions-cache-state-was-lost), [7.6](SETUP-GUIDE.md#76-many-posts-from-the-watchs-first-run)) |
| Teams returns 429 | Teams throttling; the post is retried on the next run ([7.5](SETUP-GUIDE.md#75-teams-returns-429-too-many-requests)) |
| After upgrading to 4.0.0 a whole gate or nightly run fails to start | The caller lacks `issues: read` (pr-gate) or `issues: write` (repo-nightly): copy the 4.0.0 caller template |
| `setup.sh self-improve on` is refused | The default-branch `.harness/self-improve.yml` is missing, says `enabled: false`, is not valid, or has no data approval: merge the file first |
| A self-improvement issue sits in `harness-waiting` | The status comment names the reason: the start policy, a limit reached, or no data approval. Give the go-ahead with `harness-go-ahead`, or wait for the limit to reset |
| A `harness-go-ahead` label was removed | It did not count: the person is not in `go_ahead_by` (repo admins when empty), lacks write access, is a bot, or the issue body was edited by someone else |
| HX-SELFIMPROVE `agent_instructions_stale` | From `harness/lib` of a harness clone at the pinned release, run `HARNESS_REPO_ROOT=../../../APP ~/.venvs/harness/bin/python -m harnesslib agents-md --write` and merge the change ([Agent instructions](#agent-instructions-agents-md)) |
| HX-COVERAGE ERROR `inventory_incomplete` | A workflow the repo calls could not be read (often the private harness repo): give the nightly read access, or ignore until hand-over |
| PR-01-JS ERROR `audit_could_not_run` on a yarn 2 or later repo | The runner has no corepack for that yarn version; check the run log |

## 27. Limitations: what the harness does not catch

- It checks code, dependencies, settings and logs it can read; it is not a penetration test and does not
  find business-logic flaws.
- Semgrep and CodeQL find known patterns only; a security test the team did not write proves nothing.
- Without GitHub Code Security there is no CodeQL and no dependency review; without Secret Protection no
  push protection on private repos.
- The required check is matched by name, so a ruleset alone cannot prove that the harness reported it;
  GH-GATEPROOF checks every merge the next night, and only an organisation required workflow prevents
  it.
- Without Azure there is no SMS, voice or escalation, and no Entra or Azure activity alerts.
- A change to the Entra diagnostic setting is not in any subscription's Activity Log: EST-08 checks it
  nightly, not in minutes.
- The advisory watch: ASP.NET Zero has no public advisory feed (only ASP.NET Boilerplate is watched);
  manifest versions are kept current by hand and nothing checks them (update `stack-manifest.yml` after
  each upgrade, SETUP-GUIDE 6.3); a gap in runs longer than a feed's window (30 to 45 days) can miss
  advisories; the 24-hour escalation needs Azure; `managed_by: vendor` matches are information unless in KEV.
- App Dockerfiles have no update job yet; the Semgrep rule packs are fetched live and are not pinned.
- Self-improvement: a hosted runner has no outbound network limit, so with engine `runner` an injected
  agent could send repo source out (use `cloud-agent` for sensitive private code); a Copilot cloud agent
  session cannot be stopped by the harness; the AI's cost for Copilot is estimated, not reported.
- PR-11 takes npm licences from the lock file the pull request carries, not from the registry.
- Known gaps per release: the CHANGELOG's "Not changed, known" and [TODO.md](TODO.md).

## 28. Hand-over checklist

Before the harness is handed to the team ([TO-CONFIGURE.md](TO-CONFIGURE.md) has each item):

- [ ] Harness repo and product repos private; callers' access to the private harness repo and the
  harness image and scanner packages granted; Dependabot access to the private harness repo granted
  (organisation settings, "Grant Dependabot access to private repositories"), or no harness-bump pull
  request arrives
- [ ] `harness/config/release.yml` set to `attestation: unavailable` (with the reason) in the same pull
      request as the visibility change, if the plan has no GitHub Enterprise Cloud
- [ ] Real owners in `.github/CODEOWNERS`, `owners.yml` and `rollout.yml`; two different people as code
      owners
- [ ] Team values in `baseline.toml` (no `# TEST REPO` lines), `repo-baseline plan --apply`, `verify` all PASS
- [ ] Reader tokens created by the team (a GitHub App preferred), expiry dates noted
- [ ] Rollout dates set from the real backlog
- [ ] Azure installed with the team's values; on-call numbers and e-mails confirmed; escalation on
- [ ] The setup person's temporary rights removed (`setup.sh access check`)
- [ ] `harness/azure/setup.env` stored where the team can get it; its keeper named
- [ ] The fire drill passed
- [ ] PR-01-JS and PR-11 moved to `block-new` in `rollout.yml` before 2027-01-21 (or new dates set)
- [ ] Self-improvement: off unless the team decided otherwise; if on, the team's own data approval in
      `self-improve.yml`, its own GitHub App, tokens and keys in `harness-self-improve`, `start: never` for
      the first week
- [ ] `HARNESS_FINDING_ISSUES` on or off as the team wants

## 29. Glossary

| Term | Meaning |
| --- | --- |
| Gate | The pull request checks (`pr-gate.yml`) |
| Final verdict | The one required check; only a full gate run into the default branch (or a push) reports it |
| Draft verdict | What a light gate run reports; never a pass |
| Branch verdict | A full gate run into a branch listed in `HARNESS_GATE_BRANCHES` |
| Light gate, full gate | The quick checks only, or every check |
| Rollout mode | `block`, `block-new`, `warn-until`, `warn` per check |
| Baseline (dated) | Known backlog findings that warn until a date |
| Suppression | A reviewed, time-limited exception in `suppressions.yml` |
| KEV | CISA's Known Exploited Vulnerabilities catalogue; a KEV match pages |
| Response card | The first steps for a check's finding |
| Estate | Shared services (Entra ID, Azure, the FortiGate, GitHub Actions) watched once from the harness repo |
| Stem | The install's short name, from the resource group (`rg-harness` gives `harness`) |
| Part | core, github, or Azure and Entra: who owns a resource and what `upgrade` touches |
| Drift | A harness resource changed outside setup |
| W-, N-, V- items | Wake-up, not wake-up and VPN alert routes |
| Run archive | The artefact every run uploads with its results and report |
| Harness bump | The Dependabot pull request that moves a product repo to a new release |
| DCR | Data collection rule: the Azure endpoint the jobs send result rows through |
| OIDC, federated credential | GitHub proves which repo and environment a job runs in; the federated credential on the harness identity trusts exactly that, so no Azure secret is stored |
| Action group | The Azure list of receivers (SMS, voice, e-mail) an alert rule sends to |
| Logic App | An Azure workflow; the harness uses one to post to Teams and one to escalate |
| Lock table | The rules for which rollout modes each check may take (`policy.py`) |
| Wake-up list | The alert routes that page a person (`level: call` or `level: text` in `alert-routes.yml`) |
| Starter kit | The Azure and Entra rules and dashboard the harness installs once; the team's after install |
| REFUSED | A plan line from `setup.sh`: the step will not run until the reason it gives is fixed |
| Plant | A planted finding used to prove a check blocks (`harness/validate/plants/`, the fire drill) |
| Self-improvement | The harness finding its own gaps and having an AI propose fixes as draft pull requests; off by default |
| Agent pull request | A pull request by a bot or an agent identity (`HARNESS_AGENT_LOGINS`); always the full gate and HX-BOTPR |
| Agent-locked | A path no agent change may touch (workflows, settings that decide what blocks, agent instructions) |
| Go-ahead | The label `harness-go-ahead` from an allowed person, letting a waiting task start |
| Master switch | The repo variable `HARNESS_SELF_IMPROVE`; exactly `on` runs self-improvement |
| Startup smoke | PR-10 and EST-10: the app is built and started, and its health path must answer |
| SBOM | Software bill of materials: the list of packages in the build (CycloneDX, artefact `harness-sbom-build-test`) |
| Beta channel | `harness_channel: beta` in `updates.yml`: the repo takes pre-releases |
| Scheduled drills | The monthly live drills in the harness repo (`drills.yml`) |

## 30. Keeping this guide current

This guide is part of every change. Any pull request that changes behaviour, a setting, a setup step, a
workflow, a check, an alert rule or a script updates, in the same pull request:

1. the sources: this file (`harness/docs/USING.md`) for usage, `harness/docs/SETUP-GUIDE.md` and
   `harness/azure/setup-questions.json` for setup, `harness/setup-guide/journey.json` for the setup
   journey on the page (the stages in order, the GitHub and proof steps, success and failure text)
   (`harness/docs/CHECKS.md` is generated from `checks.yml`);
2. the page: `python3 harness/setup-guide/build.py`;
3. the pull request template's line "Setup and usage guide updated (or not needed because ...)".

`harness/tests/test_guide_coverage.py` enforces it: it fails when `index.html` is not what `build.py`
makes, and when anything in the code inventory (`python3 harness/setup-guide/inventory.py`) has no entry
here. The release suite's T7 runs it. The `/harness-setup` skill reads these same files and follows the
same rule.

## 31. Self-improvement: the harness finds and fixes its own gaps

New in 4.0.0 and **off by default**. This section is how it works and how a team uses it; switching
it on is [SETUP-GUIDE 1.15](SETUP-GUIDE.md#115-self-improvement-optional-off-by-default). The deep
reference is [harness/docs/SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md).

### What it does

Once a week (and on a few events) the harness looks for its own gaps and breakages in the repo:

| Signal | Example | Category (decided in code, never by an AI) |
| --- | --- | --- |
| A Dependabot pull request that turns the gate red | A package bump that breaks the build or a test | `dependency-fix` (the fix goes on a new branch `harness-si/dep-<number>`, started from the Dependabot pull request's head) |
| A coverage gap (HX-COVERAGE): a critical path without a marked test, an untested controller or application service | `critical_paths` names `sign-in` and no test carries `critical:sign-in` | `missing-test` |
| A coverage gap a setting in the repo closes: a missing Dependabot entry, a project outside the build, a scan pointed at the wrong folder | A package ecosystem with no entry in `.github/dependabot.yml` | `repo-config` |
| A check that reports ERROR twice in a row because the repo's own setup is missing | A file or a credential the check needs | `repo-config` |
| A gap no setting of the repo can close | Files no tool the harness runs can scan | `new-gate`: found in a product repo, an issue only in that repo (marked issue only; a person carries it over to the harness repo); found in the harness repo, a task there |
| The harness's own breakage: a check that keeps reporting ERROR, a deprecated action or API, a drill that was not blocked | An action pin two majors behind | `harness-fix`, harness repo only |
| A flaky test (HX-FLAKY) | A test that passed and failed on one commit | an issue only, never an agent change |
| A person's request | `workflow_dispatch` with `task: manual`, or the label `harness-improve` on an issue | the category given |

Pipeline and workflow gaps (workflow hardening), secrets and the build are locked classes: the harness
opens an issue for a person and an agent never changes them.

A missing Dependabot entry names both `.github/dependabot.yml` and the update settings file the gate
compares it with (`.harness/updates.yml`): the fix adds an entry to one and a matching job to the
other. A coverage gap whose fix lives only where no agent task may write (a workflow, another
agent-locked file, a repository setting such as the code scanning default setup) is opened for a
person: the issue says "A person changes:" and why, gets `harness-needs-human`, uses no AI role and
asks for no go-ahead (a `harness-go-ahead` added anyway is removed with the reason). With the shipped
workflows every language code scanning gap is such an issue.

For each root cause it opens **one issue** (label `harness-si` and `si:<category>`, never two for the
same cause, and a closed one is not reopened for `reopen_cooldown_days`). Then:

1. AI roles write and review the issue and a plan (`create_issue`, `review_issue`, `plan`).
2. When the go-ahead allows it, the `code` role writes the fix. Engine `runner` (the default): the AI
   edits files in a locked-down job with no GitHub write credential; a separate job with no AI checks
   the patch with the HX-BOTPR rules and only then pushes it to a `harness-si/` branch with the harness
   GitHub App and opens a **draft** pull request. Engine `cloud-agent`: the Copilot cloud agent does the
   work on a `copilot/` branch, and its workflow runs are approved only after the guard passes.
3. The full gate runs on the draft (agent pull requests always get the full gate). Red: the failure
   summary goes back to the `code` role for another attempt, up to `max_attempts`.
4. Green: the `review` role reviews it (and Copilot code review when `copilot_code_review` is not off),
   at most `review_rounds` rounds.
5. Then the harness marks the pull request ready and asks the code owners to review. **A person always
   reviews and merges.** The harness never merges, never approves, never changes rulesets, settings or
   secrets.

The issue's status comment, kept current by the harness, says where each task is and why it waits:
labels `harness-waiting`, `harness-working` and `harness-needs-human` show the state.

### Two switches, both off by default

- **The master switch per repo**: the repo variable `HARNESS_SELF_IMPROVE`, exactly `on`. Only
  `setup.sh self-improve on` and `off` set it (repo-baseline never does). Any other value is off.
- **The repo's settings**: `.harness/self-improve.yml` with `enabled: true`, read from the default
  branch only, plus the **data approval**: `data.approved_by` and `data.approved_on` (who decided this
  repo's code may go to the AI provider, and when). Without it no AI call is made.
- **Per category**: `categories.<name>.enabled`. `new-gate` and `harness-fix` exist in the harness
  repo only.

Either switch off means no AI call, no issue, no pull request and no comment.

**Kill switch.** `harness/azure/setup.sh self-improve off` (or set `HARNESS_SELF_IMPROVE` to anything
but `on` in the repo's variables). It is never refused: every repo is tried, and the ones that could not be
switched are listed at the end (exit 1). It takes effect at the next run. GitHub fixes `vars` when a
run starts (seen live: a job that started after the switch went off still read `on`), and a job
token cannot read the variables API, so a run in progress stops only with the optional reader token
`HARNESS_SI_VARS_TOKEN` (a fine-grained token with Variables: read on the repo, in the environment
`harness-self-improve`, and passed by name by both self-improvement callers): then the jobs that call
the AI or push (`si-roles`, `si-publish`, `si-code`, `si-push`, `si-assign`, `si-approve-runs`, `si-judge` and `si-review`) read the switch now, first thing and again before each write, and stop there
when it is off. The other writing jobs (`si-triage` (opens and updates issues), `si-decide` (the start record and labels), `si-outcome`, `si-rollback`, `si-ignore` and `si-report`) are not in that environment and still act on the
value the run started with: a scan in the same minute can still open its issues, and a go-ahead run
can still write its start record. Without the token, cancel the run in progress: `gh run cancel <run
id>` (each such job prints the command). The token is a fine-grained token that expires: when it
has expired or lost Variables: read, every job above fails red at its switch read; make a new one
and store it in the environment. A Copilot cloud agent session already running is not stopped by
the variable: stop it in the repo's Agents tab; the harness ignores what it pushes from then on.
Activity seen while off fails HX-SELFIMPROVE and fires SI-2.

### Providers, engines, models and effort

| Setting | Values | Notes |
| --- | --- | --- |
| `provider` | `claude-subscription` (default), `claude`, `copilot`, `foundry` | The default for every role; a role may name its own. `copilot`: the Copilot CLI; on an organisation's repo the job's own token (`copilot-requests: write`) pays, elsewhere the secret `HARNESS_SI_COPILOT_TOKEN` (a fine-grained token with the Copilot Requests permission). `claude`: Claude Code with `HARNESS_SI_ANTHROPIC_API_KEY` (a key in its own Console workspace with a spend limit); key-less federation is not built in 4.0.0 (the doctor reports `HARNESS_SI_ANTHROPIC_FEDERATION_RULE_ID` and `HARNESS_SI_ANTHROPIC_ORGANIZATION_ID` as a problem). `claude-subscription`: Claude Code with a token from `claude setup-token` in `HARNESS_SI_CLAUDE_OAUTH_TOKEN` (one person's Claude plan and its limits; engine `runner` only; usage counts turns and attempts, not USD; see [SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md#provider-claude-subscription)). `foundry`: Claude in the team's Microsoft Foundry resource, no key: the job signs in to Azure (OIDC) with `HARNESS_SI_AZURE_CLIENT_ID`, `HARNESS_SI_AZURE_TENANT_ID`, `HARNESS_SI_AZURE_SUBSCRIPTION_ID` and uses `HARNESS_SI_FOUNDRY_RESOURCE` (role Cognitive Services User on that one resource, no key) |
| `code_engine` | `runner` (default), `cloud-agent` | `runner` works with every provider and pushes with the harness GitHub App (`HARNESS_SI_APP_ID`, `HARNESS_SI_APP_PRIVATE_KEY`). `cloud-agent` needs provider `copilot`, a person's token `HARNESS_SI_AGENT_TOKEN` and the two Copilot files on the default branch (`copilot-setup-steps.yml`, `harness-self-improve.agent.md`); it honours the model but not effort |
| `roles.<role>.model` | a provider model id, or `auto` | Roles: `create_issue`, `review_issue`, `plan`, `code`, `review`. With `foundry`, give a model deployed in the resource |
| `roles.<role>.effort` | `low`, `medium`, `high`, `xhigh`, `max` | Defaults: `create_issue` medium, the rest high |
| `roles.review.copilot_code_review` | `off` (default), `lite`, `balanced`, `max` | Also ask Copilot code review on the pull request |

`setup.sh self-improve status` shows, per role, the model and effort asked for and whether the provider
honours them; `setup.sh self-improve doctor --live` proves each with one tiny call. In beta.5 the
Copilot CLI provider (`copilot` with engine `runner`) is refused for the AI roles: it needs
`api.github.com`, which the agent container never reaches (see below). Use `claude`,
`claude-subscription` or `foundry`; `copilot` with engine `cloud-agent` is not affected.

### Outbound limit of the AI jobs (`egress.yml`)

The AI command line of the jobs si-roles, si-code and si-review runs in an agent container on an
internal Docker network. Its only way out is an allowlist proxy that reaches the configured provider's
hosts on port 443, and never a GitHub host. Every GitHub step (checkout, push, comments) runs outside the
container, and the packages the code role needs are fetched before the AI call and mounted read-only.
The container has no extra capability and no Docker socket, and never sees the checkout's `.git` (an empty
read-only folder covers it); the runner builds the patch with a copy of `.git` taken before the call, with
no filter, hook or driver, and a patch that changes `.gitattributes` or `.gitmodules` is refused. For the code role, Claude Code's command
sandbox (bubblewrap and socat from the runner) runs inside it with the harness's seccomp profile
`agent-seccomp.json` (Docker's default plus the namespace calls bubblewrap needs). Each job's summary
lists every outbound connection; a refused host is a warning, and nothing left the runner. The proxy
checks the host the AI asks for (`CONNECT`), not the name inside the encrypted connection: a provider
front end that also serves other names could be reached under the allowed name.

`harness/config/egress.yml` is harness-owned; a team does not edit it.

| Key | What it holds |
| --- | --- |
| `providers` | The hosts each provider needs (`foundry`: `{resource}` is `HARNESS_SI_FOUNDRY_RESOURCE`) |
| `never` | Hosts never allowed, also as a suffix (GitHub's); they are removed from any list |
| `container_env` | Variables set in the agent container (telemetry and update checks off) |

A team that restores packages from its own mirror lists it in `.harness/self-improve.yml` as
`egress: {package_mirrors: [nuget.example.com]}` (plain host names; a GitHub host is refused). The
variable `HARNESS_AGENT_RUNNER` picks the runner of the AI jobs (`ubuntu-latest` by default).

### The go-ahead: when work may start without a person

`start` decides which tasks may start on their own:

| `start` | Meaning |
| --- | --- |
| `never` | Every task waits for a person's go-ahead. The template ships this: use it for the first week |
| `low-risk` (the central default) | `dependency-fix` and `missing-test` may start on their own; every other category waits |
| `always` | Every category may start on its own, within the limits |

A change to the harness's own pins always waits. To give the go-ahead, a person in `go_ahead_by` (repo
admins when the list is empty) adds the label `harness-go-ahead` to the task issue. It counts only
when GitHub's timeline shows that person applied it, they have write or admin access now, they are not
a bot or agent identity, and nobody but the harness edited the issue body since. Otherwise the label
comes off with a note and SI-2 fires. Who is assigned when a task stops is `handoff_to` (empty: the
routing in `.harness/owners.yml`).

### Limits: per issue and overall

Per issue (`per_issue`; a category may override them):

| Key | Default | Ceiling |
| --- | --- | --- |
| `max_attempts` | 3 fix loops | 6 |
| `budget_usd` | 5 USD of AI spend | |
| `actions_minutes` | 90 Actions minutes | |
| `wall_hours` | 24 hours from start | |
| `review_rounds` | 2 | 2 |

When one is reached the task stops, the issue gets `harness-needs-human` and the person in `handoff_to`
is assigned (SI-3). To give it more, a person in `go_ahead_by` adds `harness-raise:attempts` (two more
attempts, never past 6) or `harness-raise:budget` (doubles the budget and the minutes).

Overall (`limits`): `auto_starts_per_day` 3, `auto_starts_per_week` 8, `open_agent_prs` 2,
`spend_usd_per_day` 10, `spend_usd_per_month` 50, `issues_per_run` 3, `reopen_cooldown_days` 30,
`plan_max_age_days` 14 (a go-ahead on an older plan makes the plan again first, SELF-IMPROVEMENT.md "Re-planning").
Signals an agent task may act on take the `issues_per_run` slots first; issue-only ones (a person
makes the change, for example a `new-gate` gap found in a product repo) come after them. Missed
secrets are raised before both and count only against `missed_secrets.issues_per_scan`. When
one is reached new tasks wait for a person's go-ahead, and the status comment says which limit (for
example "automatic starts today: 3 of 3"). A day is the UTC calendar day, a week the last 7 days, a
month the UTC calendar month.

### Ask for a new plan

A go-ahead on a stale plan makes a new plan first instead of starting work: a plan made for another
harness version, older than `plan_max_age_days` (14), one the task stopped on because the AI changed
nothing or the guard refused the change, or one whose scope the detector has since changed. The old
plan stays on the issue under "Earlier plans", the go-ahead is taken off, and once the new plan is
written a person reads it and gives the go-ahead again (start policy `never`). To ask for a new plan
at any time, also for a plan a person wrote, comment `/replan` on the task issue; the same people who
may give the go-ahead may ask. While the task pull request is open, a go-ahead carries on there with
the current plan: close it first for a new plan. SELF-IMPROVEMENT.md, "Re-planning", has the details.

### Snooze and dismiss a suggestion

On a task issue, a person with write access (never a bot or agent identity) may:

- **snooze** it: comment `/snooze 30d` (or add the label `si:snooze`; default 30 days, at most 180).
  The issue closes as not planned and reopens when the date passes and the gap is still there.
- **dismiss** it: comment `/wontfix <reason>` (a reason is required; then the label `si:wontfix` also
  works). The issue closes as not planned and the harness posts a ready-to-paste entry for
  `.harness/self-improve-ignores.yml`. A person adds it with a reviewed pull request (no harness identity
  can write repo contents). Until that merges the dismissal holds like a 30-day snooze; once merged the
  signal is not raised again until its `review_by` date (at most 365 days).

The locked classes (secrets, workflow hardening, the build) can be snoozed for 30 days only and never
dismissed. A refused snooze or dismissal is removed with a note and fires SI-2. For a gap the team
accepts for longer, `accepted_gaps` in `self-improve.yml` (signal, owner, reason, expiry at most 180
days ahead).

### Roll back, outcomes and the monthly lessons

- **Rollback**: a person in `go_ahead_by` adds the label `si-rollback` to a merged agent pull request.
  The harness asks GitHub for a revert pull request (not a draft: the full gate runs and people review
  and merge it), records it and closes the task issue; the same signal then stays quiet for the
  cooldown.
- **Outcomes**: when an agent pull request is merged, closed unmerged or gets "changes requested", the
  harness records it on the task issue. On a rejection it asks once for one reason label:
  `si-reject:wrong-fix`, `si-reject:not-needed`, `si-reject:too-big`, `si-reject:unsafe`,
  `si-reject:style` or `si-reject:other` (a person's label only).
- **Monthly lessons**: one issue per month, kept current, with the agent pull requests per category
  (merged, rejected, rolled back), the reasons given and proposed instruction changes for a person to
  make. No AI call; the harness changes nothing itself. The weekly run writes it in the first week of
  a month, for the month before; `workflow_dispatch` with `task: report` on any other day writes the
  current month so far, and the job's notice says so.

### Agent instructions (agents-md)

`python -m harnesslib agents-md --write`, run from the harness repo's `harness/lib` with
`HARNESS_REPO_ROOT` set to the product repo, writes the harness's agent instructions between two marker
lines in `AGENTS.md` (created when missing), and in `CLAUDE.md` (unless it imports `@AGENTS.md`) and
`.github/copilot-instructions.md` when they exist. Text outside the markers is never changed. The block
says how the repo builds and tests, what the gate checks, which paths an agent may not change and the
draft pull request rules, from the repo's own settings. These files are agent-locked, so a person
commits them by pull request. Run it again after each harness upgrade and after a settings change:
`--check` exits 1 when a block is stale, and HX-SELFIMPROVE fails with `agent_instructions_stale` while
self-improvement is on.

### Status, doctor and the audit trail

- `harness/azure/setup.sh self-improve status` (per repo: switch, provider, engine, start policy, roles,
  credentials present by name, open tasks, snoozes and dismissals, counters and limits, startup smoke,
  harness channel) and `self-improve doctor` (the same plus the problems in plain words: environment
  missing, a self-improvement secret at repo level, credentials missing for the provider or engine,
  Copilot files missing for `cloud-agent`, an invalid settings file; exit 1 when a repo that is on has
  one; `--live` adds one tiny AI call per role). Both act on `--repo OWNER/REPO`, `--all-repos`, else
  `SI_REPOS`, else `GITHUB_REPO`.
- **HX-SELFIMPROVE** (always blocks): FAIL on a merge by a harness or agent identity, activity while
  switched off, stale agent instructions or missing credentials while on; limits reached are in the
  detail.
- The nightly writes a status row per repo; every step writes an audit row (`self_improve_event`) to
  Azure from the default branch. Rules SI-1 to SI-5 ([Alert routes reference](#alert-routes-reference))
  and the **Self-improvement** row of the Harness health dashboard read them: switch, open tasks, stops
  in 7 days, last weekly run, spend this month. The nightly also writes one `self_improve_issue` row per
  task issue (open, or closed in the last 8 days) and a marker row per listing; with the audit rows they
  fill the **Issues** row: open issues by state, which need a person and why (with links), the oldest,
  opened and closed per week, agent pull request outcomes (merged, rejected with the `si-reject` reason,
  rolled back), and attempts, review rounds and spend per task.
