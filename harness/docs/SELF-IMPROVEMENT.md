# Self-improvement: keeping the harness effective over time

How the harness stays current, and the reference for self-improvement (4.0.0): the harness finds
its own gaps and breakages, opens one issue per root cause, has an AI plan and write the fix, runs
the full gate on it until it is green, has an AI review it, and then asks people to review a ready
pull request. **People always merge.** No harness identity can approve or merge a pull request,
change a setting or a ruleset, or weaken a check. Self-improvement is **off by default**.

Setting it up step by step: the Setup and usage guide ([USING.md](USING.md), [SETUP-GUIDE.md](SETUP-GUIDE.md)).
Why it is built this way: [DECISIONS-4.0.md](DECISIONS-4.0.md). What still has to be proven live:
[TO-TEST.md](TO-TEST.md). What the owner sets up: [TO-CONFIGURE.md](TO-CONFIGURE.md).

Three words used throughout: a **signal** is something a detector found; a **task** is the one
issue the harness opened for a signal, with at most one pull request; an **attempt** is one pushed
head commit of that pull request with a finished gate run.

## Where it stands

| Area | What runs | Detects | Repairs |
|---|---|---|---|
| Its own tools | Dependabot on the harness repo (daily), scanner images pinned by digest per release, HX-VERSIONS nightly | yes | yes, by pull request; a failing update becomes a `dependency-fix` task when self-improvement is on |
| New advisories | Repo watch every 4 hours, EST-07 deadlines, overdue alerts | yes | no (a person fixes the app) |
| Settings drift | GH-BASELINE nightly (about 70 rows on settings and rulesets) | yes | no (a person reruns `repo-baseline plan --apply`) |
| Still running | Heartbeats and missed-run alert rules in Azure; SI-4 for a missed weekly self-improvement run | yes | no |
| Still correct | HX-SELFTEST on every harness pull request, the planted scenarios at release time, the live drills every month (`drills.yml`) | yes | a drill that is not blocked becomes a `harness-fix` task |
| What nothing covers | HX-COVERAGE nightly: what the repo holds against what its checks look at | yes | a `repo-config`, `new-gate` or `missing-test` task |
| Exceptions | Suppressions expire, warn windows capped at 90 days, "blocks soon" notices, the weekly backlog report issue | yes | no |

Repair of settings and rulesets stays manual on purpose: it would need an admin token in a
workflow, which is a larger risk than the drift it fixes.

## Start now (process only, no code)

| Item | What | Owner |
|---|---|---|
| Monthly review | 30 minutes a month on the dashboards: open and overdue items, expiring exceptions, noisy rules, failed drills, coverage gaps, the monthly self-improvement lessons issue. Record decisions as issues. | Named harness owner in the team |
| Escape rule | When a security bug reaches `main` or production, or a pentest or review finds one the harness missed, open an issue with label `harness-escape` and do not close it until a security test or rule that would have caught it is merged. | Whoever finds it; reviewed in the monthly review |

## 1. The flow

```
detect (code only) -> one open issue per root cause (fingerprint)
  -> create_issue (AI explains) -> review_issue (AI checks and refines once) -> plan (AI, added to the issue)
  -> go-ahead: automatic under the start policy and the limits, or a person's harness-go-ahead label
  -> code (AI) -> guard -> full gate -> red: a fix attempt, within the issue's limits -> green
  -> review (AI) -> changes wanted: one more attempt within the limits
  -> mark ready -> the full gate runs again on the final commit -> green: request the reviewers
  -> a person reviews, approves and merges ("Fixes #n" closes the issue), or closes it
```

- **Issue first, always.** Every piece of work starts with an issue, a broken Dependabot update
  included. The issue is the record and the trigger: its labels decide what happens next, the pull
  request says "Fixes #n", and one status comment on the issue is kept current (state, wait or stop
  reason, attempts, review rounds, spend, Actions minutes, the pull request).
- **Code decides, AI writes.** Detection, the category, the risk class, the go-ahead, the limits,
  the guard and every decision to act are code. AI output is either text that goes into an issue or
  pull request (sanitised first) or JSON checked against a schema. An AI answer can slow or stop a
  task; it can never unlock one (an answer with an `approve` or `merge` key is refused).
- **No state of its own.** Every decision is recomputed each run from what GitHub records and an
  agent cannot rewrite: label events with their actor, harness-written comments (only those by
  `github-actions[bot]` or a login in `HARNESS_SI_WRITER_LOGINS` count), the pull request's commits,
  the workflow runs per head commit.
- **Draft while the agent works.** The agent's pull request stays a draft through the loop, and the
  gate runs the full gate on it anyway (an agent pull request always gets the full gate). It is
  marked ready only when it is green and the AI review passed; the full gate then runs once more on
  the final commit, and only when that is green are people asked to review. A red pull request is
  never marked ready. A gate that passed with warnings counts as green: the judge decides each
  failed check as the gate does (the rollout mode on new and backlog findings), so a warning only,
  for example one the default branch already has, is never sent back to the AI to fix (an unreadable
  rollout keeps every failed check red). If GitHub refuses to mark the pull request ready (or to put
  it back to draft), the task stops with `ready_refused` and GitHub's answer.
- **When the loop stops early** the issue gets `harness-needs-human`, the pull request stays a
  draft, the status comment and one pull request comment say why with the numbers, and the issue is
  assigned per `handoff_to` (empty: `owners.yml` routing).
- **A role that fails or is refused never leaves a task stuck.** The code job writes why it made no
  change (the call failed, timed out, was refused, or the per-issue budget is used up) and the push
  job, which holds the App's token and no AI, stops the task with the reason; a missing or
  unreadable review answer stops it the same way (`provider_error`), never as a pass. A failed
  `create_issue` or `review_issue` is said in the status comment. **No plan, no start**: an issue
  with no plan never starts, and nothing names a provider: the `plan` role may have failed, or its job
  failed before any AI call (the status comment and the audit row say which). While the issue has AI
  budget left nobody is called: the status comment says the next scan asks again (audit row `plan`,
  `waiting`, `no_plan`). With the budget used up it stops with `no_plan` and `harness-needs-human`. A role job that cannot build its task file (it reads the issue twice) is red, with
  an error annotation, and its three roles are recorded as `task_file_unreadable`. The next scan asks
  the text roles again (while the issue's budget lasts), and a person may also write the plan in the
  section "Suspected cause and proposed approach". Once the issue has a plan the stop clears by
  itself. A task that stopped with `provider_error` or `data_not_approved` after it started is
  retried by a new `harness-go-ahead` from someone allowed to give it (added after the stop). A
  go-ahead on a stale plan (made for another harness version, older than `plan_max_age_days`, or
  one the AI could not follow) makes a new plan first: see [Re-planning](#re-planning).
- **A commit a person pushes to the task branch counts as an attempt** (the gate runs on it). When
  the task resumes, the resume record names each counted commit that no attempt record names, with
  who made it, so the count can be checked.
- **Marked ready by the App.** GitHub starts no workflow run for an event the workflow's own token
  raises, so the judge marks the pull request ready with the harness App's token (engine `runner`,
  minted with Pull requests and Contents write: GitHub refuses the ready and the draft call to a
  token without Contents write) or the agent token (engine `cloud-agent`), and the
  `ready_for_review` event starts the final gate run. The same identity puts a pull request back to
  draft; when GitHub still refuses that, the stop is written in full and its comment says so. Inside
  Actions without that identity the judge refuses to mark it ready (exit 2) rather than leave a task
  that no gate run would finish. The job token never holds Contents write (WF-01).

The whole loop is one reusable workflow, `self-improve.yml`, called from a small caller in each repo
(`harness/templates/caller/self-improve.yml`). Its triggers: weekly (Monday 03:41 UTC: the scan and
the health check), by hand (`task`: scan, manual, report, health), a finished gate run (an agent
pull request's attempt, a red Dependabot pull request, a red default-branch or scheduled run), issue
labels and `/snooze`, `/wontfix` or `/replan` comments, and `pull_request_target` on agent pull requests only
(run approval for the cloud agent, outcomes, rollback; it never checks out pull request code).

`pull_request_target` comes through a second caller, `self-improve-pr.yml`
(`harness/templates/caller/self-improve-pr.yml`), never `self-improve.yml` itself. GitHub blocks
`pull_request_target` in public repositories by default, and a blocked run fails to start as a whole
(`startup_failure`): in one file it would stop the scan, the judge and every other route too. WF-01
refuses `pull_request_target` beside any other trigger (`wf-si-prt-split`). While it is blocked, the
cloud agent's held runs are not approved and closed agent pull requests are not recorded; the rest of
self-improvement works. `self-improve doctor` says so when the newest `self-improve-pr.yml` run did
not start. To allow it, an owner adds an Actions policy (repository or organisation **Settings >
Actions > Policies**): a "restrict events" rule that allows `pull_request_target`, with the target
the workflow `.github/workflows/self-improve-pr.yml` only (never the whole repository: a "restrict events" rule is an allowlist, and on the repository it would block every other event, the gate too). GitHub's documentation says a configured event policy takes the place of the default; that
it unblocks these runs is not yet tested live (TO-TEST). A private repository is not blocked. Engine `runner` needs the event only for
outcomes and rollback.

### What finds the work (detectors)

| Detector | Finds | Category |
|---|---|---|
| Coverage (`HX-COVERAGE`) | A language, package ecosystem, infrastructure or pipeline file type with nothing that looks at it; a project outside the build; a critical path in `app.yml` with no test marked `[Trait("Harness", "critical:<name>")]`; a controller or application service no test names | `repo-config`, `new-gate` (the fix lands in the harness repo), `missing-test`, or `harness-fix` in the harness repo; pipeline gaps are an issue only |
| Dependabot | A Dependabot pull request whose gate failed twice (once after one re-run) while the default branch is green, classified in code: build or test break, vulnerable package (issue only), flaky, infrastructure, red main (no task) | `dependency-fix`; the harness's own action and image pins are `harness-fix` |
| Check ERROR | A check that reported ERROR in two scheduled runs in a row, or on a push to the default branch (a build break of the app is never a harness fix) | `harness-fix` or `repo-config` |
| Deprecations | An action pin archived or two majors behind; runner deprecation notices by fixed pattern; `Deprecation` and `Sunset` API headers; a model id the provider no longer accepts | `harness-fix` |
| Flaky tests (`HX-FLAKY`) | A test that passed and failed on the same commit, or flips on the default branch with no change | an issue only (a quarantine proposal), never an agent change |
| Drills | A monthly drill that was not blocked, or blocked for the wrong reason (harness repo only) | `harness-fix` |
| Missed secret | A GitHub secret scanning alert (open, or resolved in the last 30 days as revoked: a false positive, used in tests, won't fix or a changed custom pattern is a person's decision and is not raised) at a commit location the harness's own Gitleaks scan does not report: the gate let the secret through. Weekly scan only | an issue only for a person, never an agent change (`harness-fix` in the harness repo, assigned to the Security owner; `repo-config` in a product repo, where the secret is rotated: assigned to the Security owner beside the Dev lead) |
| Manual | A person's request: `workflow_dispatch` with a category and text or an issue number, or the label `harness-improve` from someone in `go_ahead_by` on an issue whose author has write access. For an issue, its title and body become the request, quoted as evidence and capped like the dispatch text; an issue that cannot be read, or has neither, is refused and no task is opened | the chosen category |

The coverage detector knows no specific gap. It builds two inventories and compares them: what
the repo holds (file types by extension and shebang, package manifests and lock files,
infrastructure and pipeline files, vendored and generated paths left out) and what is actually
covered, read from the repo's own workflows and settings (the code scanning languages, the Semgrep
packs, the Checkov scope, the Dependabot entries, the build and test scope in `app.yml`, the checks
in the pinned harness). `harness/config/tool-capabilities.yml` only translates a tool setting into
file types, the same way for every language the tool supports. Anything in the first inventory with
nothing in the second is a gap: for example a repo that gains Go source or Terraform files with no
check that reads them. A test fails if the detector code names a particular language, tool or repo.

**Paths the harness repo never reports as a gap.** `harness/config/coverage-exclusions.yml`
lists the harness repo's templates (what a product repo copies), its fixture app, its test fixtures, the
PR-07 canary and the sentinel scan corpus, each with why. In the harness repo only (`HARNESS_CENTRAL`, or
the detector's harness repo flag), each path is left out of the areas its entry names (`areas:`,
4.0.0-beta.6): build scope (a project or solution outside the `app.yml` solution), package ecosystems (a
manifest folder with no Dependabot entry, an ecosystem no gate checks), infrastructure (a file no
infrastructure scan reads) and entry points (a controller or application service no test names). An
entry without `areas:` applies to build scope and ecosystems. Language, files, pipeline and critical
paths always read them. The file is read from the harness tree, never from a repo's settings,
and is agent-locked: a self-improvement task cannot add an entry to close its own finding; a person
changes it in a reviewed pull request. Nor can a task add, under a listed path, a file the entry hides:
a project, solution or package manifest under any entry, an infrastructure file under an entry with
`infrastructure`, or a .cs, .vb or .fs source under an entry with `entry-point` (HX-BOTPR
`protected_path`). A product repo has no such list: what it leaves out is
`app.yml` `coverage.exclude`, a scan scope change that HX-BOTPR reports. A job or step that runs only
in the harness repo (`if: ... env.HARNESS_CENTRAL == '1'`) counts as coverage for the harness repo
only, never for a product repo that calls the same reusable workflow.

**A gap that is gone closes its issue (4.0.0-beta.6).** The detect step records which detectors ran
cleanly (`ran` in the signals file: no error, no part without input, every signal valid). A coverage run
is partial, so not clean, when `app.yml` (or the solution) exists but does not load, or when the checkout
has 200,000 files or more (the inventory is cut off there). When the coverage detector ran cleanly,
triage closes, as completed, each open coverage task issue the harness opened whose gap no coverage
signal of that scan names, then comments why (a failed close leaves the issue open for the next scan),
at most 10 per run. This happens on the weekly scan route only, and only with self-improvement on. A signal triage skips (snoozed,
switched off, over the per-run limit) still counts as reported. Only an issue with the `harness-si`
label, the harness's marker on its first line and its own tail line naming a coverage identity whose
fingerprint matches the marker is closed; an issue an engine is working on (`harness-working`) stays
open. If the gap comes back, the next scan opens a new issue.

Where the fix lands is decided with the gap, by the same rules HX-BOTPR and the push guard apply:

- **A missing Dependabot entry** names two files: `.github/dependabot.yml` and the update settings
  file the gate compares it with (`.harness/updates.yml`, or the settings folder the caller names;
  `harness/config/updates.yml` in the harness repo when it has no `.harness/updates.yml`). WF-02 and
  HX-VERSIONS fail when the two describe different jobs, so the fix adds a new entry to the first and
  a new job with the same ecosystem and folders to the second (`repo-config`, additions only).
- **A fix no agent may make**: when every place the gap's fix lives (`Configured in:` in the issue)
  is closed to agent tasks of its category, the issue is for a person. That covers a workflow
  outside the code scanning exception (every workflow in a product repo; in the harness repo a
  never-editable workflow, or one with a `run:` step), any other agent-locked file, and a repository
  setting such as the code scanning default setup. The issue says "A person changes:" with the files
  and why, gets `harness-needs-human`, asks no AI role for a plan and asks for no go-ahead; a
  `harness-go-ahead` added anyway is removed with the reason. Category and fingerprint stay the same,
  so an open issue that has not started is handed over on the next scan (its "Category and risk"
  section is written again and `harness-waiting` comes off).
- **A missed secret** is always a person's issue (issue only, `harness-needs-human`, State "needs a
  person", no AI role, no plan, no go-ahead), locked class `secrets` (snooze at most 30 days, never
  dismissed). The Security owner is assigned, in a product repo beside the Dev lead. The issue says:
  rotate the secret first, then a person decides whether Gitleaks needs a rule. It never holds the
  secret or any part of it. Agents never write or change secret-detection rules.
  - **What it names** depends on the repo's visibility, read from the repo API (unknown counts as
    public). In a private or internal repo: the alert number and link, the secret type, the file path
    and line, the commit's short sha and whether push protection was bypassed (yes or no, never who).
    In a public repo the issue and every artifact (`si-secret-alerts`, `si-signals`, `si-tasks`)
    hold only the alert number, its link and the secret type: the link shows the rest to people who
    may see the alert. A path or custom pattern name is shown as code, never as live Markdown.
  - **Order and cap**: missed secrets are raised first, ahead of agent tasks and other issue-only
    signals, and count only against their own cap per scan (`missed_secrets.issues_per_scan`, default
    5, 1 to 20), never against `issues_per_run`: a run of new alerts cannot push the other signals
    back. The rest are raised on the next scans, with a notice in the run.
  - **Switch**: `missed_secrets.enabled` (default `true`) in `self-improve.yml`, or the master switch.
    Switching off a category (`repo-config`, `harness-fix`) does not silence it: the run shows a
    notice and raises the issue anyway.
  - **One issue per alert number.** Closed as not planned: not raised again. Closed as completed while
    the alert stays open: raised once more 30 days after the close, then not again. A snooze brings
    it back on its date.
  - **How it reads the alerts**: the job `si-secret-alerts` (weekly scan, environment
    `harness-self-improve`, no AI) mints the harness GitHub App's token with Secret scanning alerts:
    read and nothing else (the job token cannot read these alerts), lists the alerts with the secret
    hidden and keeps only listed fields, then runs the gate's own PR-04 Gitleaks command (git mode,
    the harness's rules, redacted report kept on the runner) over the commits the alerts name. A
    location counts as reported when a Gitleaks finding has the same path and commit and overlapping
    lines; an alert is missed when at least one of its commit locations was scanned and none was
    reported. Locations in issues, pull requests or wikis, commits the checkout's history (every
    branch) does not hold, and commits whose own diff adds no line at the location (a merge, a
    rename: Gitleaks git mode reads only the lines a commit adds) are noted and never counted as
    missed. The facts the job hands to the detector hold only the missed alerts (kept one day).
    Without the App, or without its Secret scanning alerts permission, the job stays green, writes a
    notice naming what to grant, and the detector is listed as not run.
- With the shipped workflows, no language or file-type code scanning gap is agent-fixable: the
  harness's own scanning workflows are never-editable or carry a `run:` step, and a product repo's
  workflows are always agent-locked. Those gaps are a person's change until an agent route for them
  exists.

### Categories, risk and where the fix lands

Risk is fixed in code; settings cannot change it.

| Category | Risk | Fix lands in | May change | May never change |
|---|---|---|---|---|
| `dependency-fix` | low | the repo with the Dependabot pull request | app and test code, package manifests and lock files; in the harness repo the dependency files only (`requirements*.txt`, `package.json` and lock files, project files, `Directory.Packages.props`) | `.github/**`, `.harness/**`, harness config; tests deleted or skipped; in the harness repo its own code, scripts and scanner settings (that is `harness-fix`) |
| `missing-test` | low | the product repo | new test source files and test project files in test projects; on a later attempt also the files the task's own earlier attempts added (new against the default branch commit the task started from, as HX-BOTPR judges the pull request) | anything outside test projects; existing tests; a file a person's or any other commit put on or changed on the task branch; a test runner's or build tool's settings file (`pytest.ini`, `Directory.Build.*`, `*.runsettings`, `jest.config.*` and the like) |
| `repo-config` | high | the product repo | `.github/dependabot.yml`, `.harness/updates.yml`, `.harness/app.yml` (additions only, judged on the parsed YAML; a scope key the base leaves at its default is compared with that default); in the harness repo also `harness/config/updates.yml` | workflows, rollout, suppressions, baselines, accepted access |
| `new-gate` | high | the harness repo, then a harness release | a beta check: new files under `harness/beta/` only (`harness/beta/checks.d/<ID>.yml` with `stage: beta` and `mode: full`, its module, rules, plants and tests; [An agent's new check is a beta check](#an-agents-new-check-is-a-beta-check)); tests and docs. Until part D of the beta group, HX-BOTPR still accepts a new `harness/config/checks.yml` entry or rule with its own `harness/config/agent-added.yml` entry (block-new for 56 days, D14), but the prompts and instructions no longer ask for it | any change to an existing harness file or to an existing beta file (code: not even an added line or function; an existing entry: not even a new key), `harness/config/checks.d/`, a check's stage, warn window or light mode, a new Python file outside `harness/beta/lib/betachecks/`, `harness/beta/rules/checkov/`, `harness/lib/harnesslib/` and the Checkov custom-checks folder, existing checks' behaviour, the lock sets, an existing `agent-added.yml` entry, secret detection (Gitleaks) rules, licence lists |
| `harness-fix` | high | the harness repo | the files a person (or the detector) names on the `May change:` line of the issue's "Category and risk" section; a path the AI plan names never counts; a check or rule it adds is a beta check under `harness/beta/` (new files only); a code scanning job it adds needs its new `agent-added.yml` `scans` entry (D14) | the agent-locked paths, an existing beta file, an existing `agent-added.yml` entry, secret detection rules |

A failing Dependabot update is fixed in the agent's own pull request, never on Dependabot's branch:
the harness creates `harness-si/dep-<n>` at Dependabot's head commit and the agent adds the fix
there ("Supersedes #N"; one comment on the Dependabot pull request links to it). Dependabot
auto-merge never takes the fix pull request.

## 2. Providers, engines and roles

Five roles, each with its own provider, model and effort:

| Role | What it does | Tools | Output |
|---|---|---|---|
| `create_issue` | Explains the signal in plain words | none | an issue section (sanitised) |
| `review_issue` | Checks the issue is real, scoped, in the right category and repo | none | JSON: `ok`, `concerns`, `risk`, one revision |
| `plan` | The implementation plan a person approves and the coder follows | read only | a plan section in the issue |
| `code` | Writes the change and its tests | edit, build and test | a patch (engine `runner`) or commits (engine `cloud-agent`) |
| `review` | Reviews the green diff against the issue and plan | read only | JSON: `verdict` (pass or changes), `findings` |

| Provider | Text roles | Code role | Credentials (names only) | Model | Effort |
|---|---|---|---|---|---|
| `copilot` | Copilot CLI in a job | engine `runner` or `cloud-agent` | organisation repo: none (`copilot-requests: write`); user-owned repo: `HARNESS_SI_COPILOT_TOKEN`; `cloud-agent` also `HARNESS_SI_AGENT_TOKEN` | yes | text roles and `runner`: through a generated CLI settings file; `cloud-agent`: not honoured (reported) |
| `claude` | Claude Code headless | engine `runner` | `HARNESS_SI_ANTHROPIC_API_KEY` (key-less federation is not built in 4.0.0: the doctor reports its variables as a problem) | yes | yes |
| `claude-subscription` (default) | Claude Code headless, signed in with a Claude subscription token | engine `runner` (`cloud-agent` is refused) | `HARNESS_SI_CLAUDE_OAUTH_TOKEN` (made with `claude setup-token`); variable `HARNESS_SI_CLAUDE_OAUTH_TOKEN_CREATED` (YYYY-MM-DD) for the expiry warning | yes | yes |
| `foundry` | Claude Code against the team's Microsoft Foundry resource | engine `runner` | none stored: Azure sign-in with OIDC (`HARNESS_SI_AZURE_CLIENT_ID`, `HARNESS_SI_FOUNDRY_RESOURCE`) | a deployed model id (`auto` is a doctor problem) | yes |

`model` is a provider model id or `auto`; `effort` is `low`, `medium`, `high`, `xhigh` or `max`. A
value the provider or engine cannot honour is not an error: the run and the audit row say so, and
`setup.sh self-improve doctor` lists it. `doctor --live` makes one tiny call per role to prove each
model id and effort is accepted. The prompts are fixed files in `harness/selfimprove/prompts/`,
released with the harness; a repo cannot change them.

### Provider `claude-subscription`

Opt-in. The same Claude Code command line and tool rules as `claude`, paid from a Claude plan
instead of an API key. Facts to weigh before choosing it:

- **The token belongs to one person.** `claude setup-token` makes a token for the account of the
  person who runs it, on a Pro, Max, Ultra, Team or Enterprise plan. Every self-improvement call then
  counts against that person's plan and its usage limits. Pro, Max and Ultra limits assume individual
  use; Team and Enterprise plans are under commercial terms. Anthropic recommends an API key from the
  Claude Console for a secret shared across repos or people. Read
  [authentication](https://code.claude.com/docs/en/authentication.md),
  [GitHub Actions](https://code.claude.com/docs/en/github-actions.md) and
  [legal and compliance](https://code.claude.com/docs/en/legal-and-compliance.md) before choosing it;
  for shared production use, `claude` with an API key or `foundry` fits better.
- **One year.** The token lasts one year. Put the day it was made in the repo variable
  `HARNESS_SI_CLAUDE_OAUTH_TOKEN_CREATED` (YYYY-MM-DD). `doctor`, `status` and HX-SELFIMPROVE warn from
  30 days before the end; without the date they say once to set it. The warning is a note in
  HX-SELFIMPROVE, never a fail; a missing `HARNESS_SI_CLAUDE_OAUTH_TOKEN` while on is `credentials_missing`.
  To renew: run `claude setup-token` again, replace the secret, update the date.
- **Credential handling.** The secret lives in environment `harness-self-improve` only and reaches the
  Claude Code process as `CLAUDE_CODE_OAUTH_TOKEN`. `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN` and
  `ANTHROPIC_BASE_URL` take precedence over that token in Claude Code, so the process never gets them.
  A job with this provider gets only this secret, never `HARNESS_SI_ANTHROPIC_API_KEY`.
- **Limits count turns and attempts, not USD.** A plan is not billed per token, so a call records USD
  0 (tokens are still recorded): `per_issue.budget_usd`, `spend_usd_per_day` and `spend_usd_per_month`
  never stop or hold this provider, and no `--max-budget-usd` is passed. What bounds it: the turn cap on
  every call (`--max-turns`), `max_attempts`, `actions_minutes`, `wall_hours`, `review_rounds`,
  `auto_starts_per_day`, `auto_starts_per_week` and `open_agent_prs`, then the plan's own usage limits.
- **Isolation without `--bare`.** Provider `claude` runs `claude -p --bare`, which loads no hooks,
  skills, custom commands, subagents, MCP servers, auto memory or `CLAUDE.md` from the runner or the
  checkout. Bare mode does not read `CLAUDE_CODE_OAUTH_TOKEN`, so this provider replaces it:
  `--safe-mode`; `--setting-sources user` with `CLAUDE_CONFIG_DIR` set to a fresh empty folder whose only
  file is a `settings.json` that turns off hooks (`disableAllHooks`), claude.ai connectors and synced
  skills and plugins, auto memory and bundled skills; `--strict-mcp-config`; `--disable-slash-commands`;
  `--no-session-persistence`; `--tools` with only the role's tools (none; Read, Glob, Grep; or those plus
  Edit, Write and Bash), and `Agent`, `Skill` and `mcp__*` denied; and the variables
  `CLAUDE_CODE_DISABLE_CLAUDE_MDS`, `CLAUDE_CODE_DISABLE_AUTO_MEMORY`, `CLAUDE_CODE_DISABLE_BACKGROUND_TASKS`,
  `CLAUDE_CODE_DISABLE_POLICY_SKILLS` (all `1`) and `ENABLE_CLAUDEAI_MCP_SERVERS=false`. Two gaps
  remain: Claude Code still adds its system reminders (bare mode leaves them out; no setting does), and
  managed settings on the runner still apply (as in bare mode; a GitHub-hosted runner has none). A
  Claude Code release that drops one of these flags makes the call fail; the live test in
  [TO-TEST.md](TO-TEST.md) checks them on the pinned version.

**Two engines for the code role** (default `runner`, decision D1):

| | `runner` (every provider) | `cloud-agent` (Copilot only) |
|---|---|---|
| Where the AI runs | a harness job with a read-only token and no GitHub write credential | GitHub's hosted Copilot cloud agent session |
| Who pushes | a second job with no AI: it checks the patch, runs the guard, then pushes with the harness GitHub App to `harness-si/<issue>-<slug>` and opens the draft pull request | the agent, to its own `copilot/...` branch |
| Guard before the code is on a branch | yes | no: the guard runs on each pushed head before its held workflow runs are approved |
| Token to start | none beyond the App and the AI credential | a person's or machine user's token (`HARNESS_SI_AGENT_TOKEN`); its owner cannot approve the pull request |
| Effort honoured | yes | no |
| Network sandbox | none on a hosted runner (see the security model) | the agent's firewall |

The patch a `runner` job hands over is refused before any push when it holds a binary, a symlink,
a submodule, a mode change, a rename, a `.git` path, a `never_send` file, a secret, more than 100
files or more than 1 MB, or anything the guard refuses. A refused patch is never pushed; the task
stops with the reason.

## 3. Settings

`.harness/self-improve.yml` (template `harness/templates/settings/self-improve.yml`, defaults
`harness/config/self-improve.yml`), read from the default branch only. Every key, with the default:

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | the repo's half of the switch (section 4) |
| `provider` | `copilot` | the default provider for every role |
| `code_engine` | `runner` | `runner` or `cloud-agent` (Copilot only) |
| `start` | `low-risk` (the template ships `never`) | who may begin work without a person (below) |
| `roles.<role>` | `model: auto`; effort `medium` for `create_issue`, `high` for the rest | per role: `provider`, `model`, `effort`; `engine` for `code`; `copilot_code_review` (`off`, `lite`, `balanced`, `max`) for `review` |
| `categories.<name>.enabled` | `true` | a switched-off category is reported, not acted on; `per_issue` may be overridden per category |
| `per_issue` | 3 attempts, USD 5, 90 Actions minutes, 24 hours, 2 review rounds | the issue's limits (below) |
| `limits` | 3 automatic starts a day, 8 a week, 2 open agent pull requests, USD 10 a day, USD 50 a month, 3 issues per run, 30 days reopen cooldown, plans older than 14 days re-planned (`plan_max_age_days`, 1 to 365) | the global limits (below); `plan_max_age_days`: [Re-planning](#re-planning) |
| `go_ahead_by` | `[]` (repo admins) | who may give the go-ahead, raise limits, ask for work and roll back; never a bot |
| `handoff_to` | `[]` (`owners.yml` routing) | who is assigned when a task stops |
| `data` | empty approval; `never_send` key and certificate files and `appsettings.Production.json` | nothing is sent to any provider until `approved_by` and `approved_on` are filled in |
| `accepted_gaps` | `[]` | `signal`, `owner`, `reason`, `expires` (at most 180 days ahead): a known gap that is not raised |
| `agent_editable_workflows` | `kind: code-scanning` and `kind: additive` | harness repo only, central file only (section 7); remove a line to turn that exception off |
| `missed_secrets` | `enabled: true`, `issues_per_scan: 5` | the missed-secret detector's own switch and its cap of new issues per scan (1 to 20); a switched-off category does not silence it |

Ceilings in code, not in the file: at most 6 attempts (raises included) and at most 2 review rounds.

**The start policy** (`start:`):

| Value | Starts on its own | Waits for `harness-go-ahead` |
|---|---|---|
| `never` | nothing | every issue |
| `low-risk` | `dependency-fix`, `missing-test` | `repo-config`, `new-gate`, `harness-fix`, and anything that touches the harness's own pins |
| `always` | everything | nothing, until a limit is reached |

Start a repo on `never` for its first week, then `low-risk`.

**The go-ahead** is a person's permission to start work (spend AI time and Actions minutes); it is
never approval of code. It counts only when the issue timeline shows the label `harness-go-ahead`
was applied by a login in `go_ahead_by` (a repo admin when the list is empty), who has write or
admin permission at that moment, is not a bot or an agent, and nobody but the harness edited the
issue text after the label. Otherwise the label is removed with a note. A category label a person
changes is not trusted: the task is treated as high risk.

**Per-issue limits** (reaching one stops the task and hands it over with the numbers):

| Limit | Default | Measured from |
|---|---|---|
| Fix attempts | 3 | head commits of the pull request with a finished gate run |
| AI budget | USD 5 | each provider call's reported cost (Claude, Foundry; `claude-subscription` counts USD 0, see section 2); an estimate from tokens for the Copilot CLI; the agent tasks API or a fixed estimate per session for the cloud agent |
| Actions minutes | 90 | run durations of the gate and coder runs for this pull request |
| Wall time | 24 hours | from the start |
| Review rounds | 2 | AI reviews |

A person allowed to give the go-ahead can raise one issue's limits: `harness-raise:attempts` adds 2
attempts (never past 6), `harness-raise:budget` doubles the budget and the minutes once. A raise
resumes a task that stopped on that limit.

**Global limits**: automatic starts per day (UTC calendar day) and per week (the last 7 days), open
agent pull requests, AI spend per day and per UTC calendar month. When one is reached, new issues
are still written in full but get `harness-waiting` with the limit named, and wait for a person's
go-ahead; a go-ahead starts that issue whatever the counters say. The provider's own budget (a
Copilot budget, an Anthropic Console workspace limit, an Azure budget, or a Claude plan's usage
limits for `claude-subscription`) is the hard stop behind the monthly figure.

Wait reasons: `start_policy_never`, `high_risk`, `harness_pins`, `auto_starts_per_day`,
`auto_starts_per_week`, `open_agent_prs`, `spend_usd_per_day`, `spend_usd_per_month`,
`data_not_approved`. Stop reasons: `switched_off`, `protected_path`, `outside_category`,
`check_weakened`, `no_go_ahead`, `patch_refused` (the guard refused the patch, or the patch could not be
used), `push_blocked` (the push could not go ahead: the default branch moved and changed a file the
patch also changes, or the checkout did not match; not a guard reason, so no SI-1 alert),
`infrastructure` (after one re-run),
`same_failure` (the same failure fingerprint twice), `limit_attempts`, `limit_budget`,
`limit_minutes`, `limit_wall_time`, `limit_review_rounds`, `spend_day`, `spend_month`,
`review_not_passing`, `confirmation_red` (the final run red twice), `signal_gone` (for example the
Dependabot pull request turned green), `provider_error` (an AI call failed or gave no usable answer),
`no_plan` (before the start: the issue has no plan and no AI budget left for the text roles; it clears
by itself once the issue has a plan),
`data_not_approved`, `injection_suspected` (outside content the harness would give an AI holds hidden
characters or text that addresses an AI; a person reads it and takes the task over; a go-ahead does not
lift it), `no_change` (the AI changed no file; its answer, one line, is quoted in
the stop), `ready_refused` (GitHub refused to mark the pull request ready or put it back to draft:
the ready identity, the App's token with Pull requests and Contents write, or the agent token, is
missing or lacks a permission), `workflow_not_green` (a `harness-fix` or `new-gate` pull request
adds or changes a workflow that has no finished green or skipped run of its own on the head commit,
SEC6-3), `record_edited` (a harness record comment on the issue was edited after the harness wrote it;
the stop names each comment, see section 7, "Edited harness comments are not trusted"; no label lifts
it), `record_missing` (the label timeline shows a record comment that was deleted, or a work record has
no start before it; the same), `working_label_not_harness` (someone other than the harness put
`harness-working` on), `pr_closed` (the task pull request was closed without merging). Labels never lift a stop: every step that moves a task on checks the stop
record first and otherwise refuses with `not_started` or `working_label_not_harness` (section 7, "The
records decide, labels are never authority"; a `misuse` row `not_working` when the labels say working). What a person does next: raise a limit with a raise label, give a new
go-ahead after `provider_error`, `data_not_approved`, `no_change`, `push_blocked`, `switched_off`, `working_label_not_harness` or `pr_closed` (added after the stop), fix the
App's permissions and mark the pull request ready by hand after `ready_refused`, re-run the gate once
the changed workflow's run has finished after `workflow_not_green`, take over the draft
pull request, or close the issue.

The per-issue budget holds across calls: each AI call's cap is what is left of the issue's budget
after every usage record since the start (the text roles of one scan share one running count), and
when nothing is left no call is made and the task stops with `limit_budget`. Global limits are read
one issue at a time: the decide jobs of one scan run one after the other, and a started task counts
as open agent work from its start, before its pull request exists.

## 4. On and off

| Switch | Where | Effect |
|---|---|---|
| Master | repo variable `HARNESS_SELF_IMPROVE`: exactly `on` is on; anything else, or unset, is off (the default) | off: every job of `self-improve.yml` is skipped at job level; no AI call, no issue, no pull request, no comment. HX-COVERAGE and HX-FLAKY still report, and HX-SELFIMPROVE watches for activity while off (they are nightly checks) |
| Per repo | the same variable per repo, and `enabled: true` in that repo's `.harness/self-improve.yml` | both must be on |
| Per category | `categories.<name>.enabled` | signals of that category are reported, not acted on |
| One command | `harness/azure/setup.sh self-improve settings\|on\|off\|status\|doctor` (`--repo OWNER/REPO`, `--all-repos`; `doctor --live`) | `settings` stages the repo's file for a pull request; `on` is refused until the repo's file on the default branch is valid, enabled and data-approved; `off` is never refused. GitHub only, no Azure sign-in. It reads and stages `.harness/` only: a repo whose self-improve caller sets another `settings-dir` manages its file by hand (setup shows the defaults for it, and `on` is refused) |
| Dashboard | "Harness health", row "Self-improvement" | on or off per repo with the reason, tasks open, waiting, working, needing a person, limits used, stops by reason |

The variable is checked at the start of every run and again before each AI call and each write.
GitHub fixes the `vars` context when a run starts (seen live: a push job that started 41 seconds
after the switch went off still read `on`), GitHub answers 403 to a job token on the variables API,
and an App token cannot ask for Variables. So a run in progress is stopped only through the
optional reader token `HARNESS_SI_VARS_TOKEN` (a fine-grained token with Variables: read on the
repo, nothing else; an environment secret of `harness-self-improve`, passed by name by the caller):
the jobs in that environment (`si-roles`, `si-publish`, `si-code`, `si-push`, `si-assign`, `si-approve-runs`, `si-judge` and `si-review`) first run `self-improve switch --live`, which reads the
variable now, and their AI call and writes run only when that says on; the writer steps (push,
publish, apply-review, judge, approve-runs) also read it now before each write. The writing jobs
outside the environment (`si-triage` (opens and updates issues), `si-decide` (the start record and labels), `si-outcome`, `si-rollback`, `si-ignore` and `si-report`) cannot see the token and act on the value the run started with.
The token expires: once it has expired or lost Variables: read, every job above fails red at its
switch read until a new one is stored. Off: the job stops there, exit 0, nothing written; a task in progress
keeps its state (no stop is written while off). A task left stranded that way (labelled
`harness-working`, but the run that last started work on it has ended with no pull request, gate run,
attempt or stop after it; also a run cancelled or failed before it wrote anything) is noticed by the
next decision on its issue once the switch is back on (a go-ahead, or a scan that triages it): the
harness writes the stop it could not write (`switched_off`, with the run's id), which frees its open
agent work slot. A go-ahead given after that run started resumes the task at once; otherwise the task
is handed to a person and a new go-ahead retries it. A run still in progress, a run the harness cannot
read, and the cloud-agent engine (its session works on after its run ends) are never called stranded.
Without the reader token, switching off acts from
the next run; each of those jobs prints `gh run cancel <run id>` to stop the run in progress. A
live read that fails stops every write and the job is red, never "off and green" (decision B24). A cloud agent session already running is not stopped by the variable (GitHub has no
cancel call): `off` prints where to stop it, and the controller ignores what it pushes afterwards.
Draft pull requests stay as they are for a person to close.

### Switching off

`setup.sh self-improve off` (or setting `HARNESS_SELF_IMPROVE` to anything but `on`) stops new work at
the next run. What was in flight stays as it was, and nothing moves it while off:

1. **Tasks labelled `harness-working`.** No stop is written while off. When the switch is back on, the
   next decision on the issue writes the `switched_off` stop and hands the task to a person. If nobody
   will do the task, close the issue as not planned.
2. **Open task issues** (label `harness-si`). They never close by themselves while off: the weekly scan
   that closes a solved one is part of self-improvement. Close the ones nobody will do, or leave them
   for when it is back on.
3. **A go-ahead does nothing while off.** The run a `harness-go-ahead` label starts is skipped, and no
   comment says so. Give the go-ahead again once the switch is on.
4. **Leftover agent pull requests** (`harness-si/` or `copilot/` branches). Merge one by hand after
   review, or close it. Stop a cloud agent session that is still running in the agent's own page (the
   switch cannot stop it). A person's own pull request that fixes a task issue is not activity while
   off (opened by a person, not a bot or agent account); a commit pushed to a leftover agent pull
   request is reported, whoever it names. A pull request opened by `github-actions[bot]` (any
   workflow's job token, such as the team's own version bump) counts only with a harness sign: a
   `harness-si/` branch, the harness mark on a `harness-si/` or `copilot/` branch, the `harness-si`
   label, or a body naming a task issue (a named issue that cannot be read ends the check in ERROR,
   never quiet). The harness never opens a pull request with the job token. The harness App's login
   counts on its own when it is listed in `HARNESS_SI_WRITER_LOGINS`. Naming `github-actions[bot]`
   there does not bring the old rule back.
6. **Name every account an agent uses.** List in `HARNESS_AGENT_LOGINS` every machine user, and the
   owner of every token, that an agent works with. An agent using a person's token looks like that
   person, and that person's pull requests can then be taken for their own.
5. **The callers can stay.** With the switch off every job is skipped. Each event still adds a skipped
   run to the Actions list. To stop that, remove `self-improve.yml` and `self-improve-pr.yml` from the
   repo, but not before the day after switching off: the nightly finds when the switch went off from
   their runs.

While off, `python -m harnesslib self-improve status` and the HX-SELFIMPROVE detail count the open task
issues and the tasks still labelled `harness-working`. `self-improve doctor` exits 0 while off and not
enabled in the settings: what it lists is what to fix before switching on. A switch it cannot
read is not taken as off: then its problems still count.

**Finding issues and the backlog report have their own switch**, `HARNESS_FINDING_ISSUES` (off
unless exactly `on`), because they use no AI. The repo nightly's `finding-issues` job then opens one
issue per nightly finding (label `harness-finding`, owner from `owners.yml`, due date by severity:
critical 7, high 14, medium 30, low 90 days; closed when a full run no longer finds it, reopened if
it returns; one a person closed as not planned stays closed; at most 10 new a run) and, on Mondays,
keeps one backlog report issue current (suppressions and baselines expiring, gates about to block,
accepted gaps expiring, snoozes ending, dismissals due, open tasks, overdue finding issues).

## 5. Snooze, dismiss, outcomes and rollback

**Snooze** a suggestion: the label `si:snooze` or a `/snooze 30d` comment from a repo writer. The
default is 30 days, at most 180. The issue closes as not planned with the date; when the date passes
and the gap still exists, the same issue reopens.

**Dismiss** it (acknowledged, will not fix): the label `si:wontfix` or a `/wontfix <reason>`
comment (a reason is required). The harness posts the entry to add to
`.harness/self-improve-ignores.yml` (fingerprint, reason, who, date, optional `review_by`, default
and at most one year); a person adds it with a reviewed pull request. Until it merges, the
dismissal holds like a 30-day snooze. The detector never raises that fingerprint again until
`review_by`; a changed gap has a new fingerprint and is a new suggestion.

Only repo writers may snooze or dismiss; a bot or agent never can. The secrets, workflow hardening
and build classes cannot be dismissed, only snoozed, at most 30 days. An issue closed as not
planned any other way stays closed for `reopen_cooldown_days`; a root cause that comes back after
its issue was closed as completed gets a new issue.

### Re-planning

A plan is written once, when the issue is opened, for one harness version and one commit of the
default branch. The rules an agent change must pass can change after that (a harness upgrade can add
one, such as the agent-added registry entry for a new scan), and so can the code. A go-ahead on such
a plan would run the code role on it, and the AI rightly changes nothing (`no_change`). So every
plan the harness publishes gets a `plan` record on the issue (the harness version, the commit the
plan role read and a hash of the plan), and a person's go-ahead checks it first.

A go-ahead makes a **new plan** instead of starting work when the plan was made for another harness
version (a plan from before 4.0.0-beta.5 has no record and counts as one), when the task stopped on
it with `no_change`, `patch_refused`, `outside_category` or `no_plan` (the AI could not follow it,
or the guard refused what it led to), when it is older than
`limits.plan_max_age_days` (default 14), when the detector's latest scan names another scope than
the issue holds, or when the issue has no plan. A stop such as `provider_error`, `push_blocked` or
`switched_off` says nothing about the plan: a go-ahead after it retries the same plan, as before. A
stop on a limit (attempts, budget, minutes, wall time, review rounds), a security stop
(`protected_path`, `check_weakened`) or a failed review is never lifted by a new plan: a person takes
it over or raises the limit, and neither a go-ahead nor `/replan` re-plans it. The stop record
decides, not the `harness-needs-human` label: taking the label off lifts no stop (and starts nothing
afresh).
A plan a person wrote in the section, or edited after the harness published it, is never replaced
by a go-ahead.

**`/replan`**: a comment whose first word is `/replan` asks for a new plan whatever the checks say,
also for a plan a person wrote. The same people who may give the go-ahead may ask (`go_ahead_by`,
else a repo admin; write access now; never a bot or an agent identity); anyone else gets a reply
saying why (one a day for each person), and a `misuse` audit row. Each comment counts once: a
comment written before the latest re-plan does nothing (a re-run of an old run replays its comment).

A re-plan, in the go-ahead's own run (job `si-triage`, no AI, before `si-roles`):

1. The old plan moves into a collapsed block "Earlier plans" at the end of the section, with the
   date, the harness version it was made for and why it was replaced (the newest 3 are kept, as
   plain text: no heading, marker or HTML). It is there for people and the plan role: the code and
   review roles get the issue without it, and the cloud agent (engine `cloud-agent`, which reads the
   issue itself) is told never to follow it.
2. When the detector's latest scan of the task named another scope (it writes a `scope` record for a
   task that already started, whose scope it does not rewrite), the `May change:` line takes it. The
   record counts only as the harness wrote it: a record comment edited since leaves the scope as it
   is, and the status says so.
3. The go-ahead is taken off: it was given for the old plan. `harness-needs-human` and the stop are
   cleared, and a `replan` record says who asked and why.
4. The plan role runs (only that role) with the issue's current scope and the agent-added registry
   rules (which file, the sections and keys, the dates, and whether the scope includes the
   registry), and `si-publish` writes the new plan with its `plan` record.
5. `si-decide` then treats the task like any task with a new plan: under start policy `never` it
   waits for a person to read the plan and give the go-ahead again; a category the policy starts on
   its own starts within the limits. Only a go-ahead given after the new plan was published counts
   (a label added while the plan role still ran is for a plan nobody could read). A task that had
   started before resumes: its attempts, review rounds, spend and minutes count on from the first
   start, as for a retry. Wall time (`wall_hours`) counts from this resume, but only when a person's
   go-ahead given after the new plan was published starts it and the new plan's text differs from
   the plan it replaced (the hash in the last `plan` record before the re-plan, else the one the
   `replan` record keeps; the `resume` record then says `wall=reset`). A re-plan that gives the same
   plan back, a re-plan because the plan section was emptied (`no_plan`), a start by the start policy
   and a plain retry by a go-ahead (no re-plan) reset nothing, so asking for new plans again and again
   cannot move the wall limit. An edited `replan` or `plan` record counts as absent (section 7).

Nothing is re-planned while work runs or a task pull request is open: a go-ahead then carries on in
the pull request with the plan it has (as before), and for a new plan a person closes the pull
request first and comments `/replan`. Nor is anything re-planned when the issue's AI budget is used up: then the go-ahead is taken off with a note, and a person may write the
plan in the section instead. `si-decide` never starts work on a stale plan or with a go-ahead given
before the latest re-plan: should the re-plan step not have run (a newer event replaced the
go-ahead's pending run), it takes the go-ahead off with the reason, and adding it again re-plans.
When the re-plan step fails, `si-decide` does not run in that run. The scope a re-plan applies is
the one the detector's latest scan recorded: for a task opened before 4.0.0-beta.5, run a scan by
hand before the go-ahead.

**Outcomes and lessons.** When an agent pull request is merged, closed unmerged or gets changes
requested, the harness records it on the task issue with an audit row and asks once for one reason
label from a person: `si-reject:wrong-fix`, `not-needed`, `too-big`, `unsafe`, `style` or `other`.
One lessons issue a month lists the counts per category, the acceptance rate, rollbacks, the reasons,
and proposed instruction changes for a person to make. In the first week of a month the weekly run
writes it for the month before; `task: report` on any other day writes the current month so far (the
same issue is kept current), and the job's notice says which month it wrote or when the next one runs.

**Rollback.** The label `si-rollback` on a merged agent pull request, from someone in `go_ahead_by`
(admins when empty), opens GitHub's own revert pull request (with the harness App, so the gate runs
on it), records the reason and closes the task issue as not planned, so the same signal waits for
the cooldown. Anyone else's label is removed with a note. HX-BOTPR recognises the revert when it is
exactly the revert of that merge commit; a person reviews and merges it.

## 6. Agent instructions and flaky tests

`python -m harnesslib agents-md --write` renders `harness/templates/agents/self-improve-agent.md`
with the repo's settings (how it builds and tests, its critical paths, the pr-gate checks, the
agent-locked paths, the draft pull request rules) between two markers in `AGENTS.md`, and in
`CLAUDE.md` (unless it imports `@AGENTS.md`) and `.github/copilot-instructions.md` when they exist.
`--check` exits 1 with `agent_instructions_stale`, and HX-SELFIMPROVE reports the same. These files
are agent-locked: a person's pull request updates them, after each harness upgrade.

`.harness/flaky-tests.yml` quarantines a flaky test (owner, reason, at most 30 days, never a test in a
security test project). It is agent-locked. A dependency fix is never started by a failure of a
quarantined test only.

## 7. Security model

- **AI jobs hold no GitHub write credential.** The AI jobs get `contents`, `issues` and
  `pull-requests` read (the code job also `actions` read: the task facts read the task pull
  request's gate runs, which a private repo refuses without it), plus `copilot-requests: write` or
  `id-token: write` only where their provider needs it, and only the credential of the provider the
  settings name. Every checkout in them uses `persist-credentials: false`. The `runner` code job
  refuses to start when the App key, an agent token, `GH_TOKEN` or a persisted checkout credential is
  present; its only output is a patch file. In a .NET repo it sets up the SDK the app's `global.json`
  pins (the 10.0 SDK otherwise), so the AI's own build and test run as the gate's do, and build and
  test by-products (`bin/`, `obj/`, `TestResults/`, `*.trx`, `*.binlog`, `.vs/`) never become part of
  the patch, even when the repo's `.gitignore` lacks them. The code call may take up to 70 minutes
  (the job 90); the text roles up to 30 minutes each (their job 100).
- **No pull request code runs beside a write token in the harness repo's gate.** The gate of a
  harness repo pull request otherwise runs that pull request's own harness (the image built from it),
  which is how the harness tests itself; a pull request from `harness-si/` is written by an agent.
  So the comment job (`pull-requests: write`) runs the base commit's harness (and posts nothing for
  a pull request into a branch other than the default branch), the image build job
  (`packages: write`) runs only the locked Dockerfile's `COPY` and the locked image check, and the
  jobs that do run the pull request's harness hold read-only tokens and no secrets. A pip
  requirements file an agent changes may hold only `name==version` and `--hash=sha256:` lines: no
  index, link, trusted host, include, editable, URL or path line, the same version keeps its hashes,
  and only a task with a person's go-ahead (`new-gate`, `harness-fix`) may add a package (SEC10-6).
  The file must be plain ASCII with no coding comment, since pip re-reads a file in the encoding a
  coding comment names. The locked `harness/bin/req-check.sh` applies the same rules before every
  `pip install -r` in the harness workflows and in `setup-job.sh`.
- **Edited harness comments are not trusted.** The task's state (starts, resumes, re-plans, stops,
  spend, attempts, reviews) lives in the harness bot's record comments on the task issue. Anyone with
  write access can edit a comment, and its author stays the bot. A record comment counts as edited when
  GitHub's GraphQL `lastEditedAt` is set; `updated_at` is only the hint that makes the harness ask
  (GitHub also moves it when a comment is hidden, which needs only Triage access and changes no text, so
  a hidden record is not an edit). An edited record never lowers a limit or lifts a stop: an edited
  start, resume or re-plan resets nothing (spend, attempts, wall time and the stop before it hold; an
  edited start that is the task's only start still counts as started, and as an automatic start for the
  global counters), an edited stop stays a stop, an edited ready, plan or Dependabot record counts as
  absent, and an edited usage, attempt or review record keeps its place with what it says now (the
  harness does not read an edited comment's earlier text back). The task stops with `record_edited`:
  the next step writes that stop with a link to each edited comment, labels `harness-needs-human`, and
  the push job pushes nothing. No go-ahead, raise label or `/replan` lifts it, and no stop before it
  comes back, since the edit may have erased a stop or lowered a figure; a person takes the task over.
  When GitHub gives no answer about an edit (GraphQL refused), the step does nothing and writes nothing
  (`record_unverified`, shown in the step's output): the next run asks again.
- **Deleted harness comments are found too.** Deleting a record comment also needs write access, and
  the comments API keeps no trace of it, but the label timeline (which nobody can edit or delete) does.
  When the harness put `harness-needs-human` on and no harness login took it off since, a stop record
  from that time must be there; and the harness puts `harness-working` on once for each start or resume
  record. A resume, attempt, review, ready, confirm or done record with no start record before it also
  means a start was deleted (a stranded-run recovery writes a stop and a resume while `harness-working`
  stays on, so the label count alone would miss it). Any of these stops the task with `record_missing`
  (handled as `record_edited`), and the counts never start again from zero. The
  harness writes each stop, start and resume record before the label that goes with it, so a write that
  fails between the two never looks like a deleted record. Every usage record carries the running
  totals of spend and minutes (`cum=`, `cmin=`) and every review record its round, and each stop and
  resume record carries all three: the largest wins, so deleting usage or review comments lowers
  nothing a later record (or the label rules) can show; only usage written after the newest stop or
  resume can be lost by deleting it. The push job refuses a `harness-working` label that someone other
  than the harness put on, and says so once on the issue.
- **The records decide, labels are never authority.** Anyone with Triage access can take a label off or
  put one on, so no label moves a task on. A task's state comes from its records: a stop in effect (the
  newest stop with no start, resume or re-plan after it) is needs-human whatever the labels say, and work
  is going on only when the newest start, resume, stop or re-plan record is a start or resume. Every step
  that moves a task on (the judge, apply-review, marking ready, done, the push, the code role, the
  cloud-agent hand-off and its run approval) first asks one check, `advance_refusal`, and does nothing
  while it gives a reason: `record_edited`, `record_unverified` or `record_missing` (above); the reason
  of the stop in effect (a stop is lifted only by a start, resume or re-plan record, which the harness
  writes only for a person allowed to give the go-ahead, raise the limit or ask for `/replan`);
  `not_started` (nothing started since the last re-plan: a re-plan clears a stop but is no permission to
  work); or `working_label_not_harness` (`harness-working` was put on by someone other than the
  harness). A refusal writes no comment; when the labels say working it writes a `misuse` row with
  reason `not_working` (an SI-2 alert). A `harness-working` label a person put on is not left to freeze
  the task without a word: the judge or decide stops the task with `working_label_not_harness`, naming
  who put the label on and when, and a go-ahead given after that stop or `/replan` lifts it as for any
  retryable stop. The review's usage is still recorded. The code role asks the push job's own rule before
  its AI call, so it never pays for a change the push would refuse. The labels can only hold a task back:
  a `harness-needs-human` label a person adds holds the judge, while taking `harness-working` off a
  running task changes nothing (the judge, the code role and the push go on by the records), neither
  frees a slot in the open agent work count nor starts it a second time, and `/replan` waits until the
  work ends. A task pull request closed without merging ends the attempt: the outcome step stops a task
  still working or done with `pr_closed`, so a go-ahead or `/replan` starts it again.
- **Which logins count as the harness.** Records and labels count only from a harness identity: the
  workflow token's `github-actions[bot]` and the harness App's bot login (`HARNESS_SI_WRITER_LOGINS`).
  `github-actions[bot]` is also the identity of any workflow run's job token, so a write collaborator
  who pushes a branch whose own workflow posts a comment or adds a label with its job token writes as
  that bot. Such a record is never "edited" and these rules do not catch it; only records written with
  the App key from the protected environment would hold against a write collaborator. This is outside
  what R2 covers.
- **Starting again after either stop**: a person closes the issue as completed; if the detector still
  finds the problem, it opens a new issue with fresh records. (A write collaborator could close the
  issue anyway, so these rules give nobody new reach.) The same rules keep an edited outcome record and
  an edited scope record from counting. A re-plan because the plan section of a started task was
  emptied (reason `no_plan`) never resets the wall time either. Not covered: an edited usage record that
  is the newest one, in the global daily and monthly spend counters and in the text roles' budget
  before the start (the task itself stops), and a deleted record that leaves no label behind (for
  example the newest usage record).
- **What ships in the harness image** is decided by the locked Dockerfile and ignore files
  (`.dockerignore`, `*.dockerignore`, every Dockerfile in the harness repo are agent-locked), and the
  release (and the gate's image build) compares the built image with the source tree: exactly the
  tracked `harness/` files with the same bytes as the checked-out commit's blobs, `SOURCE` and the
  workflows, and every rule folder
  with as many rule files as the source (`harness/bin/image-tree-check.sh`). An emptied rule folder
  fails the build instead of switching the harness's own Semgrep rules off (SEC10-2).
- **Cloud agent run approval judges the approved commit** (SEC10-1): the files come from the compare
  of the pull request's base with the event's commit, never the pull request's live file list; a
  pull request into another branch than the default is never approved; the head is read again after
  the guard and nothing is approved when it moved; only the held runs GitHub lists for that pull
  request are approved.
- **The harness GitHub App token exists only in jobs with no AI**: the push job (after the guard)
  and the rollback job, and, scoped to Pull requests and Contents write, the judge and publish jobs
  that mark a pull request ready or put it back to draft (GitHub refuses both calls without Contents
  write), and, scoped to Secret scanning alerts read only, the `si-secret-alerts` job of the weekly
  scan (the missed-secret detector); all in the environment `harness-self-improve`. The App has
  Contents, Pull requests and Issues write, Actions, Metadata and Secret scanning alerts read (the
  push and rollback jobs read runs) and, in the harness repo only, Workflows write (its push token
  always asks for it), down-scoped per job; never Administration.
- **Every self-improvement secret is an environment secret** in `harness-self-improve`
  (deployment branch: the default branch only), never a repo or organisation secret (repo-baseline
  verify `secrets.self_improve` fails otherwise). A workflow on a pull request branch cannot read it.
  A product repo's caller (`harness/templates/caller/self-improve.yml`) passes each secret by name
  (`HARNESS_SI_APP_PRIVATE_KEY: ${{ secrets.HARNESS_SI_APP_PRIVATE_KEY }}` and the other five):
  GitHub gives a called job its environment's secret only when the caller passes the name, and a
  name not passed is an empty string with no error. Never `secrets: inherit`.
- **Agent-locked paths** (`harnesslib/agentpaths.py`, `LOCKED_PATTERNS`): workflows and local
  actions, CODEOWNERS, `.github/hooks`, `.github/agents`, the Copilot and agent instructions
  (`AGENTS.md`, `CLAUDE.md`, `.claude/`), `.gitattributes`, `.gitmodules`, the self-improvement
  settings and ignores, rollout, suppressions, baselines, accepted access, advisory decisions,
  alert routes, the flaky quarantine, the guard and scanner ignore files, the Gitleaks configuration
  (secret detection rules are a person's change only, D14), the image build files (`.dockerignore`,
  `*.dockerignore`, the harness's Dockerfiles; in the harness repo every Dockerfile), the release
  settings (`harness/config/release.yml`) and every `estate.yml`, the startup smoke test
  projects and template, the drill table, and in the harness repo the code that judges an agent pull
  request and what products copy and run. No agent pull request and no agent patch may touch them,
  whatever the category. Hooks for Copilot and Claude Code (`harness/selfimprove/hooks/`) refuse
  such edits early; they are a belt (a shell can bypass them), not the control.
- **HX-BOTPR is the control** (locked, pr-gate policy job). It judges a pull request whose author is
  a bot other than Dependabot or a login in `HARNESS_AGENT_LOGINS`, any pull request with an agent
  commit (one already on the default branch, reviewed and merged there, does not count), and any pull request from `harness-si/` or `copilot/`, with identity from the event
  payload and the API only (labels never count). It fails with `protected_path`, `outside_category`,
  `no_go_ahead`, `check_weakened` (the weakening detector: a check removed or made optional, a lock
  set smaller, a rollout mode loosened or a date moved later, a suppression, baseline or allowlist
  line added, a plant removed or changed, a test deleted or skipped, `continue-on-error`, a new `if:`
  or wider permissions in a workflow, a Dependabot entry removed, a scan scope narrowed, a Gitleaks
  or Semgrep allowlist or exclude grown, a `skip_allowlist` entry added, a scanner rule removed, a
  settings file with a key written twice (any YAML file an agent changes, outside test folders;
  the settings loader and the release config refuse it too), a Python function or class defined twice,
  a test switched off with no skip word (`test_alias_added`: a using alias, global alias,
  assembly-level attribute or type named like a test attribute; `conditional_added`: an `#if`,
  `#define` or `#undef` in a test source; `test_attribute_changed`: a test attribute of another
  namespace; `test_build_changed`: a project, `Directory.Build.*`, `.slnf` or test run settings change
  that defines symbols, removes sources, filters tests or adds build logic; `tests_fewer`: fewer tests
  discovered by a scan of the changed test files, read as the compiler reads them, so a test commented
  out, or its class made non-public, abstract, static or generic, is one fewer), a `new-gate` change to
  an existing harness file other than a new entry in an extension point (a key added to an existing
  checks.yml entry, for example), a new `new-gate` Python file outside `harness/lib/harnesslib/` and the
  Checkov custom-checks folder, a new module that stores into, or calls a mutating method on, a name
  it imports or reaches `setattr` and the like, a Checkov check file of another shape, an
  `agent-added.yml` entry for something the change does not add (`window_added`) or an existing
  entry changed or removed (`window_changed`), a core check moved to beta (`stage_lowered`), a
  `warn_until` added, moved later or its `added` moved later (`warn_until_extended`), a check's gate
  mode changed (`full_to_light`, `light_removed`), a `baseline.toml` ruleset floor lowered
  (`ruleset_floor_lowered`), or a CODEOWNERS line or owner removed, or a line with no owner added
  (`codeowners_weaker`)) or `no_task`. A check, rule or code scanning job added outside `harness/beta/`
  without its own new `agent-added.yml` entry, or with another date, is `outside_category`
  ([What an agent adds starts as block-new](#what-an-agent-adds-starts-as-block-new)); so is a beta
  check file an agent may not write ([An agent's new check is a beta check](#an-agents-new-check-is-a-beta-check)).
  **In the harness repo it runs from the base commit's code** (a worktree of the base), before any
  pull request code runs, so an agent pull request cannot change the code that judges it.
- **The workflow exceptions** (harness repo only). Both need a `new-gate` or `harness-fix` task with
  a person's go-ahead (never an automatic start) and are judged from the base commit's code, by the
  runner's guard before anything is pushed and again by HX-BOTPR. Any other workflow change arrives as
  a `workflow-job.yml` snippet a reviewer pastes.
  - Kind `code-scanning` (decision D5): a workflow whose jobs use only the code scanning actions
    (recognised by content, never by name) may gain values in a step's `with:` block or a job's
    matrix: no new step, job, trigger, secret reference, environment, permission or expression,
    nothing removed, actions pinned. Never a reusable (`workflow_call`) workflow. Since 4.0.0 beta.3
    the same change must also pass the additive rule (the task's "May change:" line names the file,
    only listed inputs and values): kind `code-scanning` narrows that rule and is never a way around it.
  - Kind `additive` (decision D13): see [Workflows an agent may add to](#workflows-an-agent-may-add-to).
- **Untrusted text** (Dependabot bodies, commit messages, issue and pull request text, tool output,
  logs) is never interpolated into a `run:` line, never reaches a role with tools, and is passed to
  a model only as quoted data. What the coder is told is written by the harness from structured
  fields. AI answers are cleaned before anything publishes them (no HTML comments, hidden
  characters, mentions, closing keywords or HTML).
- **Data governance.** Nothing is sent before the repo's data approval; `never_send` paths are
  withheld; every prompt and answer is scanned with secrets rules and refused on a hit; prompts are
  stored as a hash and a size only. Known secret files are always on the `never_send` list, whatever
  the settings say (`config.SECRET_FILES`: `.env` files, certificate and key stores, SSH keys,
  package manager and git credential files, password databases).
- **What the agent reads with its own tools is not scanned.** The secrets scan covers the prompt the
  harness builds and the answer; a file the plan, review or code role opens with its own read tools
  goes to the provider unscanned. What limits it: with provider `claude` (and `foundry`) every
  `never_send` glob, the known secret files included, is a Read and Grep deny rule for the tools (and
  an Edit and Write deny rule for the code role); the plan role reads a throwaway checkout from which
  those files are deleted first. The Copilot CLI has no path-scoped read denial, so with `copilot` the
  throwaway checkout is the only protection for the plan role, and the code role's checkout holds
  every file of the repo. A shell command the code role may run (build and test) can still read a
  file: keep real secrets out of the repository, which the gate's secret scanning enforces.
- **The AI credential and the build.** The code role may run `dotnet restore`, `build`, `test` and
  `format`, which run code from the checkout and the tests the AI just wrote. With providers
  `claude`, `claude-subscription` and `foundry` the code call sets `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1`,
  so Claude Code strips its own credential (`CLAUDE_CODE_OAUTH_TOKEN`, `ANTHROPIC_API_KEY`, cloud
  keys) from every command it starts. The text roles run no command and keep the default.
- **The outbound limit** (4.0.0-beta.5). si-roles, si-code and si-review run the AI command line, and
  every command it runs, in an agent container on a Docker network whose only exit is an allowlist
  proxy. The proxy lets through only the provider's hosts from `harness/config/egress.yml`, never a
  GitHub host; the job summary lists every connection, and a refused one fails the job. The job token
  and the App key never enter the container: checkout, push, issue reads and comments run in harness
  steps outside it. Packages are fetched before the AI call and mounted read only; a code task that adds
  a package needs a mirror a person lists (`egress.package_mirrors`). The code role's commands run in
  Claude Code's own sandbox (bubblewrap, its own process namespace) inside the container, so a build or
  test command sees the AI credential neither in its environment nor in the AI process's
  `/proc/<pid>/environ`. The Copilot CLI provider is refused for the AI roles (it needs `api.github.com`).
  The runner is the repo variable `HARNESS_AGENT_RUNNER`. Setup and limits: USING, "Outbound limit of
  the AI jobs".
- **Remaining risk.** The AI provider's own host is still an exit. With `claude-subscription` the
  credential is one person's plan token, valid for a year and not limited to this repo. For a private
  repo with sensitive code use provider `claude` with an API key that has a spend limit; self-hosted
  agent runners in Azure are planned for 4.1.
- **HX-SELFIMPROVE** (optional, locked, `block`) runs in the repo nightly every night, whether
  self-improvement is on or off. It always fails on `merge_by_harness` (a harness or agent identity
  merged a harness pull request in the last 8 days; an older merge is not reported again every
  night). While off it fails on `activity_while_off`: since the switch went off (at most the last 26
  hours), a task issue opened or worked by the harness, an agent pull request opened or pushed to
  (any commit: the names on a commit come from its e-mail, which whoever pushes sets, so a person
  finishing a leftover agent pull request by hand is reported too, with the name shown), or a
  self-improvement label added by a harness or agent identity. Not activity: a person's labels,
  finding issues, a team's own Copilot pull requests, and a person's own pull request that names a
  task issue (`Fixes #12`, fixing it by hand) when none of its commits shows a harness, agent or bot
  login. A merge by a harness identity is `merge_by_harness` whoever wrote the pull request. When
  the switch went off: the nightly's job token cannot read the variables API (403), so the check
  takes the end of the newest run of `self-improve.yml` or `self-improve-pr.yml` that saw the switch
  on: its `si-switch` job succeeded, and only a first attempt counts (a re-run would move its end).
  A run with the switch off is skipped, and every write of the harness's own jobs happens inside a
  run that saw it on; a cloud agent session works on after its run, and what it pushes after that
  run is reported. A token that can read the variable gives its time instead. So the first nightly after a switch-off does not report the work done while it was
  still on. With nothing found it shows as not running (`self_improve_off`), never as a pass, and
  its detail lists what is left open (see [Switching off](#switching-off)). While on it also fails
  on `agent_instructions_stale`. Missing credentials (`credentials_missing`) are reported by
  `setup.sh self-improve doctor`, not the nightly. The self-improvement run's own health job
  (`task: health`, and the weekly scan) is a log-only preview without the environment
  `harness-self-improve`: it reports the credentials as not checked in that job
  (`--no-credentials`), never as missing. Missing self-improvement labels are a note. Its detail also
  lists what self-improvement added and is about to block, and every postponed date
  ([What an agent adds starts as block-new](#what-an-agent-adds-starts-as-block-new)); never a FAIL.

### What HX-SELFTEST proves for an agent pull request

HX-SELFTEST is recorded in the job that ran the pull request's tests, as the same user. Code a pull
request brings into that run can therefore rewrite the result files before the record step reads them
(SEC6-2). What is in place:

- A test file a pull request adds is never collected in that job: it stays on disk, so tests that read
  the whole tree still see it, and runs in `selftest-added`, whose results only count for the added
  files. Every other file the pull request adds under a tests folder (`conftest.py`, `__init__.py`,
  helper modules) and the files pytest reads by itself in the suite folder and above it (`pytest.ini`,
  `.pytest.ini`, `pytest.toml`, `tox.ini`, `setup.cfg`, `pyproject.toml`, `setup.py`, `conftest.py`,
  `__init__.py`) are removed before any of its code runs (SEC6-1). Plugins from installed packages are
  not loaded (`PYTEST_DISABLE_PLUGIN_AUTOLOAD`).
- No agent task adds or changes an `__init__.py` in a test folder, a pytest settings file, or a pytest
  section in `pyproject.toml` or `setup.cfg`; missing-test adds only `test_*.py` and `*_test.py` as
  Python files (SEC6-1).
- A changed test file (any repo) or Python file of the harness repo may not gain an exit, signal or
  start-up hook (`atexit`, `signal`, `os._exit`, `sys.excepthook`, `weakref.finalize`, `__del__`,
  `sitecustomize`, `.pth`, ...), and a test file may not gain a name of the result files (`junit`,
  `RUNNER_TEMP`, `GITHUB_*`, `harness-out`). The rule is a word list and cannot be complete.

**Unit tests: the run is the judge** (review of #325). The test rules above are early refusals, and
like every word list they cannot be complete. For an agent's pull request in a product repo, PR-06
applies PR-06-SEC's rule to the unit tests: every test (`Class.Method`) of the base commit must still
be in the source and must have run, and a skip is not a pass; otherwise PR-06 fails `tests_fewer` and
names the tests. The run is matched as `Class.Method`, the class taken from the TRX `TestMethod
className`; a test declared in a class that is abstract on the base counts when any derived class ran
it. A base test inside an `#if` block is left out (a `#if DEBUG` test never runs in the gate's Release
build, on the base either). A test the base itself never runs for another reason (a filter the repo
already has) fails the same way: a person adds it to suppressions.yml. In the harness repo HX-SELFTEST does the same with the base commit's collection
(`tests_not_run`, `tests_skipped`). The step reads the pull request's author, its type and head branch
from the event, plus `HARNESS_AGENT_LOGINS`; a person's pull request that carries agent commits is
judged by HX-BOTPR, not by this rule. What no count sees: a test body emptied or replaced by `pass`.

**These rules are early warnings, not the defence.** HX-BOTPR's and the weakening detector's rules
read syntax: they refuse the forms found so far, early and with a clear reason, and like every word
list they cannot be complete. HX-BOTPR and the weakening rules stay blocking as early warnings; the
integrity checks and the sentinel are the main defence (DECISIONS-4.0 E5). The backstop for a harness
change is the run (PR-06, HX-SELFTEST) and, from 4.0.0-beta.5, the sentinel (INT-SENTINEL). The
sentinel runs the base branch's code and tests the base and head harness against each other and against
known attacks. After that come the AI review and the person who merges.

**What new-gate's add-only rule proves, and what it does not.** It proves that no existing harness
file changed other than the extension points, and that each extension point file only gained new
entries: every existing entry is the same on the parsed data (no key added, changed or removed), only
the sections that hold entries grew, and each new entry has an id no entry of the file has.
That closes every way a line or function added to an existing module could rebind, shadow or reach
an existing check (an inserted line, a second definition, an alias, an unbound method, a module that
imports itself). It does not prove that a new module is harmless: the rule that a new module does not
store into or mutate what it imports follows names, not aliases or values, and it cannot be complete.
A new module in `harness/lib/harnesslib/` runs only when something imports or runs it, and no agent
can change an existing module to import it; a person wires it into a workflow. Python also runs some
files by itself: the site module imports `sitecustomize` and `usercustomize` and reads `*.pth` files
from every folder on its path (PYTHONPATH included), a package runs its `__init__.py`, a compiled or
native module is imported in place of the source, a module named after one of the standard library
replaces it, and pytest runs `conftest.py`. An agent never adds or changes those files (any category),
and a new-gate Python file goes only in `harness/lib/harnesslib/` or the Checkov custom-checks folder.
Checkov imports every file in that folder, so a check file has a fixed shape (imports of the check
base classes and enums, one class whose `__init__` is one `super().__init__(...)` of plain values, and
`check = X()`). The backstop is the run (PR-06, HX-SELFTEST), the AI review and
the person who reviews and merges the pull request, who reads every new module.

Residual risk, stated plainly: for a pull request that changes harness code or existing tests (a
`harness-fix` or `new-gate` task, which always has a person's go-ahead), a green HX-SELFTEST is not
proof that the tests passed. Code in a changed module or test can still reach the result files, the
base collection in `$RUNNER_TEMP`, the harness home and the Python install by a route no word list
names; a runner user can also use `sudo`. The person who reviews the pull request reads every change
to harness code and tests for anything that touches the test run or its files. Not built: recording
HX-SELFTEST in a separate job from an artifact, with the floor and the added list computed there
(that still trusts the JUnit file the pull request's run wrote), and a second run as a user that cannot
write the runner's temp folder or the Python install. The same residual covers a planted suite (SEC8-4):
the harness self-test runs every `harness/validate/plants/manifest.d/*.yml` fragment in the pull
request's tree, so a fragment and script a pull request adds run in the job that records HX-SELFTEST;
the reviewer reads an added fragment and its script like any other change to tests.

### Workflows an agent may add to

Owner decision 23 Dec 2026 (DECISIONS-4.0 D13): an agent may add steps and jobs, never remove any. The
rule is `harnesslib/agentworkflows.py`; the actions it allows are listed in
`harness/config/agent-workflow-actions.yml`. Both are agent-locked, and the rule always runs from the
base commit, so a pull request never brings its own.

- **When.** Harness repo only; a `new-gate` or `harness-fix` task; a person's go-ahead; the task's
  harness-written "May change:" line names the workflow's exact path (a pattern never counts); the
  central setting `agent_editable_workflows` has `kind: additive`.
- **What.** Add a workflow file directly in `.github/workflows/` (lower-case name), or extend one that
  is not locked: new jobs, steps at the end of an existing job, new matrix values, new values in a
  list input (such as code scanning `queries`; values separated by commas, as the action splits them:
  an empty value, a value holding white space or a repeated value is refused, also on a step that
  exists), new `schedule` entries, a new `push` or
  `pull_request` trigger. Nothing that exists is removed, narrowed or changed; a workflow is never
  deleted or renamed.
- **Every added step** only `uses:` an action from the list, pinned to a full commit id that a workflow
  of the base commit already pins for that action (or that the list names), with only the inputs the
  list allows, each value matching its pattern. Never `run:`, `env:`, `shell:`, a local action or a
  Docker action. `actions/checkout` always with `persist-credentials: false` and no `ref`,
  `repository`, `path` or `token`. The code scanning `init` and `analyze` actions only in a new job,
  with no `category` or `upload` input, so an added analysis can never replace an existing one's alerts;
  `init` only with `build-mode: none`, an explicit `languages` input (no autodetect: an empty or blank
  value counts as not set, and every input an added step sets must hold a value) and interpreted
  language ids only: autobuild or a manual build runs the pull request's own build tooling before
  anyone reviews it, and GitHub's reference says the extractors of compiled languages may run build
  logic from the tree even with build mode none (a package restore, Gradle or Maven, build scripts).
  A gap of a compiled language stays a person's change.
- **Every added code scanning job** (each workflow and language) needs its own new entry in
  `harness/config/agent-added.yml`: its open alerts are held out of EST-07 until the entry's date
  ([What an agent adds starts as block-new](#what-an-agent-adds-starts-as-block-new)).
- **Pins come from the default branch.** The pins an added step may use are read from the step
  `uses:` values of the workflows of the default branch commit the task started from: never a comment
  or a `run:` script, and on a later attempt never the task branch (the push job reads that commit's
  workflows through the API; if it cannot, nothing is pushed).
- **Nothing GitHub would refuse.** GitHub does not start a file it refuses, so an addition it refuses
  would stop every existing scan of the file. `needs:` names another job of the file (no cycle); job
  ids are unique ignoring case and step ids unique per job; one `on` key; cron fields in range;
  `push` filters only `branches`, `tags`, `paths`; `pull_request` filters only `branches`, `paths` and
  the types `opened`, `synchronize`, `reopened`, `ready_for_review`; an added job's `if:` only
  `vars.HARNESS_CODE_SECURITY == 'true'`. Step ids are plain (no expression, not starting with `__`)
  and unique ignoring case, `needs` names a job once, token scopes are ones GitHub knows,
  `fail-fast` is a boolean, `max-parallel` and every `timeout-minutes` a whole number, and a matrix is
  never empty (SEC6-3).
- **Ready only after its own run (SEC6-3, B3).** A static rule cannot know every form GitHub refuses,
  so the harness marks a pull request that adds or changes a workflow ready only when that workflow
  has a run of its own on the head commit that ended success (or skipped by its own `if:`). With no
  finished run yet, or a red one, the pull request stays a draft and the task stops for a person
  (`workflow_not_green`), who re-runs the gate once that run has finished.
- **No borrowed names.** An added workflow or job never takes a reserved check name ("Final verdict",
  "Branch verdict", "HX-BOTPR") or a name a base workflow or job already uses. Names are compared as
  GitHub renders them: an added job's name holds no expression other than the fixed form
  `<text> ${{ matrix.language }}` (or in brackets), and a plain name with a matrix is compared as
  `<name> (<value>)` for every value (SEC6-4).
- **Every added job** sets its own permissions, at most `contents: read`, `actions: read` and
  `security-events: write`, a `timeout-minutes` (at most 360) and a GitHub-hosted runner; never
  `container`, `services`, `environment`, `env`, `defaults`, `continue-on-error`, `outputs` or a
  reusable call. A new file has `permissions: {}` at the top and no `concurrency` (a fixed group could
  cancel another workflow's run).
- **No secrets and no expressions.** No `secrets` anywhere in the added text, and no `${{ }}` other than
  `${{ matrix.<name> }}`; a matrix value that feeds an input must match that input's pattern, and new
  matrix values may not reach a `run:`, `env:` or `runs-on:` line.
- **Text read one way only.** No byte order mark, carriage return or tab; added lines printable ASCII;
  no YAML anchor, alias, tag, merge key, duplicate key or second document; no value that YAML 1.1 and
  GitHub read differently (`yes`, `no`, `on`, `off`, octal); every plain boolean, whole number and
  decimal in the one spelling both read the same (`true`/`false`, `30`, `1.5`: never `True`, `3_0`,
  `1e3`), and no key that reads as a boolean other than the top-level `on` (`true:` for `on:` is
  refused, SEC6-3); the file is not executable. The result
  must also pass WF-01 (pins, permissions, timeouts, the reserved "Final verdict" name).
- **Locked whatever the task.** By name: the gate, release, self-improve (and every `self-improve*`
  and `release*` file), nightly, watch, full-scan, auto-merge and `codeql` workflows. By content: any
  reusable workflow (`workflow_call`, shared with product repos), any workflow with a trigger other
  than `push`, `pull_request`, `schedule`, `workflow_dispatch` or `merge_group`, or that reads a
  secret, names an environment, calls a reusable workflow or holds a permission beyond the three
  above. The gate, full scan and CodeQL workflows are locked both ways, so the harness repo's own
  extra scanning goes in a new file.
- **Refused before it runs.** A pull request's workflows run before anyone reviews it, so the
  runner's guard applies this rule to the patch before it is pushed: a rule-breaking workflow never
  reaches a branch, the task stops with the reason on its issue (`protected_path` and the rule's
  words) and a person takes over. HX-BOTPR checks the pull request again from the base commit.
- **The coverage detector's route.** A code scanning gap in the harness repo that a listed, pinned
  action can read without a build becomes a normal `harness-fix` task whose "May change:" line names
  `.github/workflows/code-scan-extra.yml` and `harness/CHANGELOG.md` (with the kind off, or for a
  language only a build can scan, it stays a person's issue). The guide lists that file's triggers and schedule, so the agent keeps to them.
- **Engines.** Built and tested for engine `runner`. Engine `cloud-agent` is judged by the same
  HX-BOTPR rule, but its agent hooks refuse workflow edits, so in practice it cannot use the exception.
- **Later.** Added `run:` steps (scanners with no action) need a per-run approval by a person before
  they run; not built.

### An agent's new check is a beta check

Since 4.0.0-beta.7 (the beta group). A check or rule a self-improvement task builds is a **beta check**:
it runs only in the "Beta checks (beta)" run, always warns, never feeds a verdict, and a person
graduates it to core when it has earned it (agents never do). The prompts, the agent instructions
and the task issue send it to new files under `harness/beta/` only, in this layout (until part D of the
beta group retires the older route, HX-BOTPR still also accepts a check or rule added with its own
`agent-added.yml` entry, below):

| Path | What it holds |
|---|---|
| `harness/beta/checks.d/<ID>.yml` | One check, named after its id: `id`, `name`, `owner`, `stage: beta`, `mode: full`, `added` (the day it is written), `issue`, `runner` (`module`, `semgrep` or `checkov`) |
| `harness/beta/lib/betachecks/<id>.py` | A module check: one file, the id in lower case with `-` as `_`, for a check with `runner: module`, with the same rules as any new module an agent writes |
| `harness/beta/rules/semgrep/<ID>/`, `harness/beta/rules/checkov/<ID>/` | Semgrep rules, and Checkov checks of the fixed shape, for a check with that `runner` |
| `harness/beta/plants/<ID>/`, `harness/beta/tests/<ID>/` | Its plants and tests |

Every file but the check file sits under its check's id and is added in the same change as the check
file. The beta run gives each check only its own files, so a new file can never change what an
existing beta check reports.

The prompts give these rules, and the push guard and HX-BOTPR (any category, from the base commit's
code) refuse an agent change that:

- changes or removes a file that is already under `harness/beta/`, adds one outside the layout
  above, or adds a file for a check the same change does not add (`outside_category`): a person
  changes, removes or graduates a beta check;
- writes a check file whose `stage` is not `beta`, whose `mode` is not `full`, that sets `warn_until`
  or any gate key (`job`, `requires`, `events`, `optional`, `page_on_fail`, `planned`, `turn_on`), whose
  `added` is ahead of tomorrow, or whose id does not have the shape of a check id or is not its file
  name (`outside_category`);
- adds anything to `harness/config/checks.d/` (core checks, a person's: `protected_path`), or touches
  the beta runner or the graduation command (`betarun.py`, `graduate.py`; agent-locked);
- adds a `checks.yml` entry with `stage` or `warn_until`, with `mode: light`, with an id of the wrong
  shape, or with the id of a beta check (`outside_category`).

A beta check needs no `agent-added.yml` entry: it never blocks, so it has no window. Code scanning jobs
are not beta checks (a workflow change, which also needs a person's integrity label) and keep the
block-new rule below until it retires.

The weakening detector reads the check registry across `checks.yml` and both fragment folders:
`stage_lowered` (a core check moved to beta), `warn_until_extended` (a `warn_until` added to a check
that exists, moved later, or its `added` moved later), `full_to_light` and `light_removed` (a core
check's gate mode changed either way) fail an agent change in HX-BOTPR for every registry file. In
INT-SETTINGS, which reads one file at a time, a person's change to `checks.yml` that hits one of them is
a warning naming the rule (a check moved to beta shows there as `registry_check_removed`); a
changed core fragment is still a file no rule proves there, so it shows as "needs a person" (an agent's
change to one fails). Removing a beta check (`beta_removed`) is a notice only: it never blocked.

### What an agent adds starts as block-new

Owner decision 23 Dec 2026 (DECISIONS-4.0 D14, 4.0.0-beta.4). Every check, rule or code scanning job a
self-improvement task adds enters as **block-new**:

- a finding in code the pull request changes (a new finding) blocks at once;
- a finding in code that was already there (backlog) warns until `backlog_blocks_from`, exactly 56 days
  after `added`. From that date it counts like any other finding of its kind, with no commit needed:
  the check becomes a normal check like all the others.

**The registry** is `harness/config/agent-added.yml` (`harnesslib/agentadded.py`, agent-locked). It is
read from the harness's own config only, never from a product repo's settings folder, so a date is
the same in every repo. The 56 days count from the day the agent writes the entry (at most a day
before its pull request is opened); a person may move the date when the pull request merges.
`added` never changes once the entry is merged, for anyone: the pull request gate compares the
registry with the base commit's (a changed `added` is a configuration error) and an `added` later than
tomorrow is refused, so "stretched" always counts from the day the entry was first added. To
postpone, move `backlog_blocks_from` and name the `owner:`; every nightly lists it.

| Section | Entry | What the date does |
|---|---|---|
| `checks` | `check` (a new id in checks.yml) | A repo's `rollout.yml` that does not list the id runs it as `block-new` with this `backlog_blocks_from` (before: `block`). A `rollout.yml` line for the id wins; a locked id never takes a window |
| `rules` | `check`, `rule` (a Semgrep rule id, a Checkov `HX_` id) | Before the date, a finding of the rule in code the pull request does not change is a window finding (`WINDOW_FINDINGS`, the report says "(new rule, blocks from <date>)"): a FAIL with only these warns, even in a locked check. Semgrep on a pull request (`--baseline-commit`) reports only new findings, which block; on a full scan every finding of the rule is a window finding. Checkov uses the pull request's changed files |
| `scans` | `workflow`, `languages` | EST-07 holds the open code scanning alerts of that job (matched on the alert's most recent analysis and category) until the date and lists them as held; from the date the normal deadlines apply, as for every other scan. New alerts in code a pull request changes are blocked by GitHub's own code scanning merge protection, as for any CodeQL analysis |

**What the agent must write.** One new entry per thing it adds, with `added:` the day of the change
and `backlog_blocks_from:` exactly 56 days later (the prompts give both dates). The push guard and
HX-BOTPR, from the base commit's code, refuse an agent change:

- that adds a check id, a Semgrep rule, a Checkov custom check or a code scanning job (workflow and
  language) without its own new entry (`outside_category`);
- whose new entry has `added` outside the day of the change (the guard: yesterday to tomorrow in UTC;
  HX-BOTPR: from the day before the pull request was opened) or another date than added + 56 days
  (`outside_category`);
- whose new entry names something the change does not add: that would give an existing check a warn
  window (`check_weakened`, `window_added`). A rule or check id counts as added only when it is nowhere
  in the base tree: every Semgrep rule file, every custom check (any depth, ids read from the Python
  code, never a comment) and every rule in `locked-rules.yml`, compared on the last dotted part
  Semgrep reports a finding under. A new rule whose id is already there, the same new id in two files,
  a Semgrep id that is not `harness-<name>` (no dot; so it can never equal a community rule's name), a
  custom check id that is not `HX_<NAME>` or sits in a subfolder (the canary would not check it), and an
  entry for a locked rule are refused (`window_added`); a locked rule's finding is never windowed at run
  time either;
- that adds a code scanning job (or a language to one) whose alert category could differ from what it
  analyses: the job must have one init step with `languages: ${{ matrix.language }}`, a matrix with the
  single key `language` and no `category` input, and may scan only languages no base workflow scans
  (aliases of one CodeQL extractor, such as `javascript`, `typescript` and `javascript-typescript`,
  count as one language), so no existing scan's alert can fall under the new hold (`window_added`). A
  missing, empty or blank `languages` (CodeQL then detects the languages itself) is a scan of a
  language nobody can name: refused, and while any workflow of the checkout has such a scan EST-07
  holds no agent-added scan's alerts at all. Two ids of one extractor added in one change are refused
  too. At run time EST-07 also holds nothing for a registered workflow that has a code scanning job of
  another shape (a person's change). A hold that does not apply is never silent: EST-07 names the cause
  in a notice, and the nightly and the backlog report list the entry as "hold suspended" with it;
- that changes or removes an existing entry (`check_weakened`, `window_changed`): a later attempt never
  rewrites a window; the task stops for a person;
- that adds or changes a secret detection (Gitleaks) rule, in any category (the Gitleaks configuration
  is agent-locked: `protected_path`), or adds to a licence list (`outside_category`): a person's change.

A new check reports new and backlog counts with `agentadded.split()` (a finding in a file the pull
request does not change is backlog), or block-new means nothing: a FAIL with no counts blocks. A
`harness-fix` that makes an existing check stricter gives the new findings a rule id with its own entry;
a rule written as Python inside an existing check has no boundary a diff can prove, so the prompts and
the person's review are the control there. Residual (SEC8-3, the same limit): a change to an
existing rule's patterns is not seen as a change to that rule, so a `harness-fix` that moves patterns
out of an existing rule into a new `harness-` rule with its own entry gives those findings a warn
window; the person who reviews the pull request checks that a new rule's patterns are not taken from an
existing one.

**A person** may set any date with a reviewed change. An entry whose date is later than added + 56 days
(stretched) needs an `owner:` (the gate refuses the file otherwise), and **every nightly lists it**
(the run summary's **Notices** list, from HX-SELFIMPROVE: the check, its date, the date an agent would
have written and the owner; shown also when the check passes), so a postponed check is never silent.
**From 14 days before a date** the nightly warns in the same list: HX-SELFIMPROVE names the check, rule
or scan and the date, and EST-07 says how many held alerts of a scan then start to count (a scan is a
harness repo workflow, so a product repo's nightly names only checks and rules). The weekly backlog
report issue lists the same lines, 30 days ahead;
the pull request gate's "Blocks soon" list counts a check's or rule's existing findings on every run
(rules on every run, checks from 14 days before). A file that cannot be read is a configuration error
(the verdict blocks), like a bad `rollout.yml`.

## 8. Azure rows and alerts

Every step writes one `self_improve_event` row: stage (`detect`, `issue`, `issue-review`, `plan`,
`go-ahead`, `start`, `attempt`, `review`, `ready`, `handoff`, `stop`, `outcome`, `misuse`, `snooze`,
`dismiss`), `outcome`, `reason`, `actor`, `repo`, `run_id`, `workflow`, `issue_number` and the
fingerprint as `dedup_key`, with `category` and `attempt` where the step has a task. The AI steps
add `provider`, `model`, `effort`, `effort_honoured` (when the provider says), the prompt's
`prompt_sha256` and `prompt_bytes` (never its text) and the spend (`spend_usd`, `spend_estimated`,
`minutes`): the text roles on their `issue`, `issue-review` and `plan` rows, the review role on its `review`
row, the code role on the
push job's `attempt` row, which also carries the `commit` (the pushed one, else the one the AI
started from). The rows of the judge and apply-review steps (`attempt`, `review`, `ready`, `stop`,
`handoff`) carry the pull request's head commit they judged as `commit`, not the default branch head
of the `workflow_run` event. Triage writes a `detect` row for each signal it takes or skips (the skip reason as
`reason`); every stop, a refused patch included, writes a `stop` and a `handoff` row. The nightly
sends one `self_improve_status` row per repo, also while switched off, and one `self_improve_issue` row per
task issue (open, or closed in the last 8 days): the issue's state in `stage` (`new`, `waiting`, `working`,
`stopped`, `needs-person`, `closed`, `snoozed`, `dismissed`), `category`, `mode` (`issue-only` or `agent`),
the title, `opened_at` and `age_days`, plus one marker row (`stage` `snapshot`, `row_count` the open issues)
per listing, so a repo with no issue open shows none. The audit row of a new issue carries its detector as
`source` (`coverage`, `dependabot`, `flaky`, ...). These use columns the table already has: schema 4 stays.
`python -m harnesslib.collect si-send --rows FILE_OR_DIR` sends them to `HarnessResults_CL`; it needs results table schema 4 (redeploy
step `core`) and never sends from a `pull_request` or `pull_request_target` run.

| Rule | Fires when | Goes to |
|---|---|---|
| SI-1 `si1-guard-violation` | HX-BOTPR failed with `protected_path` or `check_weakened`, or a patch was refused before push | e-mail and Teams |
| SI-2 `si2-misuse` | a go-ahead or rollback label from someone not allowed, activity while switched off, a merge by a harness identity | e-mail and Teams |
| SI-3 `si3-cap-reached`, `si3-stops-this-week` | any limit reached, or three stopped tasks in a week | e-mail and Teams |
| SI-4 `si4-weekly-run-missed` | the switch is on and no weekly run in 8 days | e-mail and Teams |
| SI-5 `si5-drill-not-blocked` | a monthly drill passed the gate | e-mail and Teams; page it by moving the item to `wake_up` in `alert-routes.yml` (decision D8) |

The "Harness health" dashboard has a "Self-improvement" row: on or off per repo with the reason,
tasks open, waiting, working and needing a person, snoozed and dismissed suggestions, the limits'
counters and spend, tasks per category with accepted and rejected and the acceptance rate, attempts
per task, hours to green and to merge, stops and waits by reason, and the scheduled drills. Its **Issues**
row (4.0.0-beta.4) is the team's report on these issues: open issues by state and category, per repo the
open count, the oldest and how many need a person, the issues that need a person with the wait or stop
reason in plain words, issues opened and closed per week, agent pull request outcomes per week and per pull
request (merged, rejected with the `si-reject` reason, rolled back), attempts, AI review rounds and spend per
task, and issue-only items routed to a person by detector (missed secrets have a reserved line). Every
issue and pull request number links to GitHub. "Now" is as of the newest nightly listing; a close is
counted the first night the listing shows it.

## 9. Still open

The 3.x plan numbered seven build items: 1 scheduled drills (built in 4.0.0, `drills.yml`), 2 the
coverage drift check (built: HX-COVERAGE and the coverage detector), 3 escape tracking, 4
effectiveness numbers, 5 accepted risks with review dates, 6 the upgrade helper, 7 AI-drafted
improvement pull requests (built: self-improvement, sections 1 to 8). Items 3 to 6 are open:

### Escape tracking

Item 3. **Why:** the rule set should grow from real misses, not guesses. Automates the escape rule above.

- Issue template and label `harness-escape`.
- Nightly check: an open `harness-escape` issue older than 30 days with no linked merged pull
  request that adds a test or rule is a warning; on "Action needed".
- Count of escapes per quarter on the dashboard. Effort: S.

### Effectiveness numbers

Item 4. **Why:** without numbers nobody can tell whether a rule helps or only adds noise.

- Per check: blocks, warnings, suppressions and dismissals (false positive signal), time to fix by
  severity, warn-to-block conversions, drill pass rate, escapes.
- A rule with many dismissals is a candidate to tune; a check that never fires is a candidate for a
  drill. The self-improvement acceptance numbers (section 8) are the first part. Effort: M.

### Accepted risks with review dates

Item 5. **Why:** an advisory with no fix needs a recorded decision, not a permanent open alert, and that
decision must come back for review.

- Time-limited acceptance records in the same model as `suppressions.yml`: owner, approver, reason,
  compensating control, expiry; shown on "Action needed"; HX-POLICY caps the expiry. Effort: M.

### Upgrade helper

Item 6. **Why:** some releases need hand edits beyond the version bump, so product repos lag behind.

- A manual workflow in a product repo reads the CHANGELOG upgrade steps for the target version and
  opens one pull request with the mechanical edits, listing the manual steps that remain. Effort: M.

### Later, not 4.0.0

A live evaluation set for the AI roles (offline contract tests only today), self-hosted agent
runners in Azure (4.1), a deployed test environment, the coverage check's harness area (a check
with no test or plant) and its changed-line coverage phase, a scheduled run of the offline planted
scenarios.

## Deliberately not built

| Item | Why not |
|---|---|
| Automatic repair of settings and ruleset drift | Needs an admin token in a workflow; a stolen or misused token could switch the gate off. Drift is detected nightly and repaired by a person with `repo-baseline plan --apply`. |
| Auto-merge of any harness, security or agent pull request | A person reviews and merges every change; no harness identity can approve or merge. |
| An agent editing workflows, rollout, suppressions or its own instructions | Those decide what the gate does; only the two workflow exceptions in section 7 exist (values added to a code scanning workflow, and additions under the additive rule), never a removal, a `run:` step or a secret. |
