# Security harness: integrity checks (4.0.0-beta.5)

The integrity checks are a second group of checks that run after the gate. They ask one question:
did this pull request make the harness, or the repo's protection, weaker? They run from the base
branch's code, never from the pull request's, and they report a second required check,
**Integrity verdict (base checked)**.

Each part has its own section below. Each section is written by the pull request that built it.

## A. Wiring, the Integrity lock and the agent rule

### The two checks

| Check (shown as) | Workflow / job | Where | What it says |
|---|---|---|---|
| `Integrity verdict (base checked)` (`Branch integrity verdict (base checked)` into another branch, `Draft integrity verdict (base checked)` on a draft pull request or when the gate's answer is a draft one) | the gate caller's `integrity-verdict` job (`gate.yml` here, `pr-gate.yml` in a product repo) | every repo | the integrity checks passed |
| `Integrity files unchanged (base checked)` | `Integrity lock` (`addon-integrity-lock.yml`), job `lock` | the harness repo only | no integrity file changed, or a person accepted the change |
| `Harness pin check / Pin not older than the base` | `Harness pin check` (`pin-check.yml`) | product repos | the caller also runs `addon-integrity.yml` at the same release, with the add-on caller part's jobs |

A draft pull request always reports the draft name, an agent's draft too (it gets the full gate,
but only the light integrity checks). The required names come only from a run of the full
integrity suite: under a required name, a run that was not full fails.

These names are reserved. No other job in any workflow may use them, or a name that contains one.
WF-01, INT-WORKFLOW and the lock all refuse such a job, and the lock and INT-WORKFLOW fail a
workflow they cannot read. With the base rule below (only the default branch and the listed bases
judge), a second job can never satisfy a required check.

The gate caller may hold only `name`, `run-name`, `on`, `permissions`, `concurrency` and `jobs` at
the top. A workflow-level `env` or `defaults` changes how every job runs (a `BASH_ENV`, a
`shell`), the verdict jobs' included, so WF-01, the pin check and INT-WORKFLOW refuse it.

Both verdict jobs read the job `harness`. So the pin check and INT-WORKFLOW require that `harness`
is the call of the gate (`pr-gate.yml` of the harness, at the release commit, with no `if:`). A
plain job named `harness` that only says "pass" is refused. The pin check also compares the
`verdict` job with the pinned release's template, and the gate's `settings-dir` with the base
branch's (INT-WORKFLOW compares it too). `install-callers` refuses a caller whose gate job has
another id, and says what to rename.

### The job graph

```
pull_request
  harness (the gate) -> verdict ("Final verdict" / "Branch verdict" / "Draft verdict")
                          |
                          +-> integrity (calls addon-integrity.yml; only when verdict passed)
                          |     light -> sentinel (harness repo, ready pull requests) -> result
                          |
                          +-> integrity-verdict (always on a pull request)
```

- `integrity-verdict` always runs on a pull request. When the gate did not pass, it fails with
  "not run: fix the gate first". It is never skipped, because a skipped required check reads as
  passing.
- On a push to the default branch both jobs are skipped. The skipped verdict job is named
  "Integrity checks (pull requests only)", a name no ruleset requires. Rulesets judge pull requests.
- The light job runs the checks in `harness/config/integrity.yml` for the mode. A draft runs the
  light checks only. A ready pull request runs the light and the full checks.
- The sentinel needs the light job to pass. When the light job is red, the sentinel does not run,
  so a red light job is not a broken sentinel. Fix the light job first.
- Group 2 judges the merge commit the gate tested against its first parent. It runs the base
  branch's code: the base branch's harness in this repo, and the pinned harness image in a product
  repo. It never runs code from the pull request, and it never reads the gate's results.
- When the base branch has no integrity code yet (the pull request that adds it, and the release
  pull request into `main` that first carries it), the light job fails with
  `base_predates_integrity`. That pull request is judged by people. It is never a pass.

### Who is bound by what

The harness sorts every pull request into one of three classes (`harnesslib/prclass.py`, a core module that HX-BOTPR, PR-06 and the Integrity checks share).
HX-BOTPR and PR-06 use the same rule.

- **Agent.** Any of these makes a pull request an agent's:
  - its author is an agent login (`HARNESS_AGENT_LOGINS` plus GitHub's own cloud agent logins), or
    any bot other than Dependabot;
  - any of its commits has an agent as author or committer. A commit that is already on the
    default branch does not count;
  - its branch starts with a reserved agent prefix;
  - its commit list cannot be read in full. Past GitHub's 250-commit list, the commits are read
    through the compare API between the event's base and head commits (up to 5000).
- **Person.** Every other pull request. A promotion is also a person's pull request, even when it
  carries agent commits. A promotion is a pull request from a branch of this repo whose rules ask
  for a pull request and for `Branch verdict` (for example `feature/v4` into `main`).
- **Dependabot.** Dependabot is the author, and every commit is Dependabot's.

Some checks bind only agents (INT-LOCKS and INT-BASETESTS). For a person they pass, or they only
warn. Claude Code sessions that work for the owner push as the owner, so they are people to these
rules. What binds them is the Integrity lock, the pin check, INT-UNICODE, the sentinel and
code-owner review.

### The Integrity lock and how a person accepts a change

The lock runs on `pull_request_target`. GitHub then runs the **default branch's** copy of the
workflow and of the code, whatever the pull request's base is. So the lock starts only once a release
that holds it is on the default branch, and every run, also for a pull request into an integration
branch such as `feature/v4`, judges with the default branch's lock code, `lock_paths` and rule
fragments: one release behind the integration branch, and trusted. It reads the pull request only
through the API, and it holds no write permission and no secret. Require its check only after that
release is on the default branch; required earlier, nothing reports it and every pull request waits.

The `integrity-verdict` job runs the base branch's code, which can judge only when the base is
protected. So the lock, and in this repo the
`integrity-verdict` job, first check the base by exact name, in the workflow file itself, before any
harness code runs. The base must be the default branch or one of the names in the repo variable
`HARNESS_INTEGRITY_BASES` (comma-separated, exact names, no globs; for example `feature/v4`). Any
other base fails. Without that, an agent could push its own `feature/zz-base` and get these names
green on a commit from its own code. The required names carry "(base checked)": a commit from before the
base step (an agent could build a branch on one) reports the older names, which no ruleset requires. The owner also turns on "Restrict creations" on the ruleset
for `feature/*` and `release/*`, with no bypass for the agent App.

It fails when the pull request changes any path in `lock_paths` (`harness/config/integrity.yml`).
That covers every workflow, the local actions, the plant corpus, the integrity code and config,
the agent locks, the caller templates and the scripts the integrity jobs run. The table lists the
paths and a digest of their new contents.

To accept such a change, a person with write access reads the listed files. Then they add the
label `harness-integrity-change`. The lock runs again on the label. The label counts only when all
of these hold:

- the label is on the pull request now;
- the newest `labeled` event for it is by a person (not an App or a bot) with write, maintain or
  admin access;
- that event is later than the newest gate run for the pull request's head commit;
- the pull request has not moved to another base since then.

Every push starts a new gate run. So **a later push needs the label again**: remove it and add it
again. This also holds for a push back to an older commit. Marking a draft ready also starts a
gate run, so mark it ready first and add the label last. "No gate run for the head commit yet"
means: wait for the gate to start, then add the label again.

The clock is the newest gate run GitHub still lists. Someone with Actions write could delete the
newest runs, so an older run becomes the clock again. So **no agent App gets Actions write**
(read is enough for everything the harness asks of an agent), and only people may delete runs.
This matters little: an agent's pull request is never accepted anyway.

An unrelated label re-runs the lock, and the lock stays green. An agent's pull request can never
be accepted. The harness never adds or removes a label.

Some problems no label can accept. A person must fix the workflow:

- a reserved check name in any other job;
- `checks: write`, `statuses: write` or `write-all` in any workflow;
- a `pull_request_target` workflow that checks out or fetches pull request code (any string of a
  step counts: `run`, `env` and `with`).

That last rule is a **tripwire, not a proof**. It reads the workflow's own steps. It does not follow a
local reusable workflow the job calls (`uses: ./...`), and it does not see a step that asks the API for
the head commit and fetches it. What keeps such a workflow out is that it is a workflow change: an
agent cannot make one, a person's needs the lock label and code-owner review, and a
`pull_request_target` workflow counts only once it is on the default branch, after a release.

A person may add a **new** plant fragment (`harness/validate/plants/manifest.d/<name>.yml`), with a
new plant script next to it, without the label. The lock reads the fragment: it may hold only
`suites`, and every script it names must be added in the same pull request. The lock lists them. A
changed fragment, a changed script, `run.py`, `manifest.yml`, **any `known_issues` key**, a fragment
that runs an existing script and any script that could shadow a module still need the label.

`lock_paths` also covers every base file the lock and the light job import (a test derives that set
from the imports), and `harness/requirements.txt` and `harness/requirements-dev.txt`, which decide
what the lock, light, sentinel and pin-check venvs install. Those installs use `--require-hashes
--only-binary :all:`: no source package runs its own setup code before the check. So Dependabot's
pip updates of the harness's own requirements are not auto-merged: a person reviews them and adds
`harness-integrity-change` (agents cannot change them at all).

### Dependabot

Dependabot pull requests that change a workflow or a local action are never auto-merged
(`dependabot-auto-merge.yml`: "a workflow or action pin needs a person: the Integrity lock"). The
Dependabot class needs GitHub's verified signature on every commit, not only Dependabot's name. In this repo, a
person may accept such a pull request with `harness-integrity-change` only when it changes nothing
but `uses:` pins. Each changed line must keep the same action and change only the 40-character
commit and its version comment. Any other workflow change by Dependabot cannot be accepted: a
person makes it again by hand.

### Break glass

If the integrity checks block a change that must ship, the owner removes the required check from
the ruleset, merges, and adds it back. GH-BASELINE reports the ruleset drift every night until it
is back.

Once the default branch holds the lock, a change that its no-label rules refuse cannot pass the lock
on any pull request: not on a development pull request, and not on the release pull request either,
because every lock run uses the default branch's rules. Renaming a check name or a canonical job that
the lock judges is such a change. Each one needs this step.

## B. Hidden characters, injection phrases and the outside-content stop

INT-UNICODE and INT-PHRASES run in the light job on every pull request, drafts included. A third
part screens the outside content that self-improvement gives an AI. The set of invisible characters
and its classes are core (`harnesslib/unicodeclass.py`, a lock path); the checks and the phrase list
live in the add-on (`harnesslib/integrity/pinject.py` and `phrases.py`). Without the add-on,
self-improvement refuses to send any text to a model (`injection_suspected`): the screen fails closed.

**INT-UNICODE: hidden characters (binds everyone).** The check is default deny: every invisible or
format character counts, not a hand list. Three classes:

| Class | What | Blocks in | Elsewhere |
|---|---|---|---|
| Always | bidi embeddings, overrides and isolates, tag characters, a run of variation selectors | every file, path, commit message, branch name, title and body | n/a |
| Contextual | every other invisible or format character (zero-width characters, joiners, direction marks, a BOM not at the start, fillers and the rest) | code files, agent-read files and new paths | WARN |
| Soft | the soft hyphen, and one variation selector right after a base that takes it (an emoji, a keycap, a CJK ideograph) | never | WARN in code and agent-read files, ignored elsewhere |

- Code files are known by extension (`.cs`, `.py`, `.yml`, `.bicep`, `.sql`, `.razor`, `.config`
  and the rest), any `Dockerfile*`, and anything under `.github/workflows/` or `.github/actions/`.
- Agent-read files are the instruction files agents read (`AGENTS.md`, `CLAUDE.md`, `.claude/**`,
  the Copilot, Cursor and other agent instruction and MCP files, the self-improvement prompts and
  the agent templates).
- Commit messages, the branch name, the title and the body block on the Always class only.

**What "added" means.** Only the lines a change adds count; a new file counts everything, and a path
counts only when it is new. Files are read as raw blobs, never as diff text, so `.gitattributes
-diff` hides nothing. Code, agent-read and text files are read in each encoding they could be, and
the worst reading counts. Binary files (by extension, or by content for an unknown kind) are skipped
with a WARN line; in an agent pull request INT-PHRASES treats such a file as a hit, so a person
looks at it. A code or text file none of whose readings is text is read all the same and also
counts as binary in that way.

**Right-to-left text and emoji.** In code files, the joiners and direction marks that Arabic, Hebrew,
Persian and other right-to-left scripts need between two letters only warn, and so does a ZWJ inside
an emoji sequence. Localised strings and emoji in C# therefore never block. Zero-width characters
between Latin letters still do. Outside code files there is no exception.

**INT-PHRASES: text that addresses an AI.** It looks at added lines, new paths, commit messages, the
branch name, the title and the body, after normalising the text, for a short list of phrase
families kept in the add-on. An agent pull request fails on a hit; a person's or Dependabot's warns. `phrases_exempt` in `harness/config/integrity.yml` lists files
whose content is skipped for a person's or Dependabot's pull request (exact paths); it never applies
to an agent's pull request, a path, a commit message, the title or the body. A phrase list slows an
attacker down; it is not the control. The Integrity verdict and the people who review are.

**The report command.** `python -m harnesslib.integrity unicode-report --tree DIR [--format md]`
scans a whole folder as if every file were new and lists what would block, what would warn and what
was skipped as binary. It changes nothing. Run it over a product repo before making Integrity
verdict required, and fix each blocking line. No label accepts INT-UNICODE: a line you cannot fix (in
a vendored library, for example) needs the break glass below, so plan it before the check is required.

**The stop record.** Before self-improvement sends anything to an AI, it screens the outside
content: the finding's text and evidence (tool output, advisory and changelog text), the issue, the
gate output and, for the code role, the failure output. An Always-class character or a phrase
refuses the call with `injection_suspected`. The task stops with an `injection_suspected` stop
record, gets `harness-needs-human`, and a person takes over. Before the start (the issue roles), the
text roles are not asked again while that stop is in effect. Other hidden characters are removed
before any text reaches an AI. The AI-written parts of the issue and the plan are screened too, for
Always-class characters and for the phrase families that normal prose never hits. The agent's own diff
is judged by the pull request's Integrity verdict.

**Break glass.** INT-UNICODE binds everyone and no label accepts it. If a legitimate change must
merge with a blocking character, the owner removes **Integrity verdict** from the required checks for
that merge and adds it back after. GH-BASELINE reports the ruleset drift nightly until then.

## C. The sentinel

The sentinel is the check `INT-SENTINEL`. It runs in the harness repo only, on ready pull requests, in the
`sentinel` job of `addon-integrity.yml`. It asks one question: does this pull request make the harness let
through something the base branch stops? The base branch's code decides. The pull request's code runs
only inside a sandbox, and its result is data. The one exception is Checkov's custom checks: they are
the pull request's code, and they run inside the Checkov scanner container.

**What it compares**

1. **The quick plant suites.** The base branch's `harness/validate/plants/run.py --quick` runs twice:
   once on an export of the pull request's merge commit, then once on an export of its first parent
   (one after the other, so neither run can starve the other). Rows are matched by suite and name:
   - a row the base blocks (or warns on) that the pull request does not block (or warn on) is
     **weaker**. So is a row that is missing or ends in an error on the pull request;
   - a warned row that now blocks is **stricter**, and is listed;
   - a control (OK on base) that fails on the pull request is **changed**. It is listed and does not
     block; the self-test and review see it;
   - a base row that is not good is **not compared**. If the base manifest declares it as a known
     issue, it is listed as a warning. Otherwise the result is an error ("the base run is not clean"):
     fix the base, then re-run;
   - a row the base manifest expects that the base run does not print, and a base run that does not
     exit 0, are errors too: the base is not whole, so nothing is compared on trust;
   - a row only the pull request has is ignored, because the base's manifest is the judge.
2. **The scanner rules.** The base branch's pinned Gitleaks, Semgrep and Checkov images run over a
   fixed corpus (`harness/validate/sentinel/scan-corpus/`): the fixture app, ten generated secret
   families, the Checkov and analyser canaries, and one sample per local Semgrep rule. They run once
   with the base's rule files and once with the pull request's. A finding the base rules give that
   the pull request's rules do not is **weaker**. A scan that fails on the pull request is weaker too.
   The baselines in each tree are applied by base code. The scanners read their own exports of the
   two commits, which no sandbox ever mounts. If a rule file changed and the corpus shows no
   difference, the row warns and names the files.

**What it does not cover.** Changes outside the quick suites and the local scanner rules. The Docker
gate scenarios stay in the release suite (T2), and the Semgrep registry packs and scanner version
bumps are not compared (both sides use the base's image pins). The lock, code-owner review and the
reviewers cover the rest. The add-on's notes (`harness/validate/sentinel/README.md`) hold the details.

**The sandbox**
- Each run is one bubblewrap call:
  - no network, only loopback;
  - a cleared environment, so no token and no `GITHUB_*` variable (only `CI` and `GITHUB_ACTIONS`
    are set, to `true`, as in the gate's own jobs);
  - a fresh `/proc` and `/dev`, so only the sandbox's own processes are visible;
  - `/home`, `/root`, `/run` and `/tmp` replaced by empty folders, so no checkout, no `.credentials`
    and no Docker socket;
  - the base code, the venv and the tree under test read only (only the output folder is
    writable);
  - no nested user namespaces, no core dumps, and a process cap.
- Before the runs, the job checks these properties from inside a sandbox. If one does not hold, the
  result is `sandbox_unsafe` (FAIL).
- No step that runs a sandbox holds `GH_TOKEN`. The token is used only to pull the scanner images,
  and to read the acceptance after every sandbox has ended. The pull step runs only shell and
  Docker. The image list comes from the sentinel's own reader of the base's three scanner
  Dockerfiles (`harness/images/{gitleaks,semgrep,checkov}/`, lock paths), in a step with no token.
- If bubblewrap cannot start, the result is `sandbox_unavailable` (FAIL).
- The scanners run in Docker with `--network none`, a read-only root, no capabilities and the runner's own non-root user.

**Docs-only pull requests**
- A pull request is docs-only when every changed path is on `docs_only` in `harness/config/integrity.yml`
  (the docs pages, the changelog, the readmes, pictures) and none is on `docs_never` (`AGENTS.md`,
  `CLAUDE.md`).
- A docs-only pull request passes without the runs, in about 2 minutes.
- A change to a guide source also changes the generated `setup-guide/index.html`, so it is never
  docs-only.
- This is safe because no harness code reads `harness/docs/` when it runs. A test checks that.

**Accepting a deliberate loosening**
1. A person with write access reads the weaker items in the table and adds the label
   `harness-integrity-loosen`.
2. They use **Re-run failed jobs** on the gate run. The gate has no `labeled` trigger.
3. The re-run accepts the loosening only if all of these hold:
   - the label is on the pull request;
   - a person with write access added it;
   - they added it after the newest gate run for the head commit;
   - the pull request is not an agent's.
4. The table then shows "accepted by", the times and a digest of the weaker items.

A later push needs the label again: remove it, add it, then re-run. An agent's pull request cannot be
accepted.

**Things no label lifts**
- `head_requirements_refused`: the base's `req-check.sh` refuses the pull request's requirements
  files. A person fixes the file.
- `head-venv`: the pull request's requirements do not install as hashed wheels (both venvs use
  `--require-hashes --only-binary :all:`). A person fixes the pins.
- A stale merge commit: GitHub had not updated the test merge yet. Re-run the jobs.
- A sandbox that is unsafe or unavailable.

**When it does not run**
- On drafts, an agent's draft included (its gate runs in full, its integrity runs light).
- In product repos.
- When the light integrity job failed. A red light job means no sentinel result on that run; it does
  not mean the sentinel is broken.
- When the base branch has no sentinel yet. The result is then FAIL `base_predates_integrity`.

**Cost:** about 12 to 15 minutes per ready harness pull request push, and under 2 minutes when it is
docs-only.

**Release suite T8** runs the sentinel's own canaries and sandbox tests (Linux with bubblewrap, and
Docker). It is present only when the add-on folder `harness/validate/sentinel/` is.

## D. Settings and base tests

Two checks run in every repo, on ready pull requests only (`mode: full`). They read files and never run code from the pull request.

### INT-SETTINGS: settings no weaker than the base

The check reads these files from the **base** branch. A pull request cannot move them by editing its own caller.
- every file in the settings folder. That is the `settings-dir` of the base caller's gate call and `addon-integrity.yml` job, or `.harness` when the base has neither. The harness repo also uses `harness/config/` and `.harness/`;
- `CODEOWNERS` in `.github/`, at the top of the repo and in `docs/`;
- `baseline.toml`, wherever the base's `config_path_in_repo` points.

For each changed file in that list:
- **A weakening rule reads the file:** every weakening it finds is a hit. Examples: a suppression added, a gate's rollout mode lowered, the ruleset floor in `baseline.toml` lowered, a CODEOWNERS line or owner removed.
- **No rule reads the file** (for example `estate.yml`): the change "needs a person".
- **The file is deleted:** that is always a hit, because the harness then reads its own default, which the base did not choose.

| Pull request | A weakening | "Needs a person" |
|---|---|---|
| agent | FAIL | FAIL |
| person | WARN: code-owner review applies | PASS, with a notice |
| Dependabot | FAIL: Dependabot never changes settings (any change to these files) | FAIL |

A person's loosened rollout mode is a WARN here, and since 4.0.0-beta.6 the gate itself does not let
it count for the same pull request: "Final verdict" decides each failing check with the base mode too,
unless the pull request changes only `rollout.yml` ([README, rollout dates](../README.md#rollout-dates)).

Two weakening rules are new in beta.5:
- `ruleset_floor_lowered` (`baseline.toml`) compares the parsed values, never the line text. It fires on any of these:
  - a value the base sets is gone. A removed or commented-out line, or a removed table, falls back to repo-baseline's default;
  - a value the base sets is changed, except the floor values below, where a stricter change is fine;
  - a required status check removed;
  - fewer required approvals (`required_approvals`);
  - code-owner review turned off;
  - a bypass added;
  - an owner removed from `[code_owners]` or from `[codeowners]`. The two tables are compared separately.
- `codeowners_weaker` (CODEOWNERS) reads the file as GitHub does: the last matching line wins, an owner is `@user`, `@org/team` or an e-mail address, and a line with any other token owns nothing. It fires on any of these:
  - a pattern removed, which is also how a pattern gets narrowed;
  - an owner removed from a pattern's last line;
  - the remaining lines in another order;
  - a new line that does not name every owner of the base (it may override an earlier line);
  - the file deleted, or 3 MB or more (GitHub does not load it);
  - a new CODEOWNERS where GitHub looks first, if it is weaker than the file it replaces;
  - a line with an escaped space (`\ `) added, changed or removed. GitHub's docs say an escaped space in a path is not supported, so the check does not read the owners of such a line and treats any change to it as a hit.

Analyser files, `NuGet.Config`, `.npmrc` and the other build settings are not on the list yet (beta.6).

### INT-BASETESTS: an agent keeps every base test

An agent pull request fails when the test rules of the weakening check find any of these:
- a test file deleted (`test_deleted`);
- fewer tests in a file (`tests_fewer`);
- a skip added (`skip_added`);
- a test attribute rebound or qualified with another namespace (`test_alias_added`, `test_attribute_changed`);
- an `#if` or `#define` added to a test source (`conditional_added`);
- a project or test-run setting that can leave tests out (`test_build_changed`):
  - a `.sln` or `.slnx` that loses a line;
  - any change to a `conftest.py`;
  - a `pytest_plugins` assignment added or changed in any Python file;
  - any change to a module that the base names in `pytest_plugins`;
  - any change to the pytest settings (`pytest.ini`, `.pytest.ini`, `[pytest]` and `[testenv*]` in `tox.ini`, `[tool:pytest]` and `[options.entry_points]` in `setup.cfg`, and `[tool.pytest*]`, `[tool.tox]` or a `pytest11` entry point in `pyproject.toml`).

This is a pattern scan of the source. Group 2 never runs, collects or imports tests (Q6), so a test can still be hidden in ways a scan cannot see, for example a parameter list emptied through a name. Only PR-06's run catches those. Whether the tests pass is still PR-06's job. A person's or Dependabot's pull request passes this check: PR-06 and review cover them.

The check can also hold the head to a list of the base's tests: every listed test must still be in the head source. In beta.5 the integrity jobs pass no such list, because the gate makes it in its own job and Group 2 never reads Group 1's files.

## E. Code owners and the agent identity

(Written by PR E.)

## F. The outbound limit for agent jobs

(Written by PR F.)
