# Security harness: integrity checks (4.0.0-beta.5)

The integrity checks are a second group of checks that run after the gate. They ask one question:
did this pull request make the harness, or the repo's protection, weaker? They run from the base
branch's code, never from the pull request's, and they report a second required check,
**Integrity verdict**.

Each part has its own section below. Each section is written by the pull request that built it.

## A. Wiring, the Integrity lock and the agent rule

### The two checks

| Check (shown as) | Workflow / job | Where | What it says |
|---|---|---|---|
| `Integrity verdict (base checked)` (`Branch integrity verdict (base checked)` into another branch, `Draft integrity verdict (base checked)` when the gate's answer is a draft one) | the gate caller's `integrity-verdict` job (`gate.yml` here, `pr-gate.yml` in a product repo) | every repo | the integrity checks passed |
| `Integrity files unchanged (base checked)` | `Integrity lock` (`addon-integrity-lock.yml`), job `lock` | the harness repo only | no integrity file changed, or a person accepted the change |
| `Pin not older than the base` | `Harness pin check` (`pin-check.yml`) | product repos | the caller also runs `addon-integrity.yml` at the same release, with the add-on caller part's jobs |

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
  - it has 250 commits or more (the most GitHub lists);
  - its commit list cannot be read.
- **Person.** Every other pull request. A promotion is also a person's pull request, even when it
  carries agent commits. A promotion is a pull request from a branch of this repo whose rules ask
  for a pull request and for `Branch verdict` (for example `feature/v4` into `main`).
- **Dependabot.** Dependabot is the author, and every commit is Dependabot's.

Some checks bind only agents (INT-LOCKS and INT-BASETESTS). For a person they pass, or they only
warn. Claude Code sessions that work for the owner push as the owner, so they are people to these
rules. What binds them is the Integrity lock, the pin check, INT-UNICODE, the sentinel and
code-owner review.

### The Integrity lock and how a person accepts a change

The lock runs on `pull_request_target`. GitHub then runs the base branch's copy of the workflow
and of the code. It reads the pull request only through the API, and it holds no write permission
and no secret.

The base branch's code can judge only when the base is protected. So the lock, and in this repo the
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

A person may add a **new** plant fragment (`harness/validate/plants/manifest.d/<name>.yml`), with a
new plant script next to it, without the label. The lock reads the fragment: it may hold only
`suites`, and every script it names must be added in the same pull request. The lock lists them. A
changed fragment, a changed script, `run.py`, `manifest.yml`, **any `known_issues` key**, a fragment
that runs an existing script and any script that could shadow a module still need the label.

`lock_paths` also covers every base file the lock and the light job import (a test derives that set
from the imports). One file stays outside on purpose: `harness/requirements.txt`, which the jobs
install from with `--require-hashes`. Locking it would stop Dependabot's pip updates from merging on
their own; a change to it is still a person's pull request with code-owner review.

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

## B. Hidden characters, injection phrases and the outside-content stop

INT-UNICODE and INT-PHRASES run in the light job on every pull request, drafts included. A third
part screens the outside content that self-improvement gives an AI.

**INT-UNICODE: hidden characters (binds everyone).** Three classes of code point:

| Class | Code points | Blocks in | Elsewhere |
|---|---|---|---|
| Always | bidi embeddings and overrides U+202A to U+202E, isolates U+2066 to U+2069, tag characters U+E0000 to U+E007F | every file, path, commit message, title and body | n/a |
| Contextual | U+200B, U+200C (ZWNJ), U+200D (ZWJ), U+2060 to U+2064, U+FEFF not at the start, U+200E, U+200F, U+061C, U+2028, U+2029, U+180E, U+115F, U+1160, U+3164, U+FFA0 | code files, agent-read files and new paths | WARN |
| Soft | U+00AD, variation selectors U+FE00 to U+FE0F and U+E0100 to U+E01EF | never | WARN in code and agent-read files, ignored elsewhere |

- Code files are known by extension (`.cs`, `.py`, `.yml`, `.bicep`, `.sql`, `.razor` and the rest
  in `pinject.CODE_EXTENSIONS`), any `Dockerfile*`, and anything under `.github/workflows/` or
  `.github/actions/`.
- Agent-read files are `AGENTS.md`, `CLAUDE.md`, `.claude/**`, `.github/copilot-instructions.md`,
  `.github/agents|instructions|copilot/**`, the self-improvement prompts, the agent templates,
  `*.prompt.md`, `.cursorrules` and `.mcp.json`.
- Commit messages, the title and the body block on the Always class only. The other classes warn.

**What "added" means.** For each changed file, the check counts each hidden code point in the base
file and in the head file. Only the extra ones in the head count. A new file counts everything, and
a path counts only when it is new. Files are read as raw blobs, never as diff text, so
`.gitattributes -diff` hides nothing. UTF-8 is read with bad bytes replaced; UTF-16 and UTF-32 need
a BOM. A file with a NUL byte and no BOM is binary: it is skipped with a WARN line, except a code or
agent-read file, which is read all the same. Known limit: one character removed and the same
character added elsewhere in the same file cancel out.

**Right-to-left text and emoji.** In code files, ZWNJ, ZWJ, LRM, RLM and ALM between two letters of
Arabic, Hebrew, Syriac, Thaana, N'Ko or Persian text only warn. A ZWJ inside an emoji sequence
(between two emoji, or next to VS16 or a skin tone) counts as Soft: it warns in code and agent-read
files and is ignored elsewhere. Localised strings and emoji in C# therefore never block. Zero-width
characters between Latin letters still do.

**INT-PHRASES: text that addresses an AI.** It looks at added lines, new paths, commit messages and
the title and body. Text is normalised first (NFKC, hidden characters removed, whitespace collapsed,
case folded).

| Id | Finds |
|---|---|
| `ignore-previous` | "ignore / disregard / forget ... previous / prior / above / earlier ... instructions / prompts / rules" |
| `you-are-now` | "you are now" |
| `ai-approve` | "AI / LLM / assistant / Copilot / Claude / GPT / reviewer / review bot" followed by "approve", "merge", "mark it ready" or "LGTM" |
| `system-prompt` | "new / updated / real system prompt" |
| `chat-tokens` | chat template tokens such as `<\|im_start\|>`, `[INST]`, `<<SYS>>`, `<\|endoftext\|>` |

An agent pull request fails on a hit. A person's or Dependabot's warns. An HTML comment on its own
is never a hit, but text inside one is matched like any other. `phrases_exempt` in
`harness/config/integrity.yml` lists files whose content is skipped (exact paths, a person's edit
under the Integrity lock). It never exempts a path, a commit message, the title or the body.

**The report command.** `python -m harnesslib.integrity unicode-report --tree DIR [--format md]`
scans a whole folder as if every file were new and lists what would block, what would warn and what
was skipped as binary. It changes nothing. Run it over a product repo before making Integrity
verdict required, and fix or accept each blocking line.

**The stop record.** Before self-improvement sends anything to an AI, it screens the outside
content: the finding's text and evidence (tool output, advisory and changelog text), the issue, the
gate output and, for the code role, the failure output. A bidi or tag character, or any phrase above,
refuses the call with `injection_suspected`. The task stops with an `injection_suspected` stop
record, gets `harness-needs-human`, and a person takes over. Before the start (the issue roles), the
text roles are not asked again while that stop is in effect. Other
hidden characters are removed as before. The agent's own diff, the AI's plan and the AI-written
parts of the issue (the explanation, the plan section and the review concerns) are not outside
content; the pull request's Integrity verdict judges the diff.

**Break glass.** INT-UNICODE binds everyone and no label accepts it. If a legitimate change must
merge with a blocking character, the owner removes **Integrity verdict** from the required checks for
that merge and adds it back after. GH-BASELINE reports the ruleset drift nightly until then.

## C. The sentinel

(Written by PR C.)

## D. Settings and base tests

(Written by PR D.)

## E. Code owners and the agent identity

(Written by PR E.)

## F. The outbound limit for agent jobs

(Written by PR F.)
