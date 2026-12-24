# Security harness: integrity checks (4.0.0-beta.5)

The integrity checks are a second group of checks that run after the gate. They ask one question:
did this pull request make the harness, or the repo's protection, weaker? They run from the base
branch's code, never from the pull request's, and they report a second required check,
**Integrity verdict**.

Each part has its own section below. Each section is written by the pull request that built it.

## A. Wiring, the Integrity lock and the agent rule

(Written by PR A.)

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

**The report command.** `python -m harnesslib integrity unicode-report --tree DIR [--format md]`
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
