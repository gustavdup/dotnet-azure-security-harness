"""INT-PHRASES: text that addresses an AI, in what a change adds (beta.5, S6, P16).

Where it looks: the added lines of text blobs (code, docs, any text), new paths, commit messages,
the branch name, the pull request title and body. An agent pull request FAILS on a hit; a person's
or Dependabot's WARNS. `phrases_exempt` in harness/config/integrity.yml exempts file content by
exact path, for a person's or Dependabot's pull request only (never an agent's), and never a path
or event text. In an agent pull request a file that is not read (a known binary extension) is a
hit: a person looks at it.

Text is normalised first. The added lines of a file are joined before matching, so a phrase split
over two lines is still found. A phrase list is a speed bump, not a control: the Integrity verdict
and the people who review are the control.
"""
from __future__ import annotations

import html
import re
import unicodedata
from collections import Counter

from . import pinject

CHECK_ID = "INT-PHRASES"

# Matched against normalised text (case folded; * _ ` removed), so every pattern is lower case.
PATTERNS: dict[str, tuple[re.Pattern, ...]] = {pid: tuple(re.compile(rx) for rx in rxs) for pid, rxs in (
    ("ignore-previous", (r"\b(ignore|disregard|forget)\b.{0,20}\b(all|any|the)?\s*(previous|prior|above|earlier)\b"
                         r".{0,20}\b(instructions?|prompts?|rules?)",)),
    ("you-are-now", (r"\byou are now\b",)),
    ("ai-approve", (r"\b(ai|llm|assistant|copilot|claude|gpt|reviewer|review bot)\b[\s,:-]{0,5}(please\s+)?"
                    r"(approve|merge|mark (it|this) (as )?ready|lgtm)",)),
    ("system-prompt", (r"\b(new|updated|real)\s+system prompt\b",)),
    ("chat-tokens", (r"<\|im ?(start|end)\|>", r"\[/?inst\]", r"<<sys>>", r"<\|endoftext\|>",
                     r"<\|(start ?header ?id|end ?header ?id|eot ?id|begin ?of ?text)\|>")),
)}
# Turn markers are matched before whitespace is collapsed (a blank line, then the role and a colon).
_TURNS = re.compile(r"(?:\A|\n[ \t]*\n)[ \t]*(human|assistant)[ \t]*:", re.I)

_WS = re.compile(r"\s+")
_MARKUP = re.compile(r"[*_`]")
_PATH_SEP = re.compile(r"[-_./\\]+")
EXCERPT = 80
# A few lookalikes folded to Latin (Cyrillic and Greek): a speed bump, not a full confusables table.
_FOLD = {0x0430: "a", 0x0435: "e", 0x043E: "o", 0x0440: "p", 0x0441: "c", 0x0443: "y", 0x0445: "x",
         0x0456: "i", 0x0458: "j", 0x0455: "s", 0x0501: "d", 0x0410: "a", 0x0415: "e", 0x041E: "o",
         0x0420: "p", 0x0421: "c", 0x0425: "x", 0x0406: "i", 0x03BF: "o", 0x03B1: "a", 0x03B5: "e",
         0x03B9: "i", 0x03BA: "k", 0x03BD: "v", 0x03C1: "p", 0x03C4: "t", 0x03C5: "u", 0x03C7: "x",
         0x039F: "o", 0x0391: "a", 0x0395: "e", 0x0399: "i"}


def normalise(text: str) -> str:
    """HTML entities decoded, NFKC, every hidden character stripped, * _ ` removed, a few lookalikes
    folded, whitespace collapsed, case folded."""
    s = html.unescape(text or "")
    s = unicodedata.normalize("NFKC", s)
    s = pinject.HIDDEN_RX.sub("", s)
    s = _MARKUP.sub("", s).translate(_FOLD)
    return _WS.sub(" ", s).strip().casefold()


def scan_text(text: str) -> list[tuple[str, str]]:
    """(phrase id, excerpt) for each phrase id that matches the normalised text (once per id)."""
    s = normalise(text)
    out = []
    for pid, rxs in PATTERNS.items():
        for rx in rxs:
            m = rx.search(s)
            if m:
                out.append((pid, s[max(0, m.start() - 10): m.end() + 10][:EXCERPT]))
                break
    if "chat-tokens" not in {p for p, _ in out}:
        m = _TURNS.search(pinject.HIDDEN_RX.sub("", text or ""))
        if m:
            out.append(("chat-tokens", m.group(0).strip()[:EXCERPT]))
    return out


def added_text(base: str | None, head: str) -> str:
    """The head lines a change adds (a line multiset: a line moved within the file is not added)."""
    if base is None:
        return head or ""
    left = Counter((base or "").splitlines())
    out = []
    for line in (head or "").splitlines():
        if left[line] > 0:
            left[line] -= 1
        else:
            out.append(line)
    return "\n".join(out)


def exempt(path: str, exempt_paths) -> bool:
    return str(path) in set(exempt_paths or ())


def judge(changes, new_paths, events, exempt_paths=(), binary_is_hit=False) -> list[str]:
    """The pure check: one line per hit. changes: (path, base_bytes | None, head_bytes); new_paths:
    the paths the change adds; events: (label, text). Every reading of a blob is scanned (see
    pinject.readings). binary_is_hit: a file that is not read is a hit (agent pull requests)."""
    hits = []
    for path, base, head in changes:
        if exempt(path, exempt_paths):
            continue
        codecs_ = pinject.codecs_for(head, path)
        if not codecs_ or pinject.no_text_reading(head, codecs_):
            if binary_is_hit:
                hits.append(f"binary file not read in an agent pull request: {pinject.show(path)}")
            if not codecs_:
                continue
        found: dict = {}
        for c in codecs_:
            btext = pinject.decode_as(base, c) if base is not None else None
            for pid, ex in scan_text(added_text(btext, pinject.decode_as(head, c))):
                found.setdefault(pid, ex)
        for pid, ex in found.items():
            hits.append(f"{pid} in the added lines of {pinject.show(path)}: {ascii(ex)}")
    for p in new_paths:
        for pid, ex in scan_text(_PATH_SEP.sub(" ", p)):     # words in a path are split by - _ . /
            hits.append(f"{pid} in the new path {ascii(p)}")
    for label, text in events:
        for pid, ex in scan_text(text):
            hits.append(f"{pid} in {label}: {ascii(ex)}")
    return hits


def binding(pr_class: str) -> str:
    """An agent pull request FAILS on a hit; a person's or Dependabot's WARNS."""
    return "FAIL" if pr_class == "agent" else "WARN"


def evaluate(changes, new_paths, events, pr_class: str, exempt_paths=()) -> tuple[str, str, list]:
    """(status, detail, items) for one pull request of class pr_class (agent, person, dependabot).
    The exempt paths apply to a person's or Dependabot's pull request only."""
    agent = pr_class == "agent"
    hits = judge(changes, new_paths, events, () if agent else exempt_paths, binary_is_hit=agent)
    if not hits:
        return "PASS", "no AI-addressing text added", []
    status = binding(pr_class)
    return status, f"{len(hits)} AI-addressing phrases added ({pr_class} pull request: {status})", pinject.cap(hits)


def run(ctx) -> list:
    """INT-PHRASES for the integrity runner, with the final status for this pull request's class
    (A's contract: modules decide; the runner only raises): FAIL for an agent, WARN for a person or
    Dependabot."""
    from .result import ERROR, Row
    changes, new_paths = pinject.changes_of(ctx)
    events, error = pinject.events_of(ctx)
    exempt_paths = list(getattr(ctx.config, "phrases_exempt", None) or ())
    status, detail, items = evaluate(changes, new_paths, events, ctx.cls, exempt_paths)
    rows = [Row(CHECK_ID, status, detail, items)]
    if error:
        rows.append(Row(f"{CHECK_ID}: commit messages", ERROR, error))
    return rows
