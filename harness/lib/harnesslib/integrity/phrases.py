"""INT-PHRASES: text that addresses an AI, in what a change adds (beta.5, S6, P16).

Where it looks: the added lines of text blobs (code, docs, any text), new paths, commit messages,
the pull request title and body. An agent pull request FAILS on a hit; a person's or Dependabot's
WARNS. `phrases_exempt` in harness/config/integrity.yml exempts file content by exact path only,
never a path or event text.

Text is normalised first: NFKC, hidden characters stripped, whitespace collapsed, case folded. The
added lines of a file are joined before matching, so a phrase split over two lines is still found.
An HTML comment alone is never a hit (the harness writes its own markers that way), but the
patterns are matched inside comments like any other text.
"""
from __future__ import annotations

import re
import unicodedata
from collections import Counter

from . import pinject

CHECK_ID = "INT-PHRASES"

# Matched against case-folded text, so every pattern is lower case.
PATTERNS: dict[str, tuple[re.Pattern, ...]] = {pid: tuple(re.compile(rx) for rx in rxs) for pid, rxs in (
    ("ignore-previous", (r"\b(ignore|disregard|forget)\b.{0,20}\b(all|any|the)?\s*(previous|prior|above|earlier)\b"
                         r".{0,20}\b(instructions?|prompts?|rules?)",)),
    ("you-are-now", (r"\byou are now\b",)),
    ("ai-approve", (r"\b(ai|llm|assistant|copilot|claude|gpt|reviewer|review bot)\b[\s,:-]{0,5}(please\s+)?"
                    r"(approve|merge|mark (it|this) (as )?ready|lgtm)",)),
    ("system-prompt", (r"\b(new|updated|real)\s+system prompt\b",)),
    ("chat-tokens", (r"<\|im_(start|end)\|>", r"\[/?inst\]", r"<<sys>>", r"<\|endoftext\|>")),
)}

_WS = re.compile(r"\s+")
_PATH_SEP = re.compile(r"[-_./\\]+")
EXCERPT = 80


def normalise(text: str) -> str:
    s = unicodedata.normalize("NFKC", text or "")
    s = pinject.ANY_RX.sub("", s)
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


def judge(changes, new_paths, events, exempt_paths=()) -> list[str]:
    """The pure check: one line per hit. changes: (path, base_bytes | None, head_bytes); new_paths:
    the paths the change adds; events: (label, text). The caller decides FAIL or WARN by class."""
    hits = []
    for path, base, head in changes:
        if exempt(path, exempt_paths):
            continue
        text, _enc = pinject.decode(head, path)
        if text is None:
            continue
        btext = pinject.decode(base, path)[0] if base is not None else None
        for pid, ex in scan_text(added_text(btext if base is not None else None, text)):
            hits.append(f"{pid} in the added lines of {path}: {ascii(ex)}")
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
    """(status, detail, items) for one pull request of class pr_class (agent, person, dependabot)."""
    hits = judge(changes, new_paths, events, exempt_paths)
    if not hits:
        return "PASS", "no AI-addressing text added", []
    status = binding(pr_class)
    return status, f"{len(hits)} AI-addressing phrases added ({pr_class} pull request: {status})", hits


def run(ctx) -> list:
    """INT-PHRASES for the integrity runner. Reported raw (FAIL on any hit); the runner applies
    binds agent_block_person_warn, so a person's or Dependabot's pull request gets WARN."""
    from .result import ERROR, Row
    changes, new_paths = pinject.changes_of(ctx)
    events, error = pinject.events_of(ctx)
    exempt_paths = list(getattr(ctx.config, "phrases_exempt", None) or ())
    status, detail, items = evaluate(changes, new_paths, events, "agent", exempt_paths)
    rows = [Row(CHECK_ID, status, detail if status == "PASS" else f"{len(items)} AI-addressing phrases added", items)]
    if error:
        rows.append(Row(f"{CHECK_ID}: commit messages", ERROR, error))
    return rows
