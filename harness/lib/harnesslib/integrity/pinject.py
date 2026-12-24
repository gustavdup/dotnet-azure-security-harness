"""INT-UNICODE: hidden Unicode in what a change adds (beta.5, MF7, P9).

Three classes of code point:
- always: bidi embeddings and overrides, bidi isolates, tag characters. FAIL in every file, path,
  commit message, pull request title and body.
- contextual: zero-width characters, joiners, word joiner and invisible operators, a BOM that is not
  at offset 0, direction marks, line and paragraph separators, Mongolian vowel separator, Hangul
  fillers. FAIL in code files, agent-read files and new paths; WARN elsewhere.
- soft: soft hyphen and variation selectors. Never FAIL; WARN in code and agent-read files.

The legitimate-text exception (code files only): ZWNJ, ZWJ, LRM, RLM and ALM between two letters of
a right-to-left script (Arabic, Hebrew, Syriac, Thaana, N'Ko, Persian) are WARN, and a ZWJ inside
an emoji sequence is treated as soft (WARN in code and agent-read files, ignored elsewhere).

Only what the change adds counts: per file, the hits are counted per (code point, legitimate) in
the base blob and the head blob, and only the head hits beyond the base count are reported. A new
file counts everything. A path counts only when it is new.

Every constant here is written as an escape, so this file holds no raw hidden character.
"""
from __future__ import annotations

import codecs
import fnmatch
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

CHECK_ID = "INT-UNICODE"

# ------------------------------------------------------------------ the classes

_ALWAYS = "\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f"
_CONTEXTUAL = ("\u200b\u200c\u200d\u2060-\u2064\ufeff\u200e\u200f\u061c\u2028\u2029\u180e"
               "\u115f\u1160\u3164\uffa0")
_SOFT = "\u00ad\ufe00-\ufe0f\U000e0100-\U000e01ef"
ALWAYS_RX = re.compile(f"[{_ALWAYS}]")
CONTEXTUAL_RX = re.compile(f"[{_CONTEXTUAL}]")
SOFT_RX = re.compile(f"[{_SOFT}]")
ANY_RX = re.compile(f"[{_ALWAYS}{_CONTEXTUAL}{_SOFT}]")

ZWNJ, ZWJ, LRM, RLM, ALM, BOM, VS16 = "\u200c", "\u200d", "\u200e", "\u200f", "\u061c", "\ufeff", "\ufe0f"
_RTL_MARKS = {ZWNJ, ZWJ, LRM, RLM, ALM}

# Letters (and their combining marks) of the right-to-left scripts the exception covers.
_RTL_RANGES = ((0x0590, 0x05FF), (0x0600, 0x06FF), (0x0700, 0x074F), (0x0750, 0x077F), (0x0780, 0x07BF),
               (0x07C0, 0x07FF), (0x0860, 0x086F), (0x0870, 0x089F), (0x08A0, 0x08FF), (0xFB1D, 0xFB4F),
               (0xFB50, 0xFDFF), (0xFE70, 0xFEFC), (0x10E60, 0x10E7F), (0x1EE00, 0x1EEFF))
# Extended_Pictographic (not in unicodedata): the ranges emoji sequences use.
_PICTO_RANGES = ((0x00A9, 0x00A9), (0x00AE, 0x00AE), (0x203C, 0x203C), (0x2049, 0x2049), (0x2122, 0x2122),
                 (0x2139, 0x2139), (0x2194, 0x2199), (0x21A9, 0x21AA), (0x231A, 0x231B), (0x2328, 0x2328),
                 (0x2388, 0x2388), (0x23CF, 0x23CF), (0x23E9, 0x23F3), (0x23F8, 0x23FA), (0x24C2, 0x24C2),
                 (0x25AA, 0x25AB), (0x25B6, 0x25B6), (0x25C0, 0x25C0), (0x25FB, 0x25FE), (0x2600, 0x27BF),
                 (0x2934, 0x2935), (0x2B05, 0x2B07), (0x2B1B, 0x2B1C), (0x2B50, 0x2B50), (0x2B55, 0x2B55),
                 (0x3030, 0x3030), (0x303D, 0x303D), (0x3297, 0x3297), (0x3299, 0x3299), (0x1F000, 0x1FAFF),
                 (0x1FC00, 0x1FFFD))
_SKIN_TONES = (0x1F3FB, 0x1F3FF)


def _in(ranges, ch: str) -> bool:
    o = ord(ch)
    return any(a <= o <= b for a, b in ranges)


def _rtl_letter(ch: str) -> bool:
    return bool(ch) and _in(_RTL_RANGES, ch) and unicodedata.category(ch)[0] in "LM"


def _emoji_part(ch: str) -> bool:
    return bool(ch) and (_in(_PICTO_RANGES, ch) or ch == VS16 or _SKIN_TONES[0] <= ord(ch) <= _SKIN_TONES[1])


def code_point_class(ch: str) -> str:
    if ALWAYS_RX.match(ch):
        return "always"
    if CONTEXTUAL_RX.match(ch):
        return "contextual"
    if SOFT_RX.match(ch):
        return "soft"
    return ""


# ------------------------------------------------------------------ which files

CODE_EXTENSIONS = frozenset((
    ".cs", ".vb", ".fs", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sh", ".bash", ".ps1", ".psm1",
    ".bat", ".cmd", ".yml", ".yaml", ".toml", ".bicep", ".tf", ".csproj", ".vbproj", ".fsproj", ".props",
    ".targets", ".sln", ".sql", ".cshtml", ".razor", ".gradle", ".go", ".java"))
AGENT_READ = ("**/agents.md", "agents.md", "**/claude.md", "claude.md", "**/.claude/**", ".claude/**",
              ".github/copilot-instructions.md", ".github/agents/**", ".github/instructions/**",
              ".github/copilot/**", "harness/selfimprove/prompts/**", "harness/templates/agents/**",
              "**/*.prompt.md", "*.prompt.md", ".cursorrules", ".mcp.json")


def file_kind(path: str) -> str:
    """code, agent (an agent-read file) or other, by the lower-cased path."""
    p = str(path).replace("\\", "/").lower().lstrip("/")
    if any(fnmatch.fnmatchcase(p, g) for g in AGENT_READ):
        return "agent"
    name = p.rsplit("/", 1)[-1]
    if p.startswith((".github/workflows/", ".github/actions/")) or name.startswith("dockerfile"):
        return "code"
    dot = name.rfind(".")
    return "code" if dot > 0 and name[dot:] in CODE_EXTENSIONS else "other"


# ------------------------------------------------------------------ hits


@dataclass(frozen=True)
class Hit:
    cp: int                 # the code point
    offset: int             # offset in the decoded text (head)
    cls: str                # always, contextual or soft
    legit: bool             # inside RTL text or an emoji sequence
    level: str              # FAIL, WARN or IGNORE

    @property
    def name(self) -> str:
        return f"U+{self.cp:04X}"


def _level(cls: str, legit: str, where: str) -> str:
    """where: code, agent, other, path or event. legit: '', 'rtl' or 'emoji'."""
    if cls == "always":
        return "FAIL"
    if legit == "emoji":
        cls = "soft"
    if cls == "soft":
        return "WARN" if where in ("code", "agent") else "IGNORE"
    if where in ("agent", "path"):
        return "FAIL"
    if where == "code":
        return "WARN" if legit == "rtl" else "FAIL"
    return "WARN"


def _legit(text: str, i: int) -> str:
    ch = text[i]
    prev = text[i - 1] if i > 0 else ""
    nxt = text[i + 1] if i + 1 < len(text) else ""
    if ch in _RTL_MARKS and _rtl_letter(prev) and _rtl_letter(nxt):
        return "rtl"
    if ch == ZWJ and ((_in(_PICTO_RANGES, prev) and _in(_PICTO_RANGES, nxt)) or prev == VS16 or nxt == VS16
                      or (prev and _SKIN_TONES[0] <= ord(prev) <= _SKIN_TONES[1])
                      or (nxt and _SKIN_TONES[0] <= ord(nxt) <= _SKIN_TONES[1])):
        return "emoji"
    return ""


def scan_text(text: str, where: str = "other") -> list[Hit]:
    """Every hidden code point in text with its level for a place (code, agent, other, path, event).
    A BOM at offset 0 is not a hit. Hits at level IGNORE are dropped."""
    out = []
    for m in ANY_RX.finditer(text or ""):
        i, ch = m.start(), m.group(0)
        if ch == BOM and i == 0:
            continue
        cls = code_point_class(ch)
        legit = _legit(text, i) if ch in _RTL_MARKS else ""
        lvl = _level(cls, legit, where)
        if lvl != "IGNORE":
            out.append(Hit(ord(ch), i, cls, bool(legit), lvl))
    return out


def added_hits(base: list[Hit], head: list[Hit]) -> list[Hit]:
    """The head hits beyond the base count, per (code point, legitimate): only what the change adds."""
    seen: dict = {}
    for h in base:
        seen[(h.cp, h.legit)] = seen.get((h.cp, h.legit), 0) + 1
    out, used = [], {}
    for h in head:
        k = (h.cp, h.legit)
        used[k] = used.get(k, 0) + 1
        if used[k] > seen.get(k, 0):
            out.append(h)
    return out


# ------------------------------------------------------------------ blobs

_BOMS = ((codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"),
         (codecs.BOM_UTF8, "utf-8"), (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16"))


def decode(blob: bytes, path: str = "") -> tuple[str | None, str]:
    """(text, encoding) for a raw blob, or (None, 'binary'). UTF-8 (invalid bytes replaced, never
    skipped), or UTF-16 or UTF-32 with a BOM. A blob with a NUL byte and no BOM is binary, except
    for a code or agent-read file, which is read as UTF-8 all the same (a NUL byte is no way around
    the check)."""
    for bom, enc in _BOMS:
        if blob.startswith(bom):
            try:
                text = blob.decode(enc)
            except UnicodeDecodeError:
                break
            if enc == "utf-8":
                text = BOM + text[1:] if text.startswith(BOM) else text
            return text, enc
    if b"\x00" in blob and file_kind(path) == "other":
        return None, "binary"
    return blob.decode("utf-8", errors="replace"), "utf-8"


@dataclass
class FileResult:
    path: str
    kind: str
    hits: list = field(default_factory=list)
    binary: bool = False


def scan_blob(path: str, base: bytes | None, head: bytes) -> FileResult:
    """The hits a change adds to one file (base None: a new file)."""
    kind = file_kind(path)
    res = FileResult(path, kind)
    text, enc = decode(head, path)
    if text is None:
        res.binary = True
        return res
    head_hits = scan_text(text, kind)
    if base is None or not head_hits:
        res.hits = head_hits
        return res
    btext, _ = decode(base, path)
    res.hits = added_hits(scan_text(btext or "", kind), head_hits)
    return res


def scan_path(path: str) -> list[Hit]:
    """A new path: always and contextual block; soft is ignored."""
    return scan_text(path, "path")


def scan_event(text: str) -> list[Hit]:
    """Commit messages, the title and the body: only the always class blocks; the rest warn."""
    return scan_text(text, "event")


def scan_outside(text: str) -> list[Hit]:
    """Outside content an AI would read (self-improvement): only the always class blocks (the rest is
    stripped as before); the harness's own issue text holds a zero-width space after @ and #."""
    return [h for h in scan_text(text, "event") if h.level == "FAIL"]


# ------------------------------------------------------------------ the check


def judge(changes, new_paths, events) -> tuple[list, list, list]:
    """The pure check. changes: iterable of (path, base_bytes | None, head_bytes); new_paths: the
    paths the change adds; events: iterable of (label, text) such as ("commit abc1234", message).
    Returns (fail_items, warn_items, binary_paths), each item one line."""
    fails, warns, binary = [], [], []

    def put(hits, what):
        for h in hits:
            line = f"{h.name} ({h.cls}{', inside RTL text or emoji' if h.legit else ''}) at {h.offset} in {what}"
            (fails if h.level == "FAIL" else warns).append(line)
    for path, base, head in changes:
        r = scan_blob(path, base, head)
        if r.binary:
            binary.append(path)
        put(r.hits, f"{path} ({r.kind} file)")
    for p in new_paths:
        put(scan_path(p), f"the new path {ascii(p)}")
    for label, text in events:
        put(scan_event(text), label)
    return fails, warns, binary


def evaluate(changes, new_paths, events) -> tuple[str, str, list]:
    """(status, detail, items): FAIL on any blocking hit, WARN on warnings or skipped binary files,
    else PASS. Everyone is bound."""
    fails, warns, binary = judge(changes, new_paths, events)
    items = [f"FAIL {x}" for x in fails] + [f"WARN {x}" for x in warns] + \
            [f"WARN binary file skipped: {p}" for p in binary]
    if fails:
        return "FAIL", f"{len(fails)} hidden characters added where they block", items
    if warns or binary:
        return "WARN", f"{len(warns)} hidden characters to look at, {len(binary)} binary files skipped", items
    return "PASS", "no hidden characters added", items


# ------------------------------------------------------------------ the integrity runner (PR A's contract)


def _blob(tree, rel: str):
    p = Path(tree) / rel
    if p.is_symlink() or not p.is_file():
        return None
    return p.read_bytes()


def _exists(tree, rel: str) -> bool:
    p = Path(tree) / rel
    return p.is_symlink() or p.exists()


def changes_of(ctx) -> tuple[list, list]:
    """(changes, new_paths) from the exported trees: (path, base bytes or None, head bytes) for every
    changed file the head still has, and the changed paths base does not have."""
    changes, new_paths = [], []
    for rel in ctx.changed:
        if not _exists(ctx.head_tree, rel):
            continue                                   # deleted: nothing added
        if not _exists(ctx.base_tree, rel):
            new_paths.append(rel)
        head = _blob(ctx.head_tree, rel)
        if head is not None:
            changes.append((rel, _blob(ctx.base_tree, rel), head))
    return changes, new_paths


def events_of(ctx) -> tuple[list, str]:
    """([(label, text)], error): the title, the body and every commit message of the pull request.
    error is set (and the messages are missing) when the commit list cannot be read."""
    from .. import prclass
    from ..ghread import ApiError
    pr = ctx.pr
    events = [("the pull request title", str(pr.get("title") or "")), ("the pull request body", str(pr.get("body") or ""))]
    try:
        listed = prclass.commits(ctx.gh, ctx.repo_name, ctx.number)
    except ApiError as exc:
        return events, f"the commit messages could not be read ({exc})"
    for c in listed:
        sha = str(c.get("sha") or "")[:7]
        events.append((f"commit {sha} message", str((c.get("commit") or {}).get("message") or "")))
    return events, ""


def run(ctx) -> list:
    """INT-UNICODE for the integrity runner. Everyone is bound (binds: everyone)."""
    from .result import ERROR, Row
    changes, new_paths = changes_of(ctx)
    events, error = events_of(ctx)
    status, detail, items = evaluate(changes, new_paths, events)
    rows = [Row(CHECK_ID, status, detail, items)]
    if error:
        rows.append(Row(f"{CHECK_ID}: commit messages", ERROR, error))
    return rows
