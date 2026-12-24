"""INT-UNICODE: hidden Unicode in what a change adds (beta.5, MF7, P9).

Default deny: every invisible or format code point counts, not a hand list. The set is Unicode's
Default_Ignorable_Code_Point, every format character (category Cf), and the line and paragraph
separators. A test checks the set against the running Python's Unicode data.

Three classes:
- always: bidi embeddings, overrides and isolates, tag characters, and a run of two or more
  variation selectors. FAIL in every file, path, commit message, branch name, title and body.
- soft: the soft hyphen, an emoji ZWJ in a code file or event text, and one variation selector right
  after a base that takes one (an emoji or a keycap for U+FE0E/U+FE0F, a CJK ideograph for U+E0100
  on). Never FAIL; WARN in code and
  agent-read files, ignored elsewhere.
- contextual: everything else in the set. FAIL in code files, agent-read files and new paths; WARN
  elsewhere.

The legitimate-text exception holds in code files only: ZWNJ, ZWJ, LRM, RLM and ALM between two
letters of a right-to-left script are WARN, and a ZWJ inside an emoji sequence counts as soft.

Only what the change adds counts: the head lines that the base does not have (a line multiset), so
a character moved within a file is a new line and counts. A new file counts everything. A path
counts only when it is new.

Code, agent-read and plain-text files are read whatever their bytes: as UTF-8 (invalid bytes
replaced), in the codec a BOM names, and as UTF-16 when the NUL bytes fall on alternate positions
and that reading is text; the worst reading counts. A file with a known binary extension is skipped,
and a file of any other kind is sniffed: binary when it holds a NUL (and is not UTF-16 text) or its
UTF-8 reading is not text. A skipped file gives a WARN line. This file holds no raw hidden character.
"""
from __future__ import annotations

import codecs
import fnmatch
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

CHECK_ID = "INT-UNICODE"
MAX_ITEMS = 200                 # item lines per row; the rest are counted

# ------------------------------------------------------------------ the set and the classes

# Default_Ignorable_Code_Point (DerivedCoreProperties) plus every Cf, plus U+2028 and U+2029.
HIDDEN_RANGES = (
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x0600, 0x0605), (0x061C, 0x061C), (0x06DD, 0x06DD),
    (0x070F, 0x070F), (0x0890, 0x0891), (0x08E2, 0x08E2), (0x115F, 0x1160), (0x17B4, 0x17B5),
    (0x180B, 0x180F), (0x200B, 0x200F), (0x2028, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164),
    (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFFB), (0x110BD, 0x110BD),
    (0x110CD, 0x110CD), (0x13430, 0x1343F), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF))
ALWAYS_RANGES = ((0x202A, 0x202E), (0x2066, 0x2069), (0xE0000, 0xE007F))
VS_RANGES = ((0xFE00, 0xFE0F), (0xE0100, 0xE01EF))
SOFT_RANGES = ((0x00AD, 0x00AD),) + VS_RANGES         # soft only when legitimate (VS) or always (SHY)


def _class_of(ranges) -> str:
    return "".join(f"\\U{a:08X}-\\U{b:08X}" if a != b else f"\\U{a:08X}" for a, b in ranges)


ANY_RX = HIDDEN_RX = re.compile(f"[{_class_of(HIDDEN_RANGES)}]")
ALWAYS_RX = re.compile(f"[{_class_of(ALWAYS_RANGES)}]")
SOFT_RX = re.compile(f"[{_class_of(SOFT_RANGES)}]")
VS_RX = re.compile(f"[{_class_of(VS_RANGES)}]")
CONTEXTUAL_RX = re.compile(f"(?![{_class_of(ALWAYS_RANGES + SOFT_RANGES)}])[{_class_of(HIDDEN_RANGES)}]")

ZWNJ, ZWJ, LRM, RLM, ALM, BOM = (chr(c) for c in (0x200C, 0x200D, 0x200E, 0x200F, 0x061C, 0xFEFF))
VS15, VS16 = chr(0xFE0E), chr(0xFE0F)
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
_SKIN_TONES = ((0x1F3FB, 0x1F3FF),)
_CJK_RANGES = ((0x3400, 0x4DBF), (0x4E00, 0x9FFF), (0xF900, 0xFAFF), (0x20000, 0x3134F))
_KEYCAP_BASES = set("0123456789#*")


def _in(ranges, ch: str) -> bool:
    if not ch:
        return False
    o = ord(ch)
    return any(a <= o <= b for a, b in ranges)


def _rtl_letter(ch: str) -> bool:
    return _in(_RTL_RANGES, ch) and unicodedata.category(ch)[0] in "LM"


def _picto(ch: str) -> bool:
    return _in(_PICTO_RANGES, ch)


def code_point_class(ch: str) -> str:
    """The class of a code point on its own (a variation selector alone is contextual)."""
    if ALWAYS_RX.match(ch):
        return "always"
    if ch == chr(0x00AD):
        return "soft"
    if HIDDEN_RX.match(ch):
        return "contextual"
    return ""


def classify(text: str, i: int) -> tuple[str, str]:
    """(class, legit) of the hidden code point at text[i]; legit is '', 'rtl', 'emoji' or 'vs'."""
    ch = text[i]
    prev = text[i - 1] if i > 0 else ""
    nxt = text[i + 1] if i + 1 < len(text) else ""
    if VS_RX.match(ch):
        if (prev and VS_RX.match(prev)) or (nxt and VS_RX.match(nxt)):
            return "always", ""                                   # a run: a byte channel
        o = ord(ch)
        if ch in (VS15, VS16) and (_picto(prev) or prev in _KEYCAP_BASES and prev != ""):
            return "soft", "vs"
        if o >= 0xE0100 and _in(_CJK_RANGES, prev):
            return "soft", "vs"
        return "contextual", ""
    cls = code_point_class(ch)
    if ch in _RTL_MARKS and _rtl_letter(prev) and _rtl_letter(nxt):
        return cls, "rtl"
    if ch == ZWJ:
        prev_ok = _picto(prev) or _in(_SKIN_TONES, prev) or (prev == VS16 and i >= 2 and _picto(text[i - 2]))
        if prev_ok and _picto(nxt):
            return cls, "emoji"
    return cls, ""


# ------------------------------------------------------------------ which files

CODE_EXTENSIONS = frozenset((
    ".cs", ".csx", ".vb", ".fs", ".fsx", ".py", ".js", ".mjs", ".cjs", ".mts", ".cts", ".ts", ".tsx", ".jsx",
    ".sh", ".bash", ".ps1", ".psm1", ".psd1", ".ps1xml", ".bat", ".cmd", ".yml", ".yaml", ".toml", ".bicep",
    ".bicepparam", ".tf", ".tfvars", ".csproj", ".vbproj", ".fsproj", ".props", ".targets", ".sln", ".sql",
    ".cshtml", ".razor", ".gradle", ".go", ".java", ".config"))
AGENT_READ = ("**/agents.md", "agents.md", "**/claude.md", "claude.md", "**/claude.local.md", "claude.local.md",
              "**/gemini.md", "gemini.md", "**/.claude/**", ".claude/**", ".github/copilot-instructions.md",
              ".github/agents/**", ".github/instructions/**", ".github/copilot/**", ".github/prompts/**",
              ".github/chatmodes/**", "harness/selfimprove/prompts/**", "harness/templates/agents/**",
              "**/*.prompt.md", "*.prompt.md", ".cursorrules", ".cursor/rules/**", ".cursor/mcp.json",
              ".windsurfrules", ".vscode/mcp.json", ".mcp.json")
BINARY_EXTENSIONS = frozenset((
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tif", ".tiff", ".pdf", ".zip", ".gz", ".tgz",
    ".bz2", ".xz", ".7z", ".jar", ".dll", ".exe", ".so", ".dylib", ".pdb", ".nupkg", ".snk", ".pfx", ".p12",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".wav", ".ogg", ".webm", ".mov", ".avi",
    ".class", ".bin", ".pyc", ".pyo", ".db", ".sqlite", ".xlsx", ".docx", ".pptx", ".resources", ".mo", ".psd"))


def _ext(path: str) -> str:
    name = str(path).replace("\\", "/").lower().rsplit("/", 1)[-1]
    dot = name.rfind(".")
    return name[dot:] if dot > 0 else ""


def file_kind(path: str) -> str:
    """code, agent (an agent-read file) or other, by the lower-cased path."""
    p = str(path).replace("\\", "/").lower().lstrip("/")
    if any(fnmatch.fnmatchcase(p, g) for g in AGENT_READ):
        return "agent"
    name = p.rsplit("/", 1)[-1]
    if p.startswith((".github/workflows/", ".github/actions/")) or name.startswith("dockerfile"):
        return "code"
    return "code" if _ext(p) in CODE_EXTENSIONS else "other"


TEXT_EXTENSIONS = frozenset((
    ".md", ".markdown", ".txt", ".rst", ".adoc", ".json", ".jsonc", ".xml", ".resx", ".xaml", ".html", ".htm",
    ".css", ".scss", ".less", ".csv", ".tsv", ".svg", ".ini", ".cfg", ".conf", ".env", ".properties", ".editorconfig",
    ".gitattributes", ".gitignore", ".lock", ".log", ".http", ".graphql", ".proto", ".tpl", ".j2", ".liquid"))


def is_binary_path(path: str) -> bool:
    return _ext(path) in BINARY_EXTENSIONS and file_kind(path) == "other"


def always_text(path: str) -> bool:
    """Code, agent-read and plain-text files are scanned in every reading, whatever their bytes."""
    return file_kind(path) != "other" or _ext(path) in TEXT_EXTENSIONS or "." not in str(path).rsplit("/", 1)[-1][1:] \
        and str(path).rsplit("/", 1)[-1].lower() in ("readme", "license", "notice", "codeowners", "makefile")


# ------------------------------------------------------------------ hits


@dataclass(frozen=True)
class Hit:
    cp: int                 # the code point
    offset: int             # offset in the decoded text (head)
    cls: str                # always, contextual or soft
    legit: bool             # inside RTL text, an emoji sequence, or one variation selector after its base
    level: str              # FAIL, WARN or IGNORE

    @property
    def name(self) -> str:
        return f"U+{self.cp:04X}"


def _level(cls: str, legit: str, where: str) -> str:
    """where: code, agent, other, path or event. legit: '', 'rtl', 'emoji' or 'vs'."""
    if cls == "always":
        return "FAIL"
    if legit == "emoji" and where in ("code", "event"):      # files: code only (spec); text a person reads: event
        cls = "soft"
    if cls == "soft":
        return "WARN" if where in ("code", "agent") else "IGNORE"
    if where in ("agent", "path"):
        return "FAIL"
    if where == "code":
        return "WARN" if legit == "rtl" else "FAIL"
    return "WARN"


def scan_text(text: str, where: str = "other", start: int = 0) -> list[Hit]:
    """Every hidden code point in text with its level for a place (code, agent, other, path, event).
    A BOM at offset 0 of the whole text is not a hit. Hits at level IGNORE are dropped. start: the
    offset of text in the whole decoded blob (for a line)."""
    out = []
    text = text or ""
    for m in HIDDEN_RX.finditer(text):
        i, ch = m.start(), m.group(0)
        if ch == BOM and i + start == 0:
            continue
        cls, legit = classify(text, i)
        lvl = _level(cls, legit, where)
        if lvl != "IGNORE":
            out.append(Hit(ord(ch), i + start, cls, bool(legit), lvl))
    return out


def added_hits(base: list[Hit], head: list[Hit]) -> list[Hit]:
    """The head hits beyond the base count, per (code point, legitimate). Kept for callers that
    compare hit lists; scan_blob compares lines."""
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


def added_line_hits(base_text: str | None, text: str, where: str) -> list[Hit]:
    """The hits on the head lines the base does not have (a line multiset); all of them for a new
    file."""
    if base_text is None:
        return scan_text(text, where)
    left: dict = {}
    for line in base_text.split("\n"):
        left[line] = left.get(line, 0) + 1
    out, pos = [], 0
    for line in text.split("\n"):
        if left.get(line, 0) > 0:
            left[line] -= 1
        elif HIDDEN_RX.search(line):
            out += scan_text(line, where, pos)
        pos += len(line) + 1
    return out


# ------------------------------------------------------------------ blobs

_BOMS = ((codecs.BOM_UTF32_LE, "utf-32-le"), (codecs.BOM_UTF32_BE, "utf-32-be"),
         (codecs.BOM_UTF8, "utf-8"), (codecs.BOM_UTF16_LE, "utf-16-le"), (codecs.BOM_UTF16_BE, "utf-16-be"))


def _strip_bom(blob: bytes, codec: str) -> bytes:
    for bom, c in _BOMS:
        if c == codec and blob.startswith(bom):
            return blob[len(bom):]
    return blob


def decode_as(blob: bytes, codec: str) -> str:
    """blob in one codec, any BOM of that codec dropped, invalid bytes replaced (never skipped)."""
    return _strip_bom(blob, codec).decode(codec, errors="replace")


def codecs_for(blob: bytes, path: str = "") -> list[str]:
    """The readings of a blob: the codec its BOM names, UTF-8 always, and UTF-16 or UTF-32 when its
    NUL bytes say so. [] (binary) for a known binary extension or a sniffed binary of an unknown
    kind; see no_text_reading for a text kind that reads as no text."""
    if is_binary_path(path):
        return []
    out = []
    if not always_text(path) and not any(blob.startswith(b) for b, _c in _BOMS):
        # an unknown kind: sniffed. A NUL that is not UTF-16 text, or a UTF-8 reading that is not
        # text, is binary (skipped with a WARN line; INT-PHRASES counts it as a hit for an agent).
        utf16 = _utf16_codecs(blob)
        if utf16:
            return utf16
        if b"\x00" in blob or not _text_like(blob.decode("utf-8", errors="replace")):
            return []
        return ["utf-8"]
    for bom, codec in _BOMS:
        if blob.startswith(bom):
            out.append(codec)
            break
    if "utf-8" not in out:
        out.append("utf-8")
    if not any(c.startswith("utf-16") for c in out):
        out += _utf16_codecs(blob)
    if not any(c.startswith("utf-32") for c in out):
        out += _utf32_codecs(blob)
    return out


def no_text_reading(blob: bytes, codecs_: list) -> bool:
    """True when a non-empty blob has readings but none of them is text. Such a file is still
    scanned in every reading (padding must not hide a character), and it also counts as a binary
    file: a WARN line, and a hit in INT-PHRASES for an agent's pull request."""
    return bool(blob) and bool(codecs_) and not any(_text_like(decode_as(blob, c)) for c in codecs_)


def _utf32_codecs(blob: bytes) -> list[str]:
    """utf-32-le and/or utf-32-be without a BOM: NUL bytes on three of every four positions and a
    reading that is text."""
    out = []
    if len(blob) < 4 or b"\x00\x00" not in blob:
        return out
    quarter = max(1, len(blob) // 4)
    for codec, lanes in (("utf-32-le", (2, 3)), ("utf-32-be", (0, 1))):
        zeros = sum(blob[k::4].count(0) for k in lanes)
        if zeros * 10 >= quarter * 2 * 8 and _text_like(blob[: len(blob) // 4 * 4].decode(codec, errors="replace")):
            out.append(codec)
    return out


def _utf16_codecs(blob: bytes) -> list[str]:
    """utf-16-le and/or utf-16-be when the NUL bytes fall on alternate positions and the reading is
    text (a UTF-32 BOM is no reason to skip this: FF FE 00 00 also starts UTF-16-LE text)."""
    out = []
    if b"\x00" not in blob:
        return out
    half = max(1, len(blob) // 2)
    for codec, zeros in (("utf-16-le", blob[1::2].count(0)), ("utf-16-be", blob[0::2].count(0))):
        if zeros * 10 >= half * 3 and _text_like(_strip_bom(blob, codec).decode(codec, errors="replace")):
            out.append(codec)
    return out


def _text_like(text: str) -> bool:
    """A reading that is text: at most 5 in 100 characters (of the first 64k) are controls,
    unassigned, private use, surrogates or replacement characters (a binary is mostly those)."""
    text = (text or "")[:65536]                     # a sample is enough to tell
    if not text:
        return False
    bad = sum(1 for c in text if (c == chr(0xFFFD) or unicodedata.category(c) in ("Cn", "Co", "Cs")
                                  or (unicodedata.category(c) == "Cc" and c not in "\t\n\r")))
    return bad <= max(1, len(text) // 20)


def readings(blob: bytes, path: str = "") -> list[tuple[str, str]]:
    return [(c, decode_as(blob, c)) for c in codecs_for(blob, path)]


def decode(blob: bytes, path: str = "") -> tuple[str | None, str]:
    """(text, codec) of the first reading, or (None, 'binary') for a known binary extension."""
    r = readings(blob, path)
    return r[0][1] if r else None, r[0][0] if r else "binary"


@dataclass
class FileResult:
    path: str
    kind: str
    hits: list = field(default_factory=list)
    binary: bool = False


def _worst(lists: list) -> list:
    return max(lists, key=lambda h: (sum(x.level == "FAIL" for x in h), len(h))) if lists else []


def scan_blob(path: str, base: bytes | None, head: bytes) -> FileResult:
    """The hits a change adds to one file (base None: a new file), in its worst reading."""
    kind = file_kind(path)
    res = FileResult(path, kind)
    codecs_ = codecs_for(head, path)
    if not codecs_:
        res.binary = True
        return res
    res.hits = _worst([added_line_hits(decode_as(base, c) if base is not None else None, decode_as(head, c), kind)
                       for c in codecs_])
    res.binary = no_text_reading(head, codecs_)
    return res


def scan_path(path: str) -> list[Hit]:
    """A new path: always and contextual block; soft is ignored."""
    return scan_text(path, "path")


def scan_event(text: str) -> list[Hit]:
    """Commit messages, the branch name, the title and the body: only the always class blocks."""
    return scan_text(text, "event")


def scan_outside(text: str) -> list[Hit]:
    """Outside content an AI would read (self-improvement): only the always class blocks (the rest is
    stripped, see selfimprove.sanitize); the harness's own issue text holds a zero-width space after
    @ and #."""
    return [h for h in scan_text(text, "event") if h.level == "FAIL"]


# ------------------------------------------------------------------ the check


def judge(changes, new_paths, events) -> tuple[list, list, list]:
    """The pure check. changes: iterable of (path, base_bytes | None, head_bytes); new_paths: the
    paths the change adds; events: iterable of (label, text) such as ("commit abc1234", message).
    Returns (fail_items, warn_items, binary_paths), each item one line."""
    fails, warns, binary = [], [], []

    def put(hits, what):
        for h in hits:
            line = f"{h.name} ({h.cls}{', legitimate text' if h.legit else ''}) at {h.offset} in {what}"
            (fails if h.level == "FAIL" else warns).append(line)
    for path, base, head in changes:
        r = scan_blob(path, base, head)
        if r.binary:
            binary.append(path)
        put(r.hits, f"{show(path)} ({r.kind} file)")
    for p in new_paths:
        put(scan_path(p), f"the new path {ascii(p)}")
    for label, text in events:
        put(scan_event(text), label)
    return fails, warns, binary


def show(path: str) -> str:
    """A path for an item line: as is when plain printable ASCII, else ascii() (no raw hidden text)."""
    p = str(path)
    return p if p.isascii() and p.isprintable() else ascii(p)


def cap(items: list, limit: int = MAX_ITEMS) -> list:
    return items if len(items) <= limit else items[:limit] + [f"... and {len(items) - limit} more"]


def evaluate(changes, new_paths, events) -> tuple[str, str, list]:
    """(status, detail, items): FAIL on any blocking hit, WARN on warnings or skipped binary files,
    else PASS. Everyone is bound."""
    fails, warns, binary = judge(changes, new_paths, events)
    items = cap([f"FAIL {x}" for x in fails] + [f"WARN {x}" for x in warns] +
                [f"WARN binary file skipped: {show(p)}" for p in binary])
    if fails:
        return "FAIL", f"{len(fails)} hidden characters added where they block", items
    if warns or binary:
        return "WARN", f"{len(warns)} hidden characters to look at, {len(binary)} binary files skipped", items
    return "PASS", "no hidden characters added", items


# ------------------------------------------------------------------ the integrity runner (PR A's contract)


def _blob(tree, rel: str):
    """The blob's bytes; for a symlink, its target text (scanned like a file)."""
    p = Path(tree) / rel
    if p.is_symlink():
        import os
        return os.fsencode(os.readlink(p))
    if not p.is_file():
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
    events = [("the pull request title", str(pr.get("title") or "")), ("the pull request body", str(pr.get("body") or "")),
              ("the branch name", str((pr.get("head") or {}).get("ref") or ""))]
    try:
        listed = prclass.commits(ctx.gh, ctx.repo_name, ctx.number)
    except ApiError as exc:
        return events, f"the commit messages could not be read ({exc})"
    for c in listed:
        sha = str(c.get("sha") or "")[:7]
        events.append((f"commit {sha} message", str((c.get("commit") or {}).get("message") or "")))
    if len(listed) >= prclass.COMMIT_CAP:
        return events, (f"{len(listed)} commits listed, GitHub's cap: the messages of later commits were not "
                        "read (squash or split the pull request)")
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
