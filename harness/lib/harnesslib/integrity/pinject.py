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

# ------------------------------------------------------------------ the set and the classes (core)

from ..unicodeclass import (  # noqa: E402,F401 - the core set and classifier, re-exported
    ALM, ALWAYS_RANGES, ALWAYS_RX, ANY_RX, BOM, CONTEXTUAL_RX, HIDDEN_RANGES, HIDDEN_RX, LRM, RLM, SOFT_RANGES,
    SOFT_RX, VS15, VS16, VS_RANGES, VS_RX, ZWJ, ZWNJ, Hit, _level, classify, code_point_class, scan_outside,
    scan_text)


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
    error is set (and the messages are missing) when the commit list cannot be read.

    prclass.commits gets the event (beta.6, B4): with its base and head commit it reads a pull request of
    more than GitHub's 250-commit cap in full through the compare API, and checks the list ends at this
    run's head. An event without both commits is an error before any read (fail closed)."""
    from .. import prclass
    from ..ghread import ApiError
    pr = ctx.pr
    events = [("the pull request title", str(pr.get("title") or "")), ("the pull request body", str(pr.get("body") or "")),
              ("the branch name", str((pr.get("head") or {}).get("ref") or ""))]
    event = getattr(ctx, "event", None)
    epr = (event.get("pull_request") if isinstance(event, dict) else None) or {}
    pinned = [str(((epr.get(side) if isinstance(epr, dict) else None) or {}).get("sha") or "") for side in ("base", "head")]
    if not all(re.fullmatch(r"[0-9a-f]{40}", s) for s in pinned):
        return events, "the commit messages could not be read (the event names no base and head commit)"
    try:
        listed = prclass.commits(ctx.gh, ctx.repo_name, ctx.number, event)
    except ApiError as exc:
        return events, f"the commit messages could not be read ({exc})"
    if not listed:
        return events, "the commit messages could not be read (no commit listed; a pull request always has one)"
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
