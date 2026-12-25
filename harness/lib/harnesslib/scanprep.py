"""Prepare a throwaway checkout so the content scanners (Gitleaks and Semgrep) read every file
(4.0.0-beta.5, review 10 FR10-1, FR10-2).

Gitleaks and Semgrep read bytes. A file committed in UTF-16 or UTF-32 has a NUL next to every ASCII
character, so no rule matches it, and both tools report it as clean. Git itself treats such a blob
as binary, so the git mode scan never sees its lines. A `.gitattributes` file at any depth can also
hide content: `-diff` or `binary` makes git log print no patch for a path, and
`working-tree-encoding` makes the checkout write a UTF-8 blob as UTF-16.

scan-prep, run in the scanner's own checkout before any scanner:

1. Writes `.git/info/attributes` with every content attribute unset (`* !diff !text ...`). Git reads
   that file before any `.gitattributes` in the tree, so no committed attributes file decides how
   git mode reads the commits.
2. Writes again from the index every tracked file a committed attribute had changed
   (working-tree-encoding, a filter, ident), so the working tree holds the committed bytes.
3. Rewrites every tracked file that is UTF-16 or UTF-32 (by its byte order mark, or by NULs at every
   other byte in a text or source file) as UTF-8 in place. Line numbers stay the same.
4. With --range and --encoded-out: every blob the commits in the range add or change that git
   would read as binary but that is text (UTF-16, UTF-32, or UTF-8 with NUL bytes) is written as UTF-8
   to the encoded folder, one folder per blob, for a `gitleaks dir` scan of its own. The manifest maps
   each copy back to its path and commit.
5. A tree file or range blob left as binary that holds NUL bytes (a png, a dll, but also UTF-16 text
   padded so it reads as neither text nor UTF-16) gets a copy with its NUL bytes removed in the
   encoded folder, as the pre-commit hook scans staged binaries: an ASCII secret in any UTF-16 or
   UTF-32 layout is contiguous once the NULs are gone, whatever the padding (review of #307 recheck,
   n1 to n3, n7). Real binaries give no finding (measured over 666 binaries: .NET and native dlls,
   executables, fonts, png, pdf, zip). Over NUL_STRIP_MAX bytes only the printable runs of the copy
   are kept; when those still pass the limit the file is ERROR (`too_large`), never a silent PASS.
   Every copy in the encoded folder starts with one blank line of 64 KiB (map_encoded takes it off
   the line numbers): Gitleaks dir mode skips a file its type sniffing reads as a binary (MZ, ELF, PK
   or %PDF at the start, ustar at byte 257, DICM at 128, CD001 at 32769), and a copy must never be
   skipped for what its own bytes hold.
6. A tree file that is plain text but starts like a binary (`MZ`, `%PDF`, `PK`, `BZh`, `{\rtf`, a
   control byte, ...: SNIFFED_PREFIXES, sniffed_binary) gets a copy with the blank first line in the
   encoded folder too: Gitleaks dir mode would skip the file itself (review 11 SEC11-2). A finding in
   both scans has one identity, so it counts once. So does a plain text tree file whose NAME Gitleaks
   dir mode skips (an archive name: dir_skipped_name, review of #320 N1).
   A copy of a file with such a name gets a name dir mode reads (copy_name): Gitleaks dir mode skips a
   file by its name whatever it holds, so a copy never keeps that name. Every other copy keeps the
   file's path. The manifest maps each copy back to the file's own path (map_encoded).
7. Writes a manifest (JSON). parse-gitleaks and parse-semgrep read it: no manifest is ERROR, and a
   text or source file that holds NUL bytes but cannot be read as text is ERROR naming the file (in the
   pull request's own commits; everywhere on a full scan).

Run it before the steps that remove `.gitleaksignore` files or write the root `.semgrepignore`: the
checkout-index step writes tracked files back.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
from pathlib import Path, PurePosixPath

MANIFEST_VERSION = 1

# A NUL-stripped copy of a binary larger than this keeps only its printable runs (step 5).
NUL_STRIP_MAX = 16 * 1024 * 1024
# Printable runs this long or longer are kept from a binary over NUL_STRIP_MAX (a secret is longer).
NUL_STRIP_RUN = 8
# The blank first line of every copy in the encoded folder (step 5): longer than any binary signature
# Gitleaks' type sniffing reads (the farthest, ISO 9660, sits at byte 32769), so none of the copy's own
# bytes can make it look like a binary. One line: map_encoded takes 1 off the line numbers.
COPY_PREFIX = b" " * 65535 + b"\n"

# Starts of a plain text file (no NUL) that Gitleaks' type sniffing (h2non/filetype: an "application"
# type is skipped in dir mode) reads as a binary, measured with the pinned Gitleaks 8.30.1 (review 11
# SEC11-2). sniffed_binary() also takes any control byte or byte that is not UTF-8 in the first 8 bytes,
# which covers the other signatures (ELF, gzip, 7z, Mach-O, zstd, OLE, PK, Rar, NES) and future ones.
# A copy for a file Gitleaks would not have skipped costs one more read, never a second finding.
SNIFFED_PREFIXES = (b"MZ", b"%PDF", b"%!", b"{\\rtf", b"CWS", b"FWS", b"ZWS", b"BZh", b"PK", b"SQLi", b"Cr24",
                    b"MSCF", b"ISc(", b"!<arch>", b"LZIP", b"Rar!", b"NES", b"7z", b"dex\n", b"dey\n")
# Signatures Gitleaks reads further in: (offset, bytes).
SNIFFED_AT = ((128, b"DICM"), (257, b"ustar"), (32769, b"CD001"))
_UTF8_BOM = b"\xef\xbb\xbf"

# File names Gitleaks dir mode does not read at all: it treats them as archives (the gate scans with
# archive depth 0) and returns before reading a byte. Measured with the pinned Gitleaks 8.30.1 (review
# of #320, N1), on the file name only (not its folders), case-insensitive: a name that holds one of
# DIR_SKIPPED_TOKENS anywhere (`a.gz`, `a.gz.txt`, `Directory.Build.targets`, `App.Browser.cs`), or ends
# in one of DIR_SKIPPED_ENDINGS. Git mode reads every name (it reads patches). `.tgz`, `.lzma`, `.Z`,
# `.jar`, `.nupkg` are read.
DIR_SKIPPED_TOKENS = (".zip", ".gz", ".tar", ".bz2", ".xz", ".zst", ".br", ".lz4", ".sz", ".s2", ".7z", ".rar", ".zz")
DIR_SKIPPED_ENDINGS = (".lz", ".mz")
# Added to a copy's name when its own last extension is one dir mode skips.
COPY_SUFFIX = ".txt"


def go_lower(text: str) -> str:
    """Lower case as Go's strings.ToLower does it (Gitleaks is Go): per character, so the capital I
    with a dot (U+0130) is a plain `i`, where Python's str.lower() adds a combining dot (review of #322,
    N1b: `settings.z\u0130p` is an archive name to Gitleaks)."""
    return "".join("i" if c == "\u0130" else c.lower()[:1] if len(c.lower()) > 1 else c.lower() for c in text)


def dir_skipped_name(path: str) -> bool:
    """True when Gitleaks dir mode would skip the file for its name, whatever it holds."""
    name = go_lower(PurePosixPath(str(path)).name)
    return any(t in name for t in DIR_SKIPPED_TOKENS) or name.endswith(DIR_SKIPPED_ENDINGS)


# The longest copy name written (bytes): file systems allow 255, the `~n` of a clash adds a few.
COPY_NAME_MAX = 200


def copy_name(rel: str) -> str:
    """The name of a copy in the encoded folder: the file's own path (path-scoped rules and allowlists
    read it as they read the file), except a file name dir mode skips: its dots before the last one
    become `_`, and when the last extension is still one dir mode skips it becomes `_` too, with
    COPY_SUFFIX added (`deploy/settings.gz` -> `deploy/settings_gz.txt`, `Directory.Build.targets` ->
    `Directory_Build_targets.txt`, `app.br.json` -> `app_br.json`). The folders stay as they are."""
    folder, _, name = str(rel).rpartition("/")
    if name.isascii() and not dir_skipped_name(name):
        return rel
    orig = name
    # A name that is not plain ASCII is renamed too (N1b): no case folding of another letter can then
    # turn the copy's name into one Gitleaks skips. Each other character becomes _uXXXX.
    name = "".join(c if c.isascii() else f"_u{ord(c):04x}" for c in name)
    stem, dot, ext = name.rpartition(".")
    name = (stem.replace(".", "_") + dot + ext) if dot else name
    if dir_skipped_name(name):
        name = name.replace(".", "_") + COPY_SUFFIX
    if len(name.encode("utf-8")) > COPY_NAME_MAX:
        # N3: a long name keeps its start, a hash of the whole name and its last extension.
        stem, dot, ext = name.rpartition(".")
        ext = (dot + ext) if dot and len(ext) <= 16 else COPY_SUFFIX
        digest = hashlib.sha256(orig.encode("utf-8", "surrogateescape")).hexdigest()[:16]
        name = f"{name[:COPY_NAME_MAX - 40]}_{digest}{ext}"
    return f"{folder}/{name}" if folder else name


# Every attribute that changes what git shows or writes for a path. Unset (`!attr`), never set:
# an unset diff attribute lets git decide binary or text by the content, as for any file.
NEUTRAL_ATTRIBUTES = "* !diff !text !eol !crlf !filter !working-tree-encoding !ident !merge !export-subst\n"

BOMS = (
    (b"\x00\x00\xfe\xff", "utf-32-be"),
    (b"\xff\xfe\x00\x00", "utf-32-le"),
    (b"\xfe\xff", "utf-16-be"),
    (b"\xff\xfe", "utf-16-le"),
)

# Text, source and configuration files the content scanners are meant to read. A file with one of
# these extensions that holds NUL bytes and cannot be read as text is not scannable: ERROR.
TEXT_EXTENSIONS = frozenset("""
.cs .csx .vb .fs .fsx .fsi .cshtml .vbhtml .razor .aspx .ascx .asax .ashx .asmx .master .svc
.json .jsonc .json5 .xml .xaml .config .settings .resx .props .targets .csproj .vbproj .fsproj .sqlproj
.sln .slnx .nuspec .ruleset .editorconfig .runsettings .manifest .pubxml .user
.yml .yaml .toml .ini .cfg .conf .env .properties .txt .md .rst .csv .tsv .sql .graphql .gql .proto
.ps1 .psm1 .psd1 .sh .bash .zsh .bat .cmd .py .rb .go .java .kt .kts .scala .rs .php .pl .lua .swift
.c .h .cpp .hpp .cc .m .mm .js .mjs .cjs .ts .tsx .jsx .vue .svelte .html .htm .css .scss .less .svg
.bicep .bicepparam .tf .tfvars .hcl .dockerfile .ovpn .npmrc .pypirc .netrc
""".split())
# Not here: .pem, .key, .crt, .cer, .pub, .asc (often DER or another binary form, in test fixtures
# above all; the key-file check reads them). A byte order mark makes any file text, whatever its name.
TEXT_NAMES = frozenset({"dockerfile", "makefile", "jenkinsfile", "vagrantfile", "procfile", "gemfile", "rakefile",
                        ".env", ".npmrc", ".pypirc", ".netrc", ".gitconfig", ".git-credentials", ".htpasswd"})



def is_text_path(path: str) -> bool:
    p = PurePosixPath(str(path).lower())
    return p.suffix in TEXT_EXTENSIONS or p.name in TEXT_NAMES or p.name.startswith(".env")


def _texty(text: str) -> bool:
    """Mostly printable characters (and tab, CR, LF, FF): what a text file holds."""
    if not text:
        return True
    bad = sum(1 for c in text if not (c.isprintable() or c in "\t\r\n\f\v"))
    return bad <= len(text) * 0.05


def _wide_encoding(data: bytes) -> str:
    """The UTF-32 or UTF-16 byte order that BOM-less text in these bytes has, or ''. UTF-32: the two
    high bytes of every character are NUL (any character below U+10000). UTF-16: NULs sit on one byte
    position only (ASCII and Latin letters), never on the other: CJK or other wide letters before
    or between them only lower the count, never move a NUL across (review of #307, I2/I3). The whole
    blob is read: a NUL-free preamble does not hide the rest."""
    n = len(data)
    if n >= 8:
        z = [data[k::4].count(0) for k in range(4)]
        quads = n // 4
        if z[2] >= 0.9 * quads and z[3] >= 0.9 * quads and z[0] < 0.5 * quads:
            return "utf-32-le"
        if z[0] >= 0.9 * quads and z[1] >= 0.9 * quads and z[3] < 0.5 * quads:
            return "utf-32-be"
    even, odd = data[0::2].count(0), data[1::2].count(0)
    if odd >= 4 and even * 10 <= odd:
        return "utf-16-le"
    if even >= 4 and odd * 10 <= even:
        return "utf-16-be"
    return ""


def classify(data: bytes, path: str = "") -> tuple[str, bytes | None]:
    """(kind, UTF-8 bytes to scan or None). kind:
      text        no NUL and no UTF-16/32 byte order mark: the scanners read it as it is (UTF-8, or a
                  one-byte code page whose ASCII letters are the same bytes; EBCDIC and other code
                  pages without ASCII letters are not detected: a known limit, see README)
      utf-16-le, utf-16-be, utf-32-le, utf-32-be, utf-8-nul
                  text the scanners cannot read as it is; the bytes returned are the UTF-8 to scan
      binary      NUL bytes and no text encoding, in a file that is not a text or source file
      unreadable  NUL bytes and no text encoding, in a text or source file: never scanned (ERROR)

    Whatever the file's name: a byte order mark is decoded with bad sequences replaced (.NET reads
    such a file the same way), and BOM-less UTF-16/32 is found by where its NULs sit."""
    if not data:
        return "text", None
    for bom, enc in BOMS:
        if data.startswith(bom):
            unit = 4 if "32" in enc else 2
            body = data[len(bom):]
            text = body[:len(body) - len(body) % unit].decode(enc, errors="replace")
            if len(body) % unit:
                text += "\ufffd"
            if _texty(text):
                return enc, text.encode("utf-8")
            break
    if b"\0" not in data:
        return "text", None
    enc = _wide_encoding(data)
    if enc:
        unit = 4 if "32" in enc else 2
        text = data[:len(data) - len(data) % unit].decode(enc, errors="replace")
        # Outside the text and source names, mostly ASCII letters as well: a binary (a PDF, a font)
        # with NULs on one side reads as CJK, and is left as binary.
        ascii_ok = is_text_path(path) or sum(c < "\x80" for c in text) >= 0.3 * len(text)
        if ascii_ok and _texty(text):
            return enc, text.encode("utf-8")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is not None and _texty(text.replace("\0", "")):
        # UTF-8 text with NUL bytes in it: git reads it as binary, so the git mode scan skips it.
        return "utf-8-nul", data.replace(b"\0", b"")
    return ("unreadable" if is_text_path(path) else "binary"), None


def sniffed_binary(data: bytes) -> bool:
    """True when a plain text file's bytes may make Gitleaks dir mode skip it as a binary (step 6). A
    UTF-8 byte order mark at the start is text to the sniffing (Visual Studio writes one on most .cs
    files), so it never asks for a copy by itself."""
    if any(data.startswith(p) for p in SNIFFED_PREFIXES):
        return True
    if any(data[at:at + len(sig)] == sig for at, sig in SNIFFED_AT):
        return True
    head = data[len(_UTF8_BOM):] if data.startswith(_UTF8_BOM) else data
    first = head[:8]
    if any((b < 0x20 and b not in (0x09, 0x0A, 0x0B, 0x0C, 0x0D)) or b == 0x7F for b in first):
        return True
    try:
        head[:12].decode("utf-8")
    except UnicodeDecodeError as exc:
        if exc.start < len(first) and exc.reason != "unexpected end of data":
            return True
    return False


def nul_stripped(data: bytes) -> bytes | None:
    """The bytes Gitleaks scans for a binary that holds NUL bytes (step 5), or None when even its
    printable runs pass NUL_STRIP_MAX (ERROR). Up to the limit: the bytes without NULs, what the
    pre-commit hook scans (`tr -d '\\000'`)."""
    out = data.replace(b"\0", b"")
    if len(out) <= NUL_STRIP_MAX:
        return out
    runs = re.findall(rb"[\t\n\r\x20-\x7e]{%d,}" % NUL_STRIP_RUN, out)
    out = b"\n".join(runs)
    return out if len(out) <= NUL_STRIP_MAX else None


# --------------------------------------------------------------------------- git helpers


def _git(repo: Path, *args, check=True, input=None) -> bytes:
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, input=input, timeout=1800)
    if check and r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args[:3])} failed: {r.stderr.decode('utf-8', 'replace').strip()[:300]}")
    return r.stdout


# Attributes that change the bytes the checkout writes (not only line endings).
CONTENT_ATTRIBUTES = ("working-tree-encoding", "filter", "ident")


def attribute_rewritten(repo: Path, files: list[str]) -> list[str]:
    """Tracked files whose checkout bytes a committed attribute changed (working-tree-encoding, a
    filter, ident), read before the neutral attributes are written."""
    if not files:
        return []
    out = _git(repo, "check-attr", "--stdin", "-z", *CONTENT_ATTRIBUTES,
               input="\0".join(files).encode("utf-8", "surrogateescape") + b"\0").decode("utf-8", "surrogateescape")
    toks = out.split("\0")
    hit = []
    for i in range(0, len(toks) - 2, 3):
        path, _, value = toks[i], toks[i + 1], toks[i + 2]
        if value not in ("unspecified", "unset") and path not in hit:
            hit.append(path)
    return hit


def neutralise_attributes(repo: Path) -> Path:
    """Write the neutral attributes file (git's own info/attributes, read before any .gitattributes)
    and write again from the index every tracked file a committed attribute had changed (the file is
    removed first: checkout-index leaves a file whose stat matches the index alone, even with
    --force). Returns the attributes file."""
    rewritten = attribute_rewritten(repo, tracked_files(repo))
    rel = _git(repo, "rev-parse", "--git-path", "info/attributes").decode().strip()
    f = Path(rel) if os.path.isabs(rel) else Path(repo) / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(NEUTRAL_ATTRIBUTES, encoding="utf-8")
    for path in rewritten:
        try:
            (Path(repo) / path).unlink()
        except OSError:
            pass
    if rewritten:
        _git(repo, "checkout-index", "--force", "-z", "--stdin",
             input="\0".join(rewritten).encode("utf-8", "surrogateescape") + b"\0")
    return f


def tracked_files(repo: Path) -> list[str]:
    """Tracked regular files (no symbolic links, no submodules)."""
    out = _git(repo, "ls-files", "-z", "--stage").decode("utf-8", "surrogateescape")
    files = []
    for entry in out.split("\0"):
        if not entry:
            continue
        meta, _, path = entry.partition("\t")
        if meta.split(" ")[0] in ("100644", "100755"):
            files.append(path)
    return files


def range_blobs(repo: Path, log_opts: str) -> list[tuple[str, str, str]]:
    """(blob, path, commit) for every regular-file blob the commits of the range add or change, the
    first commit that has it, one entry per (blob, path). log_opts is what Gitleaks gets as --log-opts."""
    args = shlex.split(log_opts or "")
    # -m: a merge commit's own changes too (review of #307, I1); without it git log prints no raw
    # entries for a merge. With -m git prints the merge once per parent, with the diff against that
    # parent. A blob the merge brings from one side shows in only some of those diffs (the other
    # side already had it, and its own commits are in the range or were scanned before); a blob
    # in every one is the merge's own content and is kept.
    out = _git(repo, "log", "-m", "--no-renames", "--raw", "--no-abbrev", "-z", "--format=%x01%H", *args)
    order: list[tuple[str, str, str]] = []
    shows: dict[str, int] = {}
    hits: dict[tuple[str, str, str], int] = {}
    commit = ""
    toks = out.decode("utf-8", "surrogateescape").split("\0")
    i = 0
    while i < len(toks):
        t = toks[i].lstrip("\n")
        if t.startswith("\x01"):
            commit = t[1:].strip()
            shows[commit] = shows.get(commit, 0) + 1
            i += 1
            continue
        if t.startswith(":"):
            parts = t[1:].split(" ")
            path = toks[i + 1] if i + 1 < len(toks) else ""
            i += 2
            if len(parts) >= 5 and parts[1] in ("100644", "100755") and parts[4][:1] in ("A", "M", "T"):
                key = (commit, parts[3], path)
                if key not in hits:
                    order.append(key)
                hits[key] = hits.get(key, 0) + 1
            continue
        i += 1
    seen: dict[tuple[str, str], str] = {}
    for key in order:                         # newest first: the last kept is the earliest
        c, blob, path = key
        if hits[key] >= shows.get(c, 1):
            seen[(blob, path)] = c
    return [(blob, path, c) for (blob, path), c in seen.items()]


def _read_blobs(repo: Path, blobs: list[str]):
    """Yield (blob, bytes) through one git cat-file --batch."""
    if not blobs:
        return
    proc = subprocess.Popen(["git", "-C", str(repo), "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        for b in blobs:
            proc.stdin.write((b + "\n").encode())
            proc.stdin.flush()
            header = proc.stdout.readline().decode().split()
            if len(header) < 3 or header[1] != "blob":
                continue
            size = int(header[2])
            data = proc.stdout.read(size)
            proc.stdout.read(1)
            yield b, data
    finally:
        proc.stdin.close()
        proc.wait(timeout=60)


# --------------------------------------------------------------------------- the step


def prepare(repo: Path, log_opts: str | None = None, encoded_out: Path | None = None,
            scope_all: bool | None = None, copies_out: Path | None = None, attributes_out: Path | None = None) -> dict:
    """Run steps 1 to 4 (module docstring) and return the manifest.

    copies_out (validate/run-local.sh, a person's own checkout): change nothing in the repo. The
    neutral attributes go to attributes_out and the UTF-8 copies of the tree's UTF-16/32 files to
    copies_out/<path>; the script mounts both over the repo for each scanner."""
    repo = Path(repo)
    local = copies_out is not None
    if local:
        if attributes_out is None:
            raise RuntimeError("--copies-out needs --attributes-out")
        Path(attributes_out).parent.mkdir(parents=True, exist_ok=True)
        Path(attributes_out).write_text(NEUTRAL_ATTRIBUTES, encoding="utf-8")
        Path(copies_out).mkdir(parents=True, exist_ok=True)
    else:
        neutralise_attributes(repo)
    transcoded, unreadable, too_large, first_read = [], [], [], []
    encoded: dict[str, dict] = {}

    def copy(rel: str, data: bytes, path: str, commit: str, kind: str) -> None:
        rel = base = copy_name(rel)           # never a name dir mode skips (N1)
        n = 1
        while rel in encoded or (Path(encoded_out) / rel).exists():
            n += 1                            # a renamed copy never overwrites another one
            stem, dot, ext = base.rpartition(".")
            rel = f"{stem}~{n}{dot}{ext}" if dot and "/" not in ext else f"{base}~{n}"
        dest = Path(encoded_out) / rel
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(COPY_PREFIX + data)
        except OSError:
            # N3: a copy whose folder is a file (or a name still too long): a flat name of its own under
            # the copy's first folder. If that fails too, scan-prep fails (ERROR, never a quiet pass).
            head = rel.partition("/")[0]
            rel = f"{head}/~flat/{hashlib.sha256(rel.encode('utf-8', 'surrogateescape')).hexdigest()[:32]}{COPY_SUFFIX}"
            dest = Path(encoded_out) / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(COPY_PREFIX + data)
        encoded[rel] = {"path": path, "commit": commit, "encoding": kind, "line_offset": COPY_PREFIX.count(b"\n")}

    def strip_binary(rel: str, data: bytes, path: str, commit: str) -> None:
        # Step 5: a binary with NUL bytes gets a NUL-stripped copy (never one without: git mode reads it).
        if encoded_out is None or b"\0" not in data:
            return
        out = nul_stripped(data)
        if out is None:
            if path not in too_large:
                too_large.append(path)
            return
        copy(rel, out, path, commit, "nul-stripped")

    for path in tracked_files(repo):
        f = repo / path
        try:
            if f.is_symlink() or not f.is_file():
                continue
            data = f.read_bytes()
        except OSError:
            continue
        kind, utf8 = classify(data, path)
        if dir_skipped_name(path) and kind != "unreadable":
            first_read.append(path)           # the dir scan never read it before 4.0.0-beta.5 (N1)
        if kind == "binary":
            strip_binary(f"tree/{path}", data, path, "")
            continue
        if kind == "text":
            if sniffed_binary(data) and path not in first_read:
                first_read.append(path)
            if encoded_out is not None and sniffed_binary(data):
                # Step 6 (SEC11-2): dir mode would skip it for its first bytes; the copy is read.
                copy(f"tree/{path}", data, path, "", "sniffed")
            elif encoded_out is not None and dir_skipped_name(path):
                # Step 6 (N1): dir mode would skip it for its name; the copy is read.
                copy(f"tree/{path}", data, path, "", "skipped-name")
            continue
        if kind == "unreadable":
            unreadable.append(path)
            continue
        if utf8 is not None:
            if local:
                dest = Path(copies_out) / path
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(utf8)
            elif not is_text_path(path) and encoded_out is not None:
                # Not a text or source name (a .pfx, a fixture): the UTF-8 copy goes to the encoded
                # folder and the file itself stays as it is (the key file check reads it later).
                copy(f"tree/{path}", utf8, path, "", kind)
            else:
                f.write_bytes(utf8)
            if encoded_out is not None and dir_skipped_name(path) and (local or is_text_path(path)):
                # N2: rewritten in place (or in the local copies) but dir mode skips the name: a copy too.
                copy(f"tree/{path}", utf8, path, "", kind)
        transcoded.append({"path": path, "encoding": kind})
    history_unreadable: list[dict] = []
    in_range: set[str] | None = None
    if log_opts is not None:
        entries = range_blobs(repo, log_opts)
        in_range = {p for _, p, _ in entries}
        if encoded_out is not None:
            encoded_out = Path(encoded_out)
            encoded_out.mkdir(parents=True, exist_ok=True)
            first: dict[str, list[tuple[str, str]]] = {}
            for blob, path, c in entries:
                first.setdefault(blob, []).append((path, c))
            merges = set(_git(repo, "log", "--merges", "--format=%H", *shlex.split(log_opts or "")).decode().split())
            for blob, data in _read_blobs(repo, sorted(first)):
                plain = b"\0" not in data and not any(data.startswith(b) for b, _ in BOMS)
                for path, c in first[blob]:
                    if plain:
                        # No NUL anywhere: git mode reads this blob as text itself, unless only a
                        # merge commit has it: Gitleaks git mode reads no patch for a merge.
                        if c in merges:
                            copy(f"{blob[:16]}/{path}", data, path, c, "merge")
                        continue
                    kind, utf8 = classify(data, path)
                    if kind == "unreadable":
                        history_unreadable.append({"path": path, "commit": c})
                    if kind == "binary":
                        strip_binary(f"{blob[:16]}/{path}", data, path, c)
                    if utf8 is None:
                        continue
                    copy(f"{blob[:16]}/{path}", utf8, path, c, kind)
    if scope_all is None:
        scope_all = in_range is None
    blocking = sorted(set(unreadable if scope_all else [p for p in unreadable if p in (in_range or set())])
                      | {u["path"] for u in history_unreadable})
    # A binary too large to scan even as printable runs: in the range on a pull request (its tree copy
    # or a blob a commit added), everywhere on a full scan.
    big = sorted(set(too_large if scope_all else [p for p in too_large if p in (in_range or set())]))
    return {
        "version": MANIFEST_VERSION,
        "attributes_neutralised": True,
        "copies": str(copies_out) if local else "",
        "transcoded": transcoded,
        "unreadable": sorted(unreadable),
        "blocking_unreadable": blocking,
        "too_large": big,
        "range": log_opts,
        "encoded": encoded,
        # Tree files Gitleaks dir mode skipped for their name or first bytes before 4.0.0-beta.5 (the
        # upgrade pre-check lists them: an old secret in one blocks from the bump on).
        "first_read": sorted(first_read),
    }


# --------------------------------------------------------------------------- reading the manifest


UNREADABLE_ADVICE = ("a text or source file name, but NUL bytes and no UTF-8, UTF-16 or UTF-32 text, so no scanner "
                     "can read it. If it is text, save it as UTF-8; if it is binary (a fixture, a video), give it a "
                     "name that is not a text or source extension.")

TOO_LARGE_ADVICE = (f"a binary with NUL bytes whose printable text alone is over {NUL_STRIP_MAX // (1024 * 1024)} MiB, "
                    "too large for the secrets scan to read. Keep large binaries out of the repo (a package feed, "
                    "Git LFS, a release asset).")


def safe_name(path: str) -> str:
    """A repo path for a log line: no CR or LF (a name cannot start a workflow command line) and
    the workflow-command escapes for %, CR and LF (review of #307, M2)."""
    return str(path).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


class ManifestError(ValueError):
    pass


def load_manifest(path) -> dict:
    """The manifest scan-prep wrote; ManifestError when it is missing or not one."""
    if not path:
        raise ManifestError("no scan-prep manifest: the files were not prepared for the scanners")
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ManifestError(f"scan-prep manifest unreadable: {str(exc)[:200]}") from exc
    if not isinstance(data, dict) or data.get("version") != MANIFEST_VERSION or not data.get("attributes_neutralised"):
        raise ManifestError("scan-prep manifest is not one this harness wrote")
    return data


def map_encoded(findings: list[dict], manifest: dict, prefix: str = "/encoded/") -> list[dict]:
    """Gitleaks findings from the encoded folder with File set to the repo path, Commit to the commit
    that added the blob and the lines less the copy's empty first line."""
    enc = manifest.get("encoded") or {}
    out = []
    for f in findings:
        g = dict(f)
        rel = str(g.get("File") or "").replace("\\", "/")
        rel = rel[len(prefix):] if rel.startswith(prefix) else rel.lstrip("./")
        info = enc.get(rel)
        if info:
            g["File"] = "/repo/" + info["path"]
            if g.get("StartLine") == 0 and not g.get("EndLine"):
                # A file-name rule (a .pfx, a key container): its match names the file, not the copy.
                g["Match"] = "file detected: " + g["File"]
            g["Commit"] = g.get("Commit") or info.get("commit") or ""
            off = int(info.get("line_offset") or 0)
            for k in ("StartLine", "EndLine"):
                if off and isinstance(g.get(k), int) and g[k] > 0:
                    g[k] = max(1, g[k] - off)
        out.append(g)
    return out


def cmd_scan_prep(a) -> int:
    try:
        m = prepare(Path(a.dir), "--all" if getattr(a, "all_refs", False) else a.range, Path(a.encoded_out) if a.encoded_out else None,
                    scope_all=True if a.scope_all else None,
                    copies_out=Path(a.copies_out) if a.copies_out else None,
                    attributes_out=Path(a.attributes_out) if a.attributes_out else None)
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"::error title=scan-prep::{str(exc)[:300]}")
        return 3
    out = Path(a.manifest)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(m, indent=1) + "\n", encoding="utf-8")
    for t in m["transcoded"]:
        print(f"scan-prep: {safe_name(t['path'])} is {t['encoding']}: scanned as UTF-8")
    stripped = sum(1 for i in m["encoded"].values() if i["encoding"] == "nul-stripped")
    if stripped:
        print(f"scan-prep: {stripped} binary file(s) or blob(s) with NUL bytes: scanned from copies without the NULs")
    for rel, info in m["encoded"].items():
        if info["encoding"] == "nul-stripped":
            continue
        where = f"in commit {info['commit'][:12]}" if info.get("commit") else "in the tree"
        how = "only a merge commit has it: scanned from a copy" if info["encoding"] == "merge" \
            else "starts like a binary file (dir mode would skip it): scanned from a copy" if info["encoding"] == "sniffed" \
            else "has a name Gitleaks dir mode skips (an archive name): scanned from a copy" if info["encoding"] == "skipped-name" \
            else f"is {info['encoding']}: its UTF-8 copy is scanned"
        print(f"scan-prep: {safe_name(info['path'])} {where} {how}")
    copied = {i["path"] for i in m["encoded"].values()}
    for p in m.get("first_read") or []:
        if p not in copied:               # no copy here (the upgrade pre-check runs without --encoded-out)
            print(f"scan-prep: {safe_name(p)} was skipped by the Gitleaks dir scan before 4.0.0-beta.5 (its name or "
                  "first bytes): PR-04 reads it now")
    for p in m["blocking_unreadable"]:
        print(f"::error title=file not scannable::{safe_name(p)}: {UNREADABLE_ADVICE}")
    for p in m["too_large"]:
        print(f"::error title=file not scannable::{safe_name(p)}: {TOO_LARGE_ADVICE}")
    return 0
