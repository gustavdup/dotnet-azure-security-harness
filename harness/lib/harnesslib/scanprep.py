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
5. Writes a manifest (JSON). parse-gitleaks and parse-semgrep read it: no manifest is ERROR, and a
   text or source file that holds NUL bytes but cannot be read as text is ERROR naming the file (in the
   pull request's own commits; everywhere on a full scan).

Run it before the steps that remove `.gitleaksignore` files or write the root `.semgrepignore`: the
checkout-index step writes tracked files back.
"""
from __future__ import annotations

import json
import os
import shlex
import subprocess
from pathlib import Path, PurePosixPath

MANIFEST_VERSION = 1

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
    transcoded, unreadable = [], []
    encoded: dict[str, dict] = {}
    for path in tracked_files(repo):
        f = repo / path
        try:
            if f.is_symlink() or not f.is_file():
                continue
            data = f.read_bytes()
        except OSError:
            continue
        kind, utf8 = classify(data, path)
        if kind in ("text", "binary"):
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
                rel = f"tree/{path}"
                dest = Path(encoded_out) / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(utf8)
                encoded[rel] = {"path": path, "commit": "", "encoding": kind}
            else:
                f.write_bytes(utf8)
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
                            rel = f"{blob[:16]}/{path}"
                            dest = encoded_out / rel
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            dest.write_bytes(data)
                            encoded[rel] = {"path": path, "commit": c, "encoding": "merge"}
                        continue
                    kind, utf8 = classify(data, path)
                    if kind == "unreadable":
                        history_unreadable.append({"path": path, "commit": c})
                    if utf8 is None:
                        continue
                    rel = f"{blob[:16]}/{path}"
                    dest = encoded_out / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(utf8)
                    encoded[rel] = {"path": path, "commit": c, "encoding": kind}
    if scope_all is None:
        scope_all = in_range is None
    blocking = sorted(set(unreadable if scope_all else [p for p in unreadable if p in (in_range or set())])
                      | {u["path"] for u in history_unreadable})
    return {
        "version": MANIFEST_VERSION,
        "attributes_neutralised": True,
        "copies": str(copies_out) if local else "",
        "transcoded": transcoded,
        "unreadable": sorted(unreadable),
        "blocking_unreadable": blocking,
        "range": log_opts,
        "encoded": encoded,
    }


# --------------------------------------------------------------------------- reading the manifest


UNREADABLE_ADVICE = ("a text or source file name, but NUL bytes and no UTF-8, UTF-16 or UTF-32 text, so no scanner "
                     "can read it. If it is text, save it as UTF-8; if it is binary (a fixture, a video), give it a "
                     "name that is not a text or source extension.")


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
    """Gitleaks findings from the encoded folder with File set to the repo path and Commit to the
    commit that added the blob."""
    enc = manifest.get("encoded") or {}
    out = []
    for f in findings:
        g = dict(f)
        rel = str(g.get("File") or "").replace("\\", "/")
        rel = rel[len(prefix):] if rel.startswith(prefix) else rel.lstrip("./")
        info = enc.get(rel)
        if info:
            g["File"] = "/repo/" + info["path"]
            g["Commit"] = g.get("Commit") or info.get("commit") or ""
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
    for rel, info in m["encoded"].items():
        where = f"in commit {info['commit'][:12]}" if info.get("commit") else "in the tree"
        how = "only a merge commit has it: scanned from a copy" if info["encoding"] == "merge" \
            else f"is {info['encoding']}: its UTF-8 copy is scanned"
        print(f"scan-prep: {safe_name(info['path'])} {where} {how}")
    for p in m["blocking_unreadable"]:
        print(f"::error title=file not scannable::{safe_name(p)}: {UNREADABLE_ADVICE}")
    return 0
