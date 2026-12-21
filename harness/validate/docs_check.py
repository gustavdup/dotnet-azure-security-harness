#!/usr/bin/env python3
"""Docs checks (T7 of harness/docs/TESTING.md) that the unit suites do not already make.

  docs_check.py [--root DIR] [--denylist FILE | --skip-names]

1. Every relative link in every tracked Markdown file (not only the README) opens a file, and a
   #anchor in it exists (GitHub's heading slugs and <a id> anchors).
2. Public-content rules on tracked text under .github/, harness/, examples/ and README.md: no em
   dash or en dash (write a colon, a comma or two sentences).
3. With --denylist (or HARNESS_DOCS_DENYLIST): a file kept outside the repo with one word or
   regular expression per line (client, company and people names that must never be published).
   Matched case-insensitively against the same files. The list itself is never committed.
   Without a list the run FAILS (names were not checked); --skip-names accepts that for a
   development run, prints "names NOT checked" and is never a release pass.

The unit suites already check: backticked paths, README check names, code-to-doc anchors
(test_docs.py), doclinks (test_doclinks.py), the check tables (test_check_tables.py), plain names
(test_plain_names.py) and hard-coded repos, subscriptions, phone numbers and e-mail addresses
(test_no_hardcoded_repo.py). Exit 0 when every check passes.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

LINK = re.compile(r"\]\(([^)\s]+)\)")
DASHES = re.compile("[" + chr(0x2013) + chr(0x2014) + "]")   # en dash, em dash
TEXT_SUFFIXES = {".md", ".py", ".yml", ".yaml", ".sh", ".toml", ".json", ".bicep", ".txt", ".html", ".cs", ".kql", ".in"}
SCOPE = (".github/", "harness/", "examples/", "README.md")


def slug(text: str) -> str:
    """GitHub's anchor for a heading: the rendered text in lower case, every character dropped except
    letters, digits, "_", "-" and spaces, then each space a "-". Emphasis markers (`*`, and `_` that
    opens or closes emphasis) and code backticks are not text; an "_" inside a word (`no_trx_files`,
    `HarnessResults_CL`) is, and stays."""
    s = re.sub(r"<[^>]+>", "", text.strip().lower())
    s = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", s)
    s = re.sub(r"[`*]", "", s)
    s = re.sub(r"(?<!\w)_+|_+(?!\w)", "", s)
    s = re.sub(r"[^\w\- ]", "", s)
    return s.replace(" ", "-")


def anchors(md: Path) -> set[str]:
    text = md.read_text(encoding="utf-8", errors="replace")
    found = set(re.findall(r'<a\s+(?:id|name)="([^"]+)"', text))
    in_fence, seen = False, {}
    for line in text.splitlines():
        if line.startswith("```"):
            in_fence = not in_fence
        elif not in_fence and (m := re.match(r"#{1,6}\s+(.*)", line)):
            base = slug(m.group(1))
            n = seen.get(base, 0)
            found.add(base if n == 0 else f"{base}-{n}")
            seen[base] = n + 1
    return found


def tracked(root: Path) -> list[str]:
    out = subprocess.run(["git", "-C", str(root), "ls-files"], capture_output=True, text=True)
    if out.returncode == 0 and out.stdout.strip():
        return out.stdout.split("\n")
    return [str(p.relative_to(root)) for p in root.rglob("*") if p.is_file() and ".git" not in p.parts]


def check_links(root: Path, files: list[str]) -> list[str]:
    bad = []
    for rel in (f for f in files if f.endswith(".md")):
        p = root / rel
        if not p.is_file():
            continue
        in_fence = False
        for no, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if line.startswith("```"):
                in_fence = not in_fence
            if in_fence:
                continue
            for m in LINK.findall(line):
                if m.startswith(("http://", "https://", "mailto:")):
                    continue
                path, _, anc = m.partition("#")
                tgt = (p.parent / path).resolve() if path else p
                if not tgt.exists():
                    bad.append(f"{rel}:{no}: {m} (no such file)")
                elif anc and tgt.suffix == ".md" and anc not in anchors(tgt):
                    bad.append(f"{rel}:{no}: {m} (no such anchor)")
    return bad


def scoped_text(root: Path, files: list[str], fixtures: bool = False):
    """Tracked text in SCOPE; test fixtures only when asked (the names check reads them too)."""
    for rel in files:
        if not rel.startswith(SCOPE) or Path(rel).suffix not in TEXT_SUFFIXES or ("/fixtures/" in rel and not fixtures):
            continue
        p = root / rel
        if p.is_file():
            yield rel, p.read_text(encoding="utf-8", errors="replace")


def check_dashes(root: Path, files: list[str]) -> list[str]:
    bad = []
    for rel, text in scoped_text(root, files):
        for no, line in enumerate(text.splitlines(), 1):
            if DASHES.search(line):
                bad.append(f"{rel}:{no}: em or en dash")
    return bad


def check_denylist(root: Path, files: list[str], listfile: Path) -> list[str]:
    words = [w.strip() for w in listfile.read_text(encoding="utf-8").splitlines() if w.strip() and not w.startswith("#")]
    if not words:
        return []
    rx = re.compile("|".join(f"(?:{w})" for w in words), re.I)
    bad = []
    for rel, text in scoped_text(root, files, fixtures=True):
        for no, line in enumerate(text.splitlines(), 1):
            if rx.search(line):
                bad.append(f"{rel}:{no}: a denied name")   # the word itself is not printed
    return bad


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))
    ap.add_argument("--denylist", default=os.environ.get("HARNESS_DOCS_DENYLIST", ""))
    ap.add_argument("--skip-names", action="store_true",
                    help="development run: do not fail when there is no denylist (the names stay unchecked)")
    a = ap.parse_args()
    root = Path(a.root).resolve()
    files = tracked(root)
    results = [("links", check_links(root, files)), ("dashes", check_dashes(root, files))]
    if a.denylist:
        results.append(("denylist", check_denylist(root, files, Path(a.denylist))))
    else:
        results.append(("denylist", None))
    failed = False
    for name, bad in results:
        if bad is None:
            print(f"{name:9s} {'SKIPPED' if a.skip_names else 'FAIL'} (no --denylist or HARNESS_DOCS_DENYLIST): "
                  "names NOT checked" + ("" if a.skip_names else "; a release run needs the names file"))
            failed |= not a.skip_names
            continue
        failed |= bool(bad)
        print(f"{name:9s} {'FAIL' if bad else 'PASS'} {len(bad)} problem(s)")
        for b in bad[:50]:
            print("  " + b)
    unchecked = any(bad is None for _, bad in results)
    print(f"T7 {'FAIL' if failed else 'PASS'}" + (" (names NOT checked: not a release pass)" if unchecked else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
