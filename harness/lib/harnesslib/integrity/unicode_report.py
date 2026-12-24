"""python -m harnesslib.integrity unicode-report --tree DIR [--format md|text]

Scans a whole tree as if every file and path were new, and prints what INT-UNICODE would block,
warn on or skip (binary), grouped by class and file. It changes nothing and always exits 0 (2 on a
usage error). Run it once over a product repo before Integrity verdict becomes required (MF7).
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import pinject

SKIP_DIRS = {".git"}


def walk(tree: Path):
    for root, dirs, files in os.walk(tree):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for f in sorted(files):
            p = Path(root) / f
            if p.is_symlink() or not p.is_file():
                continue
            yield p.relative_to(tree).as_posix(), p


def report(tree: Path) -> dict:
    """{"block": {cls: {path: [lines]}}, "warn": {...}, "binary": [paths]}"""
    out: dict = {"block": {}, "warn": {}, "binary": []}
    for rel, p in walk(tree):
        try:
            blob = p.read_bytes()
        except OSError:
            continue
        r = pinject.scan_blob(rel, None, blob)
        if r.binary:
            out["binary"].append(rel)
        for where, hits in ((rel, r.hits), (f"{rel} (path)", pinject.scan_path(rel))):
            for h in hits:
                _put(out, where, h)
    return out


def _put(out: dict, where: str, h) -> None:
    what = "block" if h.level == "FAIL" else "warn"
    line = f"{h.name} at {h.offset}" + (" (inside RTL text or emoji)" if h.legit else "")
    out[what].setdefault(h.cls, {}).setdefault(where, []).append(line)


def render(rep: dict, fmt: str = "text") -> str:
    md = fmt == "md"
    lines = []
    for what, title in (("block", "Would block"), ("warn", "Would warn")):
        groups = rep[what]
        total = sum(len(v) for g in groups.values() for v in g.values())
        lines.append(f"{'## ' if md else ''}{title}: {total}")
        for cls in ("always", "contextual", "soft"):
            for path, hits in sorted((groups.get(cls) or {}).items()):
                shown = ", ".join(hits[:10]) + (f" and {len(hits) - 10} more" if len(hits) > 10 else "")
                lines.append(f"- {cls}: `{pinject.show(path)}`: {shown}" if md else f"  {cls}: {pinject.show(path)}: {shown}")
        lines.append("")
    lines.append(f"{'## ' if md else ''}Skipped as binary: {len(rep['binary'])}")
    for p in rep["binary"][:200]:
        lines.append(f"- `{pinject.show(p)}`" if md else f"  {pinject.show(p)}")
    return "\n".join(lines).rstrip() + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="harnesslib.integrity unicode-report", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tree", required=True)
    ap.add_argument("--format", choices=("text", "md"), default="text")
    a = ap.parse_args(argv)
    tree = Path(a.tree)
    if not tree.is_dir():
        print(f"unicode-report: {a.tree} is not a folder", file=sys.stderr)
        return 2
    sys.stdout.write(render(report(tree.resolve()), a.format))
    return 0


if __name__ == "__main__":
    sys.exit(main())
