"""The commit pair and its trees, from git's object database only (beta.5, PR A; MF5).

Every Group 2 job judges the same pair: head is the merge commit the gate tests (`HEAD` of the
`pull_request` checkout, refs/pull/N/merge), base is its first parent (`HEAD^1`).

export() writes a commit's tree as raw blobs: `git ls-tree -r -z` for the list, `git cat-file --batch`
for the bytes. It never uses git archive (export-ignore), a checkout, a smudge filter or
working-tree-encoding: what is judged is exactly what would be merged. Symlinks that leave the tree
and submodules are not written; each is returned as a finding.
"""
from __future__ import annotations

import os
import posixpath
import subprocess
from dataclasses import dataclass
from pathlib import Path

BASE_REV = "HEAD^1"
HEAD_REV = "HEAD"


class TreeError(Exception):
    """git could not give the tree: an ERROR row, never a pass."""


@dataclass(frozen=True)
class Finding:
    path: str
    kind: str      # "symlink_outside" | "submodule" | "bad_path"
    detail: str = ""


def _git(repo, *args, data: bytes | None = None) -> bytes:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_ATTR_NOSYSTEM": "1"})
    p = subprocess.run(["git", "-C", str(repo), "-c", "core.quotepath=off", *args], input=data,
                       capture_output=True, env=env, timeout=600)
    if p.returncode != 0:
        raise TreeError(f"git {args[0]} failed: {p.stderr.decode('utf-8', 'replace').strip()[:300]}")
    return p.stdout


def rev_parse(repo, rev: str) -> str:
    return _git(repo, "rev-parse", "--verify", "--end-of-options", f"{rev}^{{commit}}").decode().strip()


def ls_tree(repo, rev: str) -> list:
    """[(mode, type, sha, path)] for every entry of the commit's tree, recursive."""
    out = _git(repo, "ls-tree", "-r", "-z", "--full-tree", rev)
    entries = []
    for rec in out.split(b"\0"):
        if not rec:
            continue
        meta, _, path = rec.partition(b"\t")
        mode, typ, sha = meta.decode().split(" ")
        entries.append((mode, typ, sha, path.decode("utf-8", "surrogateescape")))
    return entries


def _safe(path: str) -> bool:
    parts = path.split("/")
    return bool(path) and not path.startswith("/") and all(p not in ("", ".", "..") for p in parts) and "\\" not in path


def _cat(repo, shas: list) -> dict:
    """{sha: bytes} through one `git cat-file --batch` call."""
    if not shas:
        return {}
    out = _git(repo, "cat-file", "--batch", data=("\n".join(shas) + "\n").encode())
    blobs, pos = {}, 0
    for sha in shas:
        nl = out.index(b"\n", pos)
        header = out[pos:nl].decode().split(" ")
        if len(header) != 3:
            raise TreeError(f"git cat-file: no object {sha}")
        size = int(header[2])
        blobs[sha] = out[nl + 1: nl + 1 + size]
        pos = nl + 1 + size + 1
    return blobs


def export(repo, rev: str, dest) -> list:
    """Write the tree of `rev` under dest (created; must not exist or be empty) as raw bytes, keeping
    the exec bit. Returns the findings (symlinks leaving the tree, submodules, unsafe paths); none of
    those is written. Raises TreeError when git cannot give the tree."""
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    if any(dest.iterdir()):
        raise TreeError(f"{dest} is not empty")
    entries = ls_tree(repo, rev)
    findings, blobs = [], []
    for mode, typ, sha, path in entries:
        if not _safe(path):
            findings.append(Finding(path, "bad_path", "not a plain repo path"))
        elif typ == "commit":
            findings.append(Finding(path, "submodule", f"submodule at {sha[:12]}"))
        elif typ == "blob":
            blobs.append((mode, sha, path))
    data = _cat(repo, sorted({sha for _, sha, _ in blobs}))
    for mode, sha, path in blobs:
        target = dest / path
        if mode == "120000":
            link = data[sha].decode("utf-8", "surrogateescape")
            resolved = posixpath.normpath(posixpath.join(posixpath.dirname(path), link))
            parts = [x for x in link.split("/") if x not in ("", ".")]
            named = next((i for i, x in enumerate(parts) if x != ".."), len(parts))
            # A `..` after a named part can climb out through another symlink (a/b/up -> ../.., then
            # a/b/up/../..): the text says inside, the file system says outside (review of #330, S5).
            if link.startswith("/") or resolved == ".." or resolved.startswith("../") or ".." in parts[named:]:
                findings.append(Finding(path, "symlink_outside", f"points to {link[:200]}"))
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(link, target)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data[sha])
        # Owner only (the export is read by this process alone); the executable bit follows git.
        os.chmod(target, 0o700 if mode == "100755" else 0o600)
    return findings


def changed_paths(repo, base: str = BASE_REV, head: str = HEAD_REV) -> list:
    """Every path that differs between base and head (added, changed, deleted), no rename pairing."""
    out = _git(repo, "diff-tree", "-r", "-z", "--no-renames", "--name-only", base, head)
    return [p.decode("utf-8", "surrogateescape") for p in out.split(b"\0") if p]


def blob_map(repo, rev: str) -> dict:
    """{path: blob sha} for the commit's tree (blobs and symlinks only)."""
    return {path: sha for mode, typ, sha, path in ls_tree(repo, rev) if typ == "blob"}


def read_blob(repo, rev: str, path: str) -> bytes | None:
    """The raw bytes of path at rev, or None when it is not a blob there."""
    sha = blob_map(repo, rev).get(path)
    return None if sha is None else _cat(repo, [sha])[sha]
