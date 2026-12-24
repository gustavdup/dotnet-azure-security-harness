"""The generated CODEOWNERS block for the integrity and settings paths (4.0.0-beta.5, B5E).

repo-baseline init writes it from [code_owners] in baseline.toml; verify (GH-BASELINE) compares the default
branch's CODEOWNERS with it. The block goes at the end of CODEOWNERS, because later lines win, and names every
recorded owner on each line (plus the second reviewer, with that single-owner fallback). Lines outside the block
are never changed.

What it owns:
  - every repo: the settings folder, its baseline.toml, .github/workflows/ and .github/CODEOWNERS;
  - the harness repo: also every lock_paths entry of harness/config/integrity.yml (the Integrity lock's paths).

Standard library only, like the rest of the tool: integrity.yml's lock_paths list is read line by line.
"""

from __future__ import annotations

import re
from pathlib import Path

from . import config as C

BEGIN = "# BEGIN harness integrity owners (generated)"
END = "# END harness integrity owners"
INTEGRITY_FILE = Path(__file__).resolve().parents[3] / "config" / "integrity.yml"

# integrity.yml patterns are lower case (matched on the lower-cased path); CODEOWNERS is case-sensitive. The real
# case of every lock path that is not lower case on disk.
REAL_CASE = {".github/codeowners": ".github/CODEOWNERS"}


class OwnersError(Exception):
    """A lock path that cannot be written as a CODEOWNERS line."""


def lock_paths(text: str | None) -> list[str]:
    """The lock_paths list of an integrity.yml text (block list form), in order."""
    out: list[str] = []
    inside = False
    for line in (text or "").splitlines():
        if re.match(r"^lock_paths:\s*(#.*)?$", line):
            inside = True
            continue
        if not inside:
            continue
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.match(r"^\s+-\s*(\"[^\"]*\"|'[^']*'|[^#\s]+)\s*(#.*)?$", line)
        if not m:
            break
        out.append(m.group(1).strip("'\""))
    return out


def load_lock_paths(path: Path | None = None) -> list[str]:
    """lock_paths of this harness's integrity.yml ([] while the file does not exist)."""
    p = path or INTEGRITY_FILE
    return lock_paths(p.read_text(encoding="utf-8")) if p.is_file() else []


def to_codeowners(pattern: str) -> str:
    """An integrity.yml lock path as a CODEOWNERS pattern: `dir/**` -> `/dir/`, a file -> `/file` (real case)."""
    p = pattern.strip().lstrip("/")
    if p.endswith("/**"):
        body = p[:-3]
        if not body or any(ch in body for ch in "*?[]"):
            raise OwnersError(f"lock path {pattern!r} cannot be written as a CODEOWNERS line")
        return "/" + REAL_CASE.get(body, body) + "/"
    if not p or any(ch in p for ch in "*?[]"):
        raise OwnersError(f"lock path {pattern!r} cannot be written as a CODEOWNERS line")
    return "/" + REAL_CASE.get(p, p)


def block_paths(cfg: dict, locks: list[str]) -> list[str]:
    """The block's patterns, in order, without duplicates: the lock paths (harness repo), then the paths every
    repo has."""
    out: list[str] = []
    if C.is_harness_repo(cfg):
        out += [to_codeowners(x) for x in locks]
    sdir = C.settings_dir_in_repo(cfg)
    cfg_path = "/" + str(cfg["config_path_in_repo"]).strip().lstrip("/")
    out += ([f"/{sdir}/"] if sdir else []) + [cfg_path, "/.github/workflows/", "/.github/CODEOWNERS"]
    seen: list[str] = []
    for x in out:
        if x not in seen:
            seen.append(x)
    return seen


def integrity_block(cfg: dict, locks: list[str] | None = None) -> str:
    """The block init writes and verify expects ("" while no code owner is recorded)."""
    who = C.integrity_block_owners(cfg)
    if not who:
        return ""
    owners = " ".join("@" + x for x in who)
    locks = load_lock_paths() if locks is None else locks
    lines = [BEGIN,
             "# Written by repo-baseline init from [code_owners] in baseline.toml. Do not edit by hand: run repo-baseline code-owners.",
             "# Last in this file on purpose: later lines win in CODEOWNERS."]
    note = str((cfg.get("code_owners") or {}).get("note") or "").strip().replace("\n", " ")
    tail = f"  # {note}" if note else ""
    lines += [f"{p:<40} {owners}{tail}" for p in block_paths(cfg, locks)]
    return "\n".join(lines + [END]) + "\n"


def split(text: str) -> tuple[str, str | None, str]:
    """(before, block or None, after) of a CODEOWNERS text."""
    if BEGIN not in text or END not in text.split(BEGIN, 1)[1]:
        return text, None, ""
    pre, rest = text.split(BEGIN, 1)
    body, post = rest.split(END, 1)
    return pre, BEGIN + body + END + "\n", post[1:] if post.startswith("\n") else post


def merge(existing: str, block: str) -> str:
    """existing with the integrity block replaced and moved to the end. Every other line is kept as it was."""
    pre, _old, post = split(existing or "")
    rest = (pre.rstrip("\n") + ("\n" + post.strip("\n") if post.strip() else "")).strip("\n")
    return (rest + "\n\n" if rest.strip() else "") + block


def owner_lines_after(text: str) -> list[str]:
    """Owner lines after the integrity block: they win over it."""
    _pre, blk, post = split(text or "")
    if blk is None:
        return []
    return [ln for ln in post.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


def block_owner_sets(block: str) -> set[frozenset]:
    """The distinct owner sets the block's lines name (normalised)."""
    out = set()
    for ln in block.splitlines():
        if ln.lstrip().startswith("#") or not ln.strip():
            continue
        parts = ln.split("#", 1)[0].split()
        out.add(frozenset(C.norm_login(x) for x in parts[1:]))
    return out


def owners_in(text: str | None) -> list[str]:
    """Every @owner named anywhere in a CODEOWNERS text (normalised), comments left out."""
    out: list[str] = []
    for ln in (text or "").splitlines():
        parts = ln.split("#", 1)[0].split()
        for x in parts[1:]:
            if x.startswith("@") and C.norm_login(x) not in out:
                out.append(C.norm_login(x))
    return out
