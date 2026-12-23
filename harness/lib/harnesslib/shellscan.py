"""HX-SHELLCHECK: ShellCheck on the harness repo's own shell scripts (harness repo only).

The files are the ones HX-COVERAGE counts as shell (coverage.holdings: the shell extensions and
scripts whose `#!` line names a shell, as tool-capabilities.yml lists them), so the scan and the coverage report agree on what shell is.
ShellCheck comes from the pinned actionlint image (harness/images/actionlint), which ships it; no new
image and no download.

New findings and backlog (rollout mode block-new):
- On a pull request (a base commit), the same files are taken from the base commit and scanned too. A
  finding is new when the head has more findings with the same file, ShellCheck code and line text
  (stripped) than the base has; a line that only moves is not new. A file the base does not have is
  all new.
- Without a base commit (a push, the full scan) every finding is backlog: new = 0.
Severity: `--severity=info` (errors, warnings and info, which holds SC2086 unquoted variables; style
notes are not reported).
A ShellCheck directive with a `disable=` key (in any position) is a finding of its own (rule
SC-disable), new when the pull request adds or changes it, or puts it above other code: an exception written in the code is no exception, as `nosemgrep` is none for Semgrep
(--disable-nosem). `--norc` keeps a .shellcheckrc in the checkout from changing what is checked.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import tarfile
import tempfile
from collections import Counter
from pathlib import Path

from . import coverage
from .scanners import Outcome

CHECK_ID = "HX-SHELLCHECK"
SEVERITY = "info"
CHUNK = 200                      # files per ShellCheck run (argument length)
DISABLE_CODE = -1                # the code of a disable directive finding (rule SC-disable)
# Any ShellCheck directive line with a disable key, whatever keys come before it
# (`# shellcheck shell=bash disable=SC2046` is honoured by ShellCheck as much as `disable=` alone).
_DISABLE = re.compile(r"#\s*shellcheck\b[^\n]*\bdisable\s*=", re.I)


def shell_files(repo_root: Path, harness_home: Path) -> list[str]:
    """The repo's shell files as HX-COVERAGE counts them (tracked files, vendored paths left out)."""
    caps = coverage.load_capabilities(harness_home)
    return sorted(coverage.holdings(Path(repo_root), caps).languages.get("shell", []))


def _docker(image: str, root: Path, files: list[str], run=subprocess.run) -> list[dict]:
    """ShellCheck findings (json1 comments) for files under root, read-only mount. Raises RuntimeError
    when ShellCheck did not run (exit 2 and up, or output that is not its JSON)."""
    out = []
    for i in range(0, len(files), CHUNK):
        part = files[i:i + CHUNK]
        p = run(["docker", "run", "--rm", "--network", "none", "-v", f"{root}:/repo:ro", "-w", "/repo",
                 "--entrypoint", "shellcheck", image, "--format=json1", f"--severity={SEVERITY}", "--norc",
                 "--", *part], capture_output=True, text=True, check=False)
        if p.returncode not in (0, 1):
            raise RuntimeError(f"shellcheck exit {p.returncode}: {(p.stderr or p.stdout or '').strip()[:200]}")
        try:
            doc = json.loads(p.stdout or "{}")
        except ValueError:
            raise RuntimeError(f"shellcheck output is not JSON: {(p.stdout or '')[:120]!r}") from None
        comments = doc.get("comments") if isinstance(doc, dict) else None
        if not isinstance(comments, list):
            raise RuntimeError("shellcheck output has no comments list")
        out += [c for c in comments if isinstance(c, dict)]
    return out


def directives(root: Path, files: list[str]) -> list[dict]:
    """Every `# shellcheck disable=` line, as a finding in ShellCheck's json1 shape."""
    out = []
    for rel in files:
        try:
            text = (root / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()
        for n, line in enumerate(lines, 1):
            if _DISABLE.search(line):
                # The same finding only with the same directive above the same code: a directive moved
                # (or re-added) above another line is new, and so is a changed directive line.
                nxt = next((x.strip() for x in lines[n:] if x.strip() and not x.strip().startswith("#")), "")
                out.append({"file": rel, "line": n, "code": DISABLE_CODE, "level": "warning",
                            "fp_text": f"{line.strip()}\n{nxt}",
                            "message": "a shellcheck disable directive hides findings; fix the code instead"})
    return out


def _line_text(root: Path, rel: str, line) -> str:
    try:
        lines = (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        return lines[int(line) - 1].strip() if 0 < int(line) <= len(lines) else ""
    except (OSError, TypeError, ValueError):
        return ""


def fingerprints(root: Path, comments: list[dict]) -> list[tuple[str, int, str]]:
    """(file, code, stripped line text) per finding: what makes a finding the same one when lines move."""
    return [(str(c.get("file") or ""), int(c.get("code") or 0),
             c["fp_text"] if "fp_text" in c else _line_text(root, str(c.get("file") or ""), c.get("line")))
            for c in comments]


def classify(head_root: Path, head: list[dict], base_root: Path | None, base: list[dict] | None) -> list[bool]:
    """For each head finding: True when new. base None (no base commit): nothing is new."""
    if base is None or base_root is None:
        return [False] * len(head)
    left = Counter(fingerprints(base_root, base))
    out = []
    for fp in fingerprints(head_root, head):
        if left[fp] > 0:
            left[fp] -= 1
            out.append(False)
        else:
            out.append(True)
    return out


def _git(repo: Path, *args: str, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=False, **kw)


def export_base(repo: Path, base: str, files: list[str], dest: Path) -> list[str]:
    """The files that exist in the base commit, written under dest. Raises RuntimeError when the base
    cannot be read (never a quiet 'all new' or 'all backlog')."""
    if _git(repo, "cat-file", "-e", f"{base}^{{commit}}").returncode != 0:
        raise RuntimeError(f"the base commit {base[:12]} is not in this checkout (fetch-depth: 0)")
    present = [f for f in files if _git(repo, "cat-file", "-e", f"{base}:{f}").returncode == 0]
    if not present:
        return []
    arc = _git(repo, "archive", "--format=tar", base, "--", *present)
    if arc.returncode != 0:
        raise RuntimeError(f"git archive of the base commit failed: {arc.stderr.decode(errors='replace')[:200]}")
    tar = dest / "base.tar"
    tar.write_bytes(arc.stdout)
    with tarfile.open(tar) as t:
        for m in t.getmembers():
            if not (m.isfile() or m.isdir()) or m.name.startswith("/") or ".." in Path(m.name).parts:
                raise RuntimeError(f"unexpected entry in the base archive: {m.name[:120]}")
        t.extractall(dest / "tree", filter="data")
    tar.unlink()
    return present


def scan(repo: Path, harness_home: Path, image: str, base: str = "", run=subprocess.run) -> Outcome:
    """The HX-SHELLCHECK outcome for the checkout at repo."""
    if not image:
        return Outcome("ERROR", "no_image", detail="ACTIONLINT_IMAGE is not set (harness/bin/setup-job.sh exports it)")
    files = shell_files(repo, harness_home)
    if not files:
        return Outcome("PASS", "no_shell_files", passed=1, total=1, detail="no shell files in this repo")
    try:
        head = _docker(image, repo, files, run) + directives(repo, files)
        base_comments, base_root = None, None
        if base:
            with tempfile.TemporaryDirectory(prefix="hx-shellcheck-") as tmp:
                present = export_base(repo, base, files, Path(tmp))
                base_root = Path(tmp) / "tree"
                base_comments = (_docker(image, base_root, present, run) + directives(base_root, present)) if present else []
                new = classify(repo, head, base_root, base_comments)
        else:
            new = classify(repo, head, None, None)
    except RuntimeError as exc:
        return Outcome("ERROR", "shellcheck_did_not_run", total=len(files), detail=str(exc)[:300])
    if not head:
        return Outcome("PASS", "ok", passed=len(files), total=len(files),
                       detail=f"{len(files)} shell files, no ShellCheck finding at {SEVERITY} or above")
    n_new = sum(new)
    def rule(c):
        return "SC-disable" if c.get("code") == DISABLE_CODE else f"SC{c.get('code')}"
    findings = [{"file": c.get("file"), "line": c.get("line"), "rule": rule(c),
                 "message": ("" if is_new else "(backlog) ") + f"{rule(c)} ({c.get('level')}): {c.get('message')}"}
                for c, is_new in zip(head, new)]
    with_findings = len({c.get("file") for c in head})
    detail = (f"{len(head)} ShellCheck findings in {with_findings} of {len(files)} shell files, {n_new} new"
              + ("" if base else " (no base commit: all backlog)"))
    return Outcome("FAIL", "shellcheck_findings", passed=len(files) - with_findings, total=len(files),
                   new_findings=n_new, backlog_findings=len(head) - n_new, detail=detail, findings=findings)


def image_from_env() -> str:
    return os.environ.get("ACTIONLINT_IMAGE", "").strip()
