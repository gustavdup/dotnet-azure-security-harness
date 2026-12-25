"""The Integrity lock (beta.5, PR A): `python -P -m harnesslib.integrity lock --event FILE`.

Runs in the harness repo only, from addon-integrity-lock.yml on pull_request_target: the code is the base
branch's, and it reads the pull request only through the API (job token, read only). It never checks
out or runs head code.

  1. The commit pair (MF5, SM2): pulls/{n}.merge_commit_sha (retried while GitHub computes it; null or
     not mergeable fails closed), git/commits/{merge}: parents[1] must be the event's head sha (else
     ERROR, re-run) and parents[0] must be on the base branch.
  2. Both recursive trees (git/trees/{sha}?recursive=1; truncated fails closed). The changed paths
     matching lock_paths, and their digest: sha256 of the sorted lines "path<TAB>head blob sha".
  3. Every head workflow under .github/workflows/ (blobs read as data) against the rules no label can
     accept (SM3: workflow.unacceptable): reserved check names, checks/statuses write, a
     pull_request_target checkout of head code.
  4. Nothing locked changed and step 3 is clean: PASS.
  5. Locked paths changed: PASS only when accept.accepted(harness-integrity-change, head sha) holds
     (for Dependabot also the MF2 pin-only rule). A person's pull request may ADD a new plant fragment
     and its new script (new_fragment_paths) without the label; they are listed.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from .. import prclass as agentpr
from . import ApiError, accept, config, get, result, workflow
from .result import ERROR, FAIL, PASS, Row

CHECK_ID = "INT-LOCK"
TITLE = "Integrity files unchanged (base checked)"
MERGE_TRIES = 5
MERGE_WAIT_S = 3
DELETED = "deleted"
_USES_LINE = re.compile(r"^(\s*-?\s*uses:\s*['\"]?)([^@'\"\s]+)@([0-9a-f]{40})(['\"]?)(\s*#.*)?$")
_SAFE_SCRIPT = re.compile(r"^[a-z][a-z0-9_]*\.py$")
_NEVER_NEW = {"conftest", "sitecustomize", "usercustomize", "__init__", "run", "fakeapi"}


@dataclass
class Pair:
    merge: str
    head: str
    base: str


@dataclass
class LockReport:
    rows: list = field(default_factory=list)
    changed: list = field(default_factory=list)      # lock paths that need the label
    new_fragments: list = field(default_factory=list)  # a person's new plant files, no label needed
    digest: str = ""
    cls: str = ""
    cls_reasons: list = field(default_factory=list)
    acceptance: str = ""


def commit_pair(gh, event: dict, sleep=time.sleep) -> Pair:
    """The merge commit and its parents, checked against the event (SM2). ApiError when not usable."""
    pr = event.get("pull_request") or {}
    repo = str((event.get("repository") or {}).get("full_name") or "")
    n, head_sha = pr.get("number"), str((pr.get("head") or {}).get("sha") or "")
    base_ref = str((pr.get("base") or {}).get("ref") or "")
    last = "no merge commit: resolve conflicts"
    for attempt in range(MERGE_TRIES):
        if attempt:
            sleep(MERGE_WAIT_S)
        data = get(gh, f"/repos/{repo}/pulls/{n}")
        merge = (data or {}).get("merge_commit_sha") if isinstance(data, dict) else None
        if isinstance(data, dict) and data.get("mergeable") is False:
            raise ApiError("no merge commit: resolve conflicts (GitHub says the pull request is not mergeable)")
        if not merge:
            last = "no merge commit: resolve conflicts"
            continue
        commit = get(gh, f"/repos/{repo}/git/commits/{merge}")
        parents = [str(p.get("sha") or "") for p in (commit or {}).get("parents") or [] if isinstance(p, dict)]
        if len(parents) != 2 or parents[1] != head_sha:
            last = (f"the merge commit {merge[:12]} is not for the head {head_sha[:12]} yet (GitHub is still computing it); "
                    "re-run this check")
            continue
        cmp_ = get(gh, f"/repos/{repo}/compare/{parents[0]}...{base_ref}")
        if str((cmp_ or {}).get("status")) not in ("identical", "ahead"):
            raise ApiError(f"the merge commit's first parent {parents[0][:12]} is not on {base_ref}; re-run this check")
        return Pair(merge, head_sha, parents[0])
    raise ApiError(last)


def tree(gh, repo: str, sha: str) -> dict:
    """{path: (mode, blob sha)} of a commit's recursive tree. A truncated tree fails closed."""
    data = get(gh, f"/repos/{repo}/git/trees/{sha}", {"recursive": "1"})
    if not isinstance(data, dict) or data.get("truncated") is not False or not isinstance(data.get("tree"), list):
        raise ApiError(f"the tree of {sha[:12]} is truncated or unreadable; the lock cannot see every file")
    return {str(e["path"]): (str(e.get("mode")), str(e.get("sha"))) for e in data["tree"]
            if isinstance(e, dict) and e.get("type") in ("blob", "commit") and e.get("path")}


def blob(gh, repo: str, sha: str) -> str:
    data = get(gh, f"/repos/{repo}/git/blobs/{sha}")
    if not isinstance(data, dict) or data.get("encoding") != "base64":
        raise ApiError(f"blob {sha[:12]} is unreadable")
    return base64.b64decode(str(data.get("content") or "")).decode("utf-8", "replace")


def changed(base: dict, head: dict) -> list:
    """[(path, head blob sha or 'deleted')] for every path whose mode or blob differs."""
    return sorted((p, head[p][1] if p in head else DELETED)
                  for p in set(base) | set(head) if base.get(p) != head.get(p))


def digest(items: list) -> str:
    return hashlib.sha256("".join(f"{p}\t{s}\n" for p, s in sorted(items)).encode()).hexdigest()


def pin_only(base_text: str, head_text: str) -> bool:
    """MF2: head differs from base only in `uses:` lines that keep owner/repo[/path] and change the
    40-hex sha (and its version comment)."""
    b, h = base_text.splitlines(), head_text.splitlines()
    if len(b) != len(h) or b == h:
        return False
    for x, y in zip(b, h):
        if x == y:
            continue
        mx, my = _USES_LINE.match(x), _USES_LINE.match(y)
        if not mx or not my or mx.group(1) != my.group(1) or mx.group(2) != my.group(2) or mx.group(4) != my.group(4):
            return False
    return True


PLANTS_DIR = "harness/validate/plants/"


def _new_place(path: str, cfg: config.Config, added: set) -> bool:
    """Added (not changed), directly in a new_fragment_paths folder, spelled exactly (a `Manifest.d/` is a
    folder run.py never loads; review of #330, M2)."""
    import fnmatch
    return path in added and any(fnmatch.fnmatchcase(path, pat) and path.count("/") == pat.count("/")
                                 for pat in cfg.new_fragment_paths)


def _fragment_scripts(text: str):
    """The scripts a purely additive plant fragment names, or None when it is not one. Choice 3 exempts
    new suites only: a `known_issues` key (it can mute an existing plant) or anything else needs the label."""
    import yaml
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        return None
    if not isinstance(data, dict) or set(data) != {"suites"} or not isinstance(data["suites"], dict) or not data["suites"]:
        return None
    scripts = set()
    for body in data["suites"].values():
        if not isinstance(body, dict) or set(body) != {"script", "scenarios"} or not isinstance(body["script"], str):
            return None
        scripts.add(body["script"])
    return scripts


def _safe_new_script(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    stem = name[:-3]
    if not _SAFE_SCRIPT.match(name) or stem in _NEVER_NEW or stem in sys.stdlib_module_names:
        return False
    try:
        return importlib.util.find_spec(stem) is None
    except (ImportError, ValueError):
        return False


def new_fragments(gh, repo: str, locked: list, cfg: config.Config, added: set) -> list:
    """A person's newly added plant fragments and their scripts that need no label (S-b, Choice 3): a
    fragment that holds new suites only, each naming a script added in the same pull request; a script
    only when such a fragment names it. Anything else (known_issues, a changed row, a fragment that runs
    an existing script) needs the label. A fragment that cannot be read needs it too."""
    frags = [(p, s) for p, s in locked if p.endswith(".yml") and _new_place(p, cfg, added)]
    scripts = {p for p, _ in locked if p.endswith(".py") and _new_place(p, cfg, added) and _safe_new_script(p)}
    ok, named = [], set()
    for p, s in frags:
        try:
            names = _fragment_scripts(blob(gh, repo, s))
        except ApiError:
            names = None
        if names is None or not all(PLANTS_DIR + n in scripts for n in names):
            continue
        ok.append((p, s))
        named |= {PLANTS_DIR + n for n in names}
    return ok + [(p, s) for p, s in locked if p in named]


def judge(gh, event: dict, cfg: config.Config, sleep=time.sleep) -> LockReport:
    rep = LockReport()
    repo = str((event.get("repository") or {}).get("full_name") or "")
    try:
        pair = commit_pair(gh, event, sleep)
        base, head = tree(gh, repo, pair.base), tree(gh, repo, pair.merge)
        diff = changed(base, head)
        files = {p: blob(gh, repo, s[1]) for p, s in head.items()
                 if p.startswith(workflow.WORKFLOWS_DIR + "/") and p.count("/") == 2
                 and p.endswith((".yml", ".yaml")) and s[0] != "160000"}
    except ApiError as exc:
        rep.rows.append(Row(CHECK_ID, ERROR, str(exc)))
        return rep
    hard = workflow.unacceptable(files, central=True)
    if hard:
        rep.rows.append(Row(f"{CHECK_ID}: workflow rules", FAIL,
                            "no label can accept these; a person fixes the workflow", hard))
    rep.cls, rep.cls_reasons = agentpr.classify(event, gh)
    added = {p for p, _ in diff if p not in base}
    locked = [(p, s) for p, s in diff if config.matches(p, cfg.lock_paths)]
    if rep.cls == agentpr.PERSON:
        try:
            rep.new_fragments = new_fragments(gh, repo, locked, cfg, added)
        except ApiError:
            rep.new_fragments = []
    rep.changed = [x for x in locked if x not in rep.new_fragments]
    rep.digest = digest(rep.changed)
    if rep.new_fragments:
        rep.rows.append(Row(f"{CHECK_ID}: new plant files", PASS, "a person's new plant fragment or script (listed)",
                            [p for p, _ in rep.new_fragments]))
    if not rep.changed:
        if not hard:
            rep.rows.append(Row(CHECK_ID, PASS, "no integrity file changed"))
        return rep
    dep_ok = False
    if rep.cls == agentpr.DEPENDABOT:
        try:
            dep_ok = all(p.startswith(".github/workflows/") and p in base and s != DELETED
                         and pin_only(blob(gh, repo, base[p][1]), blob(gh, repo, s)) for p, s in rep.changed)
        except ApiError:
            dep_ok = False
    acc = accept.accepted(cfg.label_change, pair.head, gh, event, cls=(rep.cls, rep.cls_reasons), dependabot_ok=dep_ok)
    rep.acceptance = acc.line()
    paths = [f"{p} ({s[:12]})" for p, s in rep.changed]
    if acc.ok:
        rep.rows.append(Row(CHECK_ID, PASS, f"{len(paths)} integrity file(s) changed, digest {rep.digest[:16]}; {acc.line()}",
                            paths))
    else:
        rep.rows.append(Row(CHECK_ID, FAIL,
                            f"{len(paths)} integrity file(s) changed, digest {rep.digest[:16]}; {acc.line()}. A person with "
                            f"write access adds {cfg.label_change} after reading these files; a later push needs the "
                            "label again", paths))
    return rep


def summary(rep: LockReport) -> str:
    res = result.Result("lock", rep.cls or "unknown", rep.rows,
                        ([f"class: {rep.cls} ({'; '.join(rep.cls_reasons)})"] if rep.cls else [])
                        + ([f"digest: {rep.digest}"] if rep.changed else [])
                        + ([rep.acceptance] if rep.acceptance else []))
    return result.table(res, TITLE)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="harnesslib.integrity lock")
    ap.add_argument("--event", required=True)
    ap.add_argument("--config", default=None)
    ap.add_argument("--out", default=None)
    a = ap.parse_args(argv)
    if os.environ.get("GITHUB_EVENT_NAME", "pull_request_target") != "pull_request_target":
        print("::error title=Integrity lock::runs on pull_request_target only")
        return 1
    try:
        event = json.loads(Path(a.event).read_text(encoding="utf-8"))
        cfg = config.load(a.config)
    except (OSError, ValueError, config.ConfigError) as exc:
        print(f"::error title=Integrity lock::{type(exc).__name__}: {exc}"[:400])
        return 1
    from ..selfimprove import gh as ghmod
    try:
        gh = ghmod.client(token_env="GH_TOKEN", read_only=True)
    except ghmod.GitHubError:
        gh = None
    rep = judge(gh, event, cfg)
    text = summary(rep)
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(text + "\n")
    if a.out:
        result.write(result.Result("lock", rep.cls or "agent", rep.rows), a.out)
    ok = result.outcome(rep.rows) == "pass"
    if not ok:
        print(f"::error title={TITLE}::" + "; ".join(f"{r.id}: {r.status}" for r in rep.rows if r.status != PASS)[:300])
    return 0 if ok else 1
