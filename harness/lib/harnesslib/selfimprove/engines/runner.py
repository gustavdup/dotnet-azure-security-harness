"""Engine runner (plan 3.2, 4.2 to 4.4; group A2): the AI edits files in a locked-down job, a job with
no AI checks the patch and only then the harness GitHub App pushes it and opens the draft pull request.

Two jobs, two commands (workflow self-improve.yml, group W1):

    self-improve code --issue N --workdir W --out-patch P [--failure F] [--task T]
        The AI job. Read-only checkout, persist-credentials false, no GitHub write credential in its
        environment (refused before any AI call when one is there). Runs the code role in W through
        the provider, then writes the change as one patch file P and its facts P.json (base commit,
        files, hash, usage). Nothing is pushed or written to GitHub from this job.

    self-improve push --issue N --patch P --workdir W [--task T] [--meta P.json]
        The no-AI job. W is a fresh, clean checkout of the commit the patch was made on. The patch is
        checked (shape, size, paths, never_send), then the guard (botpr.guard_patch, group G1) judges
        it. Only a patch both pass is pushed: blobs, tree and commit through the Git Data API with the
        App's token, the branch created or moved forward (never forced, never outside harness-si/),
        and on the first attempt a draft pull request whose body starts with names.MARK_PR and says
        "Fixes #N". A refused patch is never pushed: the task stops with the reason.

What this engine never does: merge, approve, mark a pull request ready (the controller, C1, does
that after a green gate and the AI review), push to a branch outside harness-si/, force a branch,
or push a patch the guard has not passed. A guard that cannot run (not built, crashed) refuses.

RunnerEngine (base.Engine) runs both steps in one process for tests and plants, with the AI working
in its own checkout and the push reading a second, clean one, the way the two jobs do.
"""
from __future__ import annotations

import base64
import hashlib
import inspect
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from .. import names
from ..model import Category, RoleSpec, StopReason, Usage
from .base import Engine, EngineError, EngineRequest, EngineResult

PATCH_VERSION = 1
MAX_PATCH_BYTES = 1_000_000          # a bigger change is not a task for the loop: a person splits it
MAX_PATCH_FILES = 100
MAX_TURNS = 80                       # the code role's turn cap (the provider applies it where it can)
CODE_TIMEOUT_S = 70 * 60             # the code call's time limit: si-code's timeout-minutes (90) leaves 20 for setup
NEW_FILE_MODES = ("100644",)         # anything else (executable, symlink, submodule) is refused
COMMIT_AUTHOR_NOTE = "harness-si"

# Credentials that must never be in the AI job's environment: a child process of the same user can
# read its parent's environment, so the only GitHub credential there is the read token (and, for the
# Copilot provider, the workflow token it bills to, with copilot-requests and contents: read only).
AI_JOB_FORBIDDEN_ENV = (names.SECRET_APP_PRIVATE_KEY, names.SECRET_AGENT_TOKEN, "GH_TOKEN", "GITHUB_PAT",
                        "HARNESS_SI_APP_TOKEN")
COPILOT_ONLY_ENV = ("GITHUB_TOKEN",)

# git with nothing from the checkout's own config able to run a command
_GIT_SAFE = ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "diff.external=",
             "-c", "core.pager=cat", "-c", "credential.helper=", "-c", "core.attributesFile=/dev/null"]
# ... and no system or user config or attributes either (a filter, textconv or diff driver is a command).
_GIT_ENV = {"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_ATTR_NOSYSTEM": "1"}
# Files that can name a filter, diff or merge driver, or another repository: never in an AI patch.
_GIT_META_FILES = (".gitattributes", ".gitmodules")
_DIFF_HEADER = re.compile(r"^diff --git a/(\S+) b/(\S+)$")
_PLAIN_PATH = re.compile(r"^[A-Za-z0-9._@+\-][A-Za-z0-9._@+\-/]*$")


class Refusal(Exception):
    """The change is refused (never pushed). stop_reason is a model.StopReason value."""

    def __init__(self, stop_reason: str, details: list):
        super().__init__(f"{stop_reason}: {'; '.join(details)[:300]}")
        self.stop_reason, self.details = stop_reason, list(details)


# ---------------------------------------------------------------- small helpers


def _git(workdir, *args, check=True, input_=None, env=None) -> str:
    p = subprocess.run(["git", *_GIT_SAFE, "-C", str(workdir), *args], capture_output=True, input=input_,
                       env={**os.environ, **_GIT_ENV, **(env or {})}, check=False)
    if check and p.returncode != 0:
        raise EngineError(f"git {args[0]} failed: {p.stderr.decode(errors='replace').strip()[:200]}")
    return p.stdout.decode(errors="replace")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _one_line(value, limit: int = 120) -> str:
    """Issue title for a pull request title: sanitize.text (A1) when built, else a plain cut."""
    try:
        from .. import sanitize
        return sanitize.text(value, limit)
    except (NotImplementedError, AttributeError, ImportError):
        v = re.sub(r"[\x00-\x1f\x7f<>@`]+", " ", str(value or ""))
        return re.sub(r"\s+", " ", v).strip()[:limit]


def _secrets_in(value: str) -> list:
    try:
        from .. import sanitize
        return list(sanitize.secrets_in(value))
    except (NotImplementedError, AttributeError, ImportError):
        return []


# ---------------------------------------------------------------- the AI job: environment and checkout


def ai_job_problems(env: dict, workdir, provider: str) -> list:
    """Why this job may not run the AI (empty: it may). A write credential in the environment, or
    credentials persisted in the checkout (actions/checkout without persist-credentials: false)."""
    out = [f"{n} is set in the AI job" for n in AI_JOB_FORBIDDEN_ENV if str(env.get(n, "")).strip()]
    if provider != "copilot":
        out += [f"{n} is set in the AI job (only the copilot provider needs it)" for n in COPILOT_ONLY_ENV
                if str(env.get(n, "")).strip()]
    cfg = _git(workdir, "config", "--local", "--includes", "--list", check=False).lower()
    for line in cfg.splitlines():
        key, _, value = line.partition("=")
        if key.startswith(("include.", "includeif.")):
            out.append("the checkout's git config includes another file (where checkout keeps credentials)")
        elif key.startswith("http.") and key.endswith(".extraheader"):
            out.append("the checkout keeps a credential (http extraheader): use persist-credentials: false")
        elif key.startswith("credential.") and value.strip():
            out.append("the checkout has a credential helper configured")
        elif key.startswith("remote.") and key.endswith(".url") and re.search(r"//[^/@]+@", value):
            out.append("a remote URL carries a credential")
    return sorted(set(out))


def clean_git_dir(workdir) -> Path:
    """A copy of the checkout's .git, taken before the AI call, in a folder the agent container never sees.
    extract_patch reads the working tree with it, never with the .git the AI's commands could reach."""
    src = Path(workdir) / ".git"
    if src.is_symlink() or not src.is_dir():
        raise EngineError(f"{src} is not a plain git folder")
    dst = Path(tempfile.mkdtemp(prefix="si-git-")) / "git"
    shutil.copytree(src, dst, symlinks=True)
    return dst


# Empty files Claude Code's command sandbox (bubblewrap) creates at the top of a writable working folder, to
# mount over (its deny list); they stay after the call. Never part of a change: removed when new and empty.
_SANDBOX_PLACEHOLDERS = re.compile(r"^(\.env(\..+)?|\.gitmodules|\.npmrc|\.yarnrc(\.yml)?|bunfig\.toml|package\.json|"
                                   r"package-lock\.json|pnpm-lock\.yaml|yarn\.lock)$")


def drop_sandbox_placeholders(workdir, before: set) -> list:
    """Remove the command sandbox's empty placeholder files that were not there before the call."""
    out = []
    for f in Path(workdir).iterdir():
        if (f.name not in before and _SANDBOX_PLACEHOLDERS.match(f.name) and not f.is_symlink() and f.is_file()
                and f.stat().st_size == 0):
            f.unlink()
            out.append(f.name)
    return sorted(out)


def _nested_git(workdir: Path) -> list:
    """Paths below the work tree named .git (another repository), the top one excepted. Symlinks not followed."""
    out = []
    for root, dirs, files in os.walk(workdir, followlinks=False):
        here = Path(root)
        for n in [*dirs, *files]:
            if n.lower() == ".git" and here != workdir:
                out.append(str((here / n).relative_to(workdir)))
        dirs[:] = [d for d in dirs if not (here == workdir and d == ".git")]
    return out


def extract_patch(workdir, base_sha: str, out_patch, keep=(), git_dir=None) -> dict:
    """The change in the working tree (committed or not) against base_sha, as one text patch.
    keep: paths put back to base_sha first (files withheld from the AI, never part of a change).
    git_dir: the clean copy of .git (clean_git_dir); git runs with it, with no hook, fsmonitor, filter,
    textconv or external diff, and no system or user config."""
    workdir = Path(workdir)
    nested = _nested_git(workdir)
    if nested:
        raise EngineError(f"the working tree holds another git repository ({', '.join(nested[:3])}): refused")
    gd = Path(git_dir) if git_dir else workdir / ".git"
    pin = [f"--git-dir={gd}", f"--work-tree={workdir}"]
    present = set(_git(workdir, *pin, "ls-tree", "-r", "--name-only", base_sha).splitlines())
    restore = [p for p in keep if p in present]
    if restore:
        _git(workdir, *pin, "checkout", base_sha, "--", *restore)
    _git(workdir, *pin, "add", "-A")
    raw = subprocess.run(["git", *_GIT_SAFE, "-C", str(workdir), *pin, "diff", "--cached", "--binary", "--full-index",
                          "--no-renames", "--no-ext-diff", "--no-textconv", "--no-color", base_sha],
                         capture_output=True, check=False, env={**os.environ, **_GIT_ENV})
    if raw.returncode != 0:
        raise EngineError(f"git diff failed: {raw.stderr.decode(errors='replace')[:200]}")
    Path(out_patch).write_bytes(raw.stdout)
    files = [m.group(2) for m in (_DIFF_HEADER.match(x) for x in raw.stdout.decode(errors="replace").splitlines()) if m]
    return {"version": PATCH_VERSION, "base_sha": base_sha, "patch_sha256": _sha256(raw.stdout),
            "bytes": len(raw.stdout), "files": files}


# ---------------------------------------------------------------- the push job: the patch's shape


@dataclass
class PatchFile:
    path: str
    action: str          # add | modify | delete
    mode: str = ""       # the new file's mode (add only)


def parse_patch(raw: bytes, never_send=None) -> list:
    """The files a patch changes. Raises Refusal (patch_refused) for anything the runner never
    pushes, whatever the guard says: binary content, renames or copies, mode changes, symlinks or
    submodules, paths that are not plain repo paths or point into .git, files withheld from the AI
    (settings data.never_send), a patch too big. The guard (G1) then judges paths and weakening."""
    bad: list = []
    if not raw.strip():
        raise Refusal(StopReason.NO_CHANGE.value, ["the patch is empty: the AI changed no file"])
    if len(raw) > MAX_PATCH_BYTES:
        raise Refusal(StopReason.PATCH_REFUSED.value, [f"the patch is {len(raw)} bytes (at most {MAX_PATCH_BYTES})"])
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Refusal(StopReason.PATCH_REFUSED.value, ["the patch is not UTF-8 text"]) from None
    files: list = []
    cur: PatchFile | None = None
    for line in text.splitlines():
        if line.startswith("diff --git "):
            m = _DIFF_HEADER.match(line)
            if not m or m.group(1) != m.group(2):
                bad.append(f"not a plain path pair: {line[11:91]!r}")
                cur = None
                continue
            cur = PatchFile(m.group(2), "modify")
            files.append(cur)
            continue
        if cur is None:
            continue
        if line.startswith("new file mode "):
            cur.action, cur.mode = "add", line.rsplit(" ", 1)[1]
            if cur.mode not in NEW_FILE_MODES:
                bad.append(f"{cur.path}: new file mode {cur.mode} (only plain files)")
        elif line.startswith("deleted file mode "):
            cur.action = "delete"
            if line.rsplit(" ", 1)[1] not in ("100644", "100755"):
                bad.append(f"{cur.path}: deletes a symlink or submodule")
        elif line.startswith(("old mode ", "new mode ")):
            bad.append(f"{cur.path}: changes a file mode")
        elif line.startswith(("rename from ", "rename to ", "copy from ", "copy to ", "similarity index ")):
            bad.append(f"{cur.path}: a rename or copy")
        elif line.startswith(("GIT binary patch", "Binary files ")):
            bad.append(f"{cur.path}: binary content")
        elif line.startswith("index ") and line.rstrip().endswith((" 120000", " 160000")):
            bad.append(f"{cur.path}: a symlink or submodule")
    if not files and not bad:
        bad.append("the patch names no file")
    if len(files) > MAX_PATCH_FILES:
        bad.append(f"the patch changes {len(files)} files (at most {MAX_PATCH_FILES})")
    seen = set()
    for f in files:
        p = f.path
        parts = p.split("/")
        if (not _PLAIN_PATH.match(p) or p.startswith("/") or p.endswith("/") or "//" in p
                or any(x in ("", ".", "..") for x in parts) or any(x.lower() == ".git" for x in parts)):
            bad.append(f"{p!r}: not a plain repo path")
        if parts[-1].lower() in _GIT_META_FILES:
            bad.append(f"{p}: git attributes or submodules (can name a filter or driver): a person changes it")
        if p in seen:
            bad.append(f"{p}: named twice")
        seen.add(p)
        if never_send is not None and never_send(p):
            bad.append(f"{p}: a file withheld from the AI (data.never_send)")
    hits = _secrets_in("\n".join(x[1:] for x in text.splitlines() if x.startswith("+") and not x.startswith("+++")))
    if hits:
        bad.append(f"the change adds what looks like a secret ({', '.join(sorted(set(hits)))[:100]})")
    if bad:
        raise Refusal(StopReason.PATCH_REFUSED.value, bad)
    return files


def guard(workdir, patch_path, category: str, harness_repo: bool, go_ahead: bool,
          editable_workflow_kinds: tuple = (), plan_paths: tuple = (), task_added: tuple = (),
          ref_root=None) -> None:
    """botpr.guard_patch (group G1). Refusal when it refuses, and when it cannot run at all.
    task_added: the files the task's own earlier attempts added (task_added_files, SI-10).
    ref_root: the default branch commit's workflows (base_workflows_tree, SEC5-2)."""
    try:
        from ... import botpr
        fn = botpr.guard_patch
        kw = {"editable_workflow_kinds": tuple(editable_workflow_kinds)}
        params = inspect.signature(fn).parameters
        if "plan_paths" in params:
            kw["plan_paths"] = tuple(plan_paths)
        if task_added and "task_added" in params:
            kw["task_added"] = tuple(task_added)
        if ref_root is not None:
            kw["ref_root"] = str(ref_root)
        verdict = fn(str(workdir), str(patch_path), category, bool(harness_repo), bool(go_ahead), **kw)
    except NotImplementedError:
        raise Refusal(StopReason.PATCH_REFUSED.value, ["the guard is not built: nothing is pushed unchecked"]) from None
    except Exception as exc:  # noqa: BLE001 - a guard that crashes refuses (fail closed)
        raise Refusal(StopReason.PATCH_REFUSED.value, [f"the guard could not run ({type(exc).__name__})"]) from None
    if not getattr(verdict, "ok", False):
        reason = str(getattr(verdict, "reason", "") or "")
        stop = reason if reason in (StopReason.PROTECTED_PATH.value, StopReason.OUTSIDE_CATEGORY.value,
                                    StopReason.CHECK_WEAKENED.value) else StopReason.PATCH_REFUSED.value
        raise Refusal(stop, [str(d)[:200] for d in (getattr(verdict, "details", None) or [reason or "refused"])][:10])


def new_contents(workdir, patch_path, files: list) -> dict:
    """path -> bytes (None: deleted) after the patch, applied to a copy of the changed files only."""
    work = Path(tempfile.mkdtemp(prefix="runner-apply-"))
    try:
        top = Path(workdir).resolve()
        for f in files:
            src = Path(workdir) / f.path
            if not src.resolve().is_relative_to(top) and (src.exists() or src.is_symlink()):
                raise Refusal(StopReason.PATCH_REFUSED.value, [f"{f.path}: leads outside the checkout (a symlink)"])
            if f.action != "add":
                if src.is_symlink() or not src.is_file():
                    raise Refusal(StopReason.PATCH_REFUSED.value, [f"{f.path}: not a plain file in the checkout"])
                (work / f.path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, work / f.path)
            elif src.exists() or src.is_symlink():
                raise Refusal(StopReason.PATCH_REFUSED.value, [f"{f.path}: added but already in the checkout"])
        subprocess.run(["git", "init", "-q", str(work)], capture_output=True, check=True)
        p = subprocess.run(["git", *_GIT_SAFE, "-C", str(work), "apply", "--whitespace=nowarn",
                            str(Path(patch_path).resolve())], capture_output=True, check=False,
                           env={**os.environ, **_GIT_ENV})
        if p.returncode != 0:
            raise Refusal(StopReason.PATCH_REFUSED.value,
                          [f"the patch does not apply to the checkout: {p.stderr.decode(errors='replace')[:200]}"])
        out = {}
        for f in files:
            dst = work / f.path
            out[f.path] = None if f.action == "delete" else dst.read_bytes()
        return out
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------- GitHub: refs, commit, pull request


def _ref_path(repo: str, branch: str) -> str:
    return f"/repos/{repo}/git/ref/heads/{branch}"


def branch_head(gh, repo: str, branch: str) -> str | None:
    from ..gh import GitHubError
    try:
        return str(((gh.request("GET", _ref_path(repo, branch)) or {}).get("object") or {}).get("sha") or "") or None
    except GitHubError as exc:
        if exc.status == 404:
            return None
        raise


def task_pr(gh, repo: str, branch: str, issue_number: int) -> dict | None:
    """The open draft pull request of this task on this branch (body's first line names.MARK_PR)."""
    owner = repo.split("/", 1)[0]
    mark = names.MARK_PR.format(issue=int(issue_number))
    for pr in gh.paginate(f"/repos/{repo}/pulls", {"state": "open", "head": f"{owner}:{branch}"}):
        if str((pr.get("head") or {}).get("ref", "")) == branch and (pr.get("body") or "").split("\n", 1)[0].strip() == mark:
            return pr
    return None


def check_branch(branch: str) -> str:
    """Engine runner pushes only to harness-si/ (never copilot/, never anything else)."""
    if (not isinstance(branch, str) or not branch.startswith(names.BRANCH_PREFIX)
            or not re.fullmatch(r"harness-si/[a-z0-9][a-z0-9-]{0,60}", branch)):
        raise EngineError(f"engine runner pushes only to {names.BRANCH_PREFIX}<issue>-<slug>, not {branch!r}")
    return branch


def file_modes(workdir, paths: list) -> dict:
    out = {}
    for line in _git(workdir, "ls-files", "-s", "--", *paths).splitlines() if paths else []:
        meta, _, path = line.partition("\t")
        out[path] = meta.split(" ", 1)[0]
    return out


def commit_and_push(gh, repo: str, branch: str, parent: str, contents: dict, modes: dict, message: str,
                    create: bool) -> str:
    """Blobs, one tree on the parent's tree, one commit, then the ref: created, or moved forward
    from parent only (force false: GitHub refuses when the branch moved meanwhile)."""
    parent_commit = gh.request("GET", f"/repos/{repo}/git/commits/{parent}") or {}
    base_tree = str((parent_commit.get("tree") or {}).get("sha") or "")
    if not base_tree:
        raise EngineError(f"commit {parent[:12]} has no tree")
    tree = []
    for path in sorted(contents):
        data = contents[path]
        if data is None:
            tree.append({"path": path, "mode": modes.get(path, "100644"), "type": "blob", "sha": None})
            continue
        blob = gh.request("POST", f"/repos/{repo}/git/blobs",
                          {"content": base64.b64encode(data).decode(), "encoding": "base64"}) or {}
        tree.append({"path": path, "mode": modes.get(path, "100644"), "type": "blob", "sha": blob["sha"]})
    new_tree = gh.request("POST", f"/repos/{repo}/git/trees", {"base_tree": base_tree, "tree": tree}) or {}
    commit = gh.request("POST", f"/repos/{repo}/git/commits",
                        {"message": message, "tree": new_tree["sha"], "parents": [parent]}) or {}
    sha = str(commit["sha"])
    if create:
        gh.request("POST", f"/repos/{repo}/git/refs", {"ref": f"refs/heads/{branch}", "sha": sha})
    else:
        gh.request("PATCH", f"/repos/{repo}/git/refs/heads/{branch}", {"sha": sha, "force": False})
    return sha


def pr_body(issue_number: int, attempt: int, spec: RoleSpec | None, honoured: dict, files: list,
            supersedes: int | None = None, start_sha: str = "") -> str:
    n = int(issue_number)
    lines = [names.MARK_PR.format(issue=n), f"Fixes #{n}", ""]
    if supersedes:
        lines += [f"Supersedes #{int(supersedes)}: this branch starts at Dependabot's commit {start_sha[:12]} and adds "
                  "the fix on top, so the update itself is exactly Dependabot's. When this merges, the Dependabot "
                  "pull request is closed.", ""]
    lines += [
             "Draft pull request opened by the harness (engine runner). The full gate runs on every attempt; "
             "the harness marks it ready only when the gate is green and the AI review passed. "
             "A person reviews and merges it; the harness never approves or merges.", ""]
    if spec is not None:
        not_honoured = [k for k in ("model", "effort") if not honoured.get(k, True)]
        lines.append(f"Code role: provider {spec.provider}, model {spec.model}, effort {spec.effort}"
                     + (f" ({', '.join(not_honoured)} not honoured)" if not_honoured else "") + ".")
    lines.append(f"Attempt {int(attempt)}: {len(files)} file(s) changed.")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- facts the push job reads from GitHub


def _writers(env: dict) -> frozenset:
    extra = [x.strip() for x in str(env.get("HARNESS_SI_WRITER_LOGINS", "")).split(",") if x.strip().endswith("[bot]")]
    return frozenset({"github-actions[bot]", *extra})


class TaskNotWorking(EngineError):
    """The task is not being worked on (stopped, done or never started): nothing is pushed or written."""


class PushBlocked(EngineError):
    """The push could not go ahead because a branch or the checkout is not where the attempt started (the
    default branch, a Dependabot pull request or the task branch moved; a head that cannot be read). Not a
    guard refusal: the task stops as push_blocked, no SI-1 alert, and a go-ahead retries (FIX5-7)."""


class BranchMoved(EngineError):
    """The task branch is no longer at the commit this attempt started from (a newer attempt, a re-run of
    an old run, or a person's commit): nothing is pushed and the task keeps its state (SI3-3)."""


def require_working(gh, repo: str, issue_number: int, issue: dict, env: dict) -> None:
    """Push only for a task the harness is working on (SI-16): no harness-working label a person put on,
    of the harness's start, resume, stop and done records the newest is a start or resume, nothing
    ghfacts.advance_refusal refuses (FR12-4); and no newer run
    took the task over (FIX4-6). A re-run of an old run (its old start artifact) pushes nothing."""
    from .. import ghfacts
    labels = [lb["name"] if isinstance(lb, dict) else str(lb) for lb in issue.get("labels") or []]
    recs = ghfacts.records(gh, repo, int(issue_number), _writers(env))
    if ghfacts.unacked(recs) or ghfacts.unverified(recs):
        # A harness record comment was edited after it was written, or GitHub could not say (R2): not
        # trusted, nothing is pushed.
        raise TaskNotWorking(f"#{issue_number} has a harness record comment that was edited after it was written "
                             "(or whether it was could not be read)")
    events = ghfacts.label_events(gh, repo, int(issue_number))
    working = ghfacts.last_labeled(events, names.LABEL_WORKING)
    if names.LABEL_WORKING in labels and str(((working or {}).get("actor") or {}).get("login", "")) not in _writers(env):
        # Only the harness puts harness-working on (with its start or resume record; R2).
        err = TaskNotWorking(f"#{issue_number}: {names.LABEL_WORKING} was put on by someone other than the harness")
        err.label_by = str(((working or {}).get("actor") or {}).get("login", "")) or "unknown"
        err.label_at = str((working or {}).get("created_at") or "")
        raise err
    # The records decide, not the labels (FR12-4): with harness-working taken off by a person the task is
    # still worked on, as the judge and the code role read it (one rule for every job, no AI call wasted).
    newest = ghfacts.last(recs, "start", "resume", "stop", "done")
    if newest is None or newest.kind not in ("start", "resume"):
        state = newest.kind if newest else "no start record"
        raise TaskNotWorking(f"#{issue_number} is not being worked on ({state})")
    # The same check as every other step that moves a task on (FR12-4): a stop in effect, no work since a
    # re-plan, or a record the label timeline says was deleted.
    why = ghfacts.advance_refusal(recs, events, labels, _writers(env))
    if why:
        raise TaskNotWorking(f"#{issue_number} may not move on ({why})")
    # A task that is working, but under a newer workflow run (a resume, a judged attempt or a review
    # written by a later run): this run is an old one, re-run or late, and pushes and stops nothing (FIX4-6).
    this = ghfacts.run_id(env)
    newer = ghfacts.newest_run(recs)
    if this and newer > int(this):
        raise TaskNotWorking(f"#{issue_number} is being worked on under a newer run ({newer}); this run ({this}) is an old one")


WORKING_NOTICE = "The harness pushed nothing:"


def _working_label_notice(gh, repo: str, issue_number: int, exc) -> None:
    """Say once on the issue why nothing was pushed when a person put harness-working on (R2): only the
    harness puts it on, with its start or resume record. Best effort; the refusal holds either way."""
    who = getattr(exc, "label_by", "")
    if not who:
        return
    try:
        since = ghfacts_parse(getattr(exc, "label_at", ""))
        for c in gh.paginate(f"/repos/{repo}/issues/{issue_number}/comments"):
            if str(c.get("body") or "").startswith(WORKING_NOTICE) and (since is None or
                                                                       (ghfacts_parse(c.get("created_at")) or since) >= since):
                return
        from ..issues import code_span
        gh.request("POST", f"/repos/{repo}/issues/{issue_number}/comments", {"body": (
            f"{WORKING_NOTICE} the label `{names.LABEL_WORKING}` was put on by {code_span(who, 60)}, not by the harness. "
            f"Only the harness puts it on, with its start or resume record. To go on, take the label off; a person "
            f"allowed to give the go-ahead then adds `{names.LABEL_GO_AHEAD}` (the harness may first record the "
            "run that stopped as stranded).")})
    except Exception as exc2:  # noqa: BLE001 - the notice is best effort
        print(f"note: no notice written ({type(exc2).__name__})", file=sys.stderr)


def ghfacts_parse(value):
    from .. import ghfacts
    return ghfacts.parse_time(value)


def task_facts(gh, repo: str, issue_number: int, env: dict) -> dict:
    """The task issue as the push job trusts it: written by the harness, open, one category label a
    harness identity applied. An unproven category is "" (the guard's strictest set)."""
    issue = gh.request("GET", f"/repos/{repo}/issues/{int(issue_number)}") or {}
    writers = _writers(env)
    labels = [lb["name"] if isinstance(lb, dict) else str(lb) for lb in issue.get("labels") or []]
    if ("pull_request" in issue or names.LABEL_TASK not in labels
            or str((issue.get("user") or {}).get("login", "")) not in writers
            or names.fingerprint_from_body(issue.get("body", "")) is None):
        raise EngineError(f"#{issue_number} is not a self-improvement task issue written by the harness")
    if issue.get("state") != "open":
        raise EngineError(f"#{issue_number} is closed")
    present = [lb[len(names.CATEGORY_LABEL_PREFIX):] for lb in labels if lb.startswith(names.CATEGORY_LABEL_PREFIX)
               and lb[len(names.CATEGORY_LABEL_PREFIX):] in names.CATEGORIES]
    category = ""
    if len(present) == 1:
        label = names.category_label(present[0])
        last = None
        for e in gh.paginate(f"/repos/{repo}/issues/{int(issue_number)}/timeline"):
            if e.get("event") in ("labeled", "unlabeled") and (e.get("label") or {}).get("name") == label:
                last = e if e["event"] == "labeled" else None
        if last and str((last.get("actor") or {}).get("login", "")) in writers:
            category = present[0]
    return {"issue": issue, "category": category, "title": str(issue.get("title") or ""),
            "fingerprint": names.fingerprint_from_body(issue.get("body", ""))}


def go_ahead(gh, repo: str, issue_number: int, settings) -> bool:
    """A person's go-ahead (goahead.check, group C1). Unknown counts as none (the stricter answer)."""
    try:
        from .. import goahead
        return bool(goahead.check(gh, repo, int(issue_number), settings).valid)
    except Exception:  # noqa: BLE001 - not built, or unreadable: no go-ahead
        return False


def plan_paths(issue_body: str) -> tuple:
    try:
        from ... import botpr
        return tuple(botpr.plan_paths_from_body(issue_body))
    except Exception:  # noqa: BLE001 - G1 not built: no plan paths (harness-fix then changes nothing)
        return ()


def record_usage(gh, repo: str, issue_number: int, usage: Usage, attempt: int, notes: list) -> None:
    """ghfacts.record_usage (C1): the per-issue budget and the spend limits count it."""
    try:
        from .. import ghfacts
        ghfacts.record_usage(gh, repo, int(issue_number), usage, "code", int(attempt))
    except (NotImplementedError, AttributeError, ImportError):
        notes.append("usage not recorded: ghfacts.record_usage is not built")


def stop_task(gh, repo: str, issue_number: int, reason: str, details: list, notes: list, settings=None) -> None:
    """A refused patch stops the task: the controller's handoff (controller.stop_task: stop record,
    harness-needs-human, assignment, status, rows); if that cannot run, a stop record and the label."""
    from .. import config as _config
    try:
        from .. import controller
        controller.stop_task(gh, repo, int(issue_number), reason, details, settings=settings)
        return
    except _config.SwitchedOff:
        raise
    except Exception as exc:  # noqa: BLE001 - the plain stop below still hands the task to a person
        notes.append(f"controller handoff failed ({type(exc).__name__}: {_one_line(str(exc), 200)}): plain stop record")
    text = (f"The harness stopped this task: the change was refused before it was pushed ({reason}). "
            "Nothing was pushed. A person takes over.")
    detail = "\n".join(f"- {_one_line(d, 200)}" for d in details[:10])
    try:
        from .. import ghfacts
        ghfacts.record(gh, repo, int(issue_number), "stop", text + ("\n\n" + detail if detail else ""),
                       reason=reason, stage="push")
    except (NotImplementedError, AttributeError, ImportError):
        gh.request("POST", f"/repos/{repo}/issues/{int(issue_number)}/comments",
                   {"body": text + ("\n\n" + detail if detail else "")})
        notes.append("stop written as a plain comment: ghfacts.record is not built")
    gh.request("POST", f"/repos/{repo}/issues/{int(issue_number)}/labels", {"labels": [names.LABEL_NEEDS_HUMAN]})
    from ..gh import GitHubError
    try:
        gh.request("DELETE", f"/repos/{repo}/issues/{int(issue_number)}/labels/{names.LABEL_WORKING}")
    except GitHubError as exc:
        if exc.status != 404:
            raise


# ---------------------------------------------------------------- the two steps, as functions


@dataclass
class CodeOutcome:
    patch_path: str
    meta: dict
    usage: Usage = field(default_factory=Usage)
    honoured: dict = field(default_factory=lambda: {"model": True, "effort": True})
    notes: list = field(default_factory=list)
    refused: str = ""


def _instructions(task: dict) -> str:
    """Harness-written instructions: A1's fixed code prompt with harness-checked facts only."""
    from .. import roles
    from ..model import Signal
    signal = Signal.from_dict(task["signal"]) if task.get("signal") else None
    try:
        return roles.instructions("code", roles.facts(signal, task))
    except (ValueError, KeyError) as exc:
        raise EngineError(f"task file: {str(exc)[:200]}") from None


def code_data(task: dict, failure: str = "") -> dict:
    """The quoted data the code role gets: the issue as GitHub has it, without the earlier plans a
    re-plan kept (SI-13: the code role follows the current plan only), the plan, the failure summary."""
    from ..replan import without_history
    issue = task.get("issue") or {}
    data = {"issue": {"title": str(issue.get("title") or ""), "body": without_history(str(issue.get("body") or ""))}}
    if task.get("plan"):
        data["plan"] = str(task["plan"])
    if failure:
        data["failure"] = str(failure)
    return data


ANSWER_CHARS = 300


def one_line_reason(exc) -> str:
    from .. import sanitize
    return sanitize.text(str(exc), 160)


def answer_line(text) -> str:
    """The AI's final answer as one safe line for a stop record: no mention, tag or markup (sanitize.text),
    at most ANSWER_CHARS characters, and nothing when it holds anything like a secret."""
    from .. import sanitize
    t = sanitize.text(str(text or ""), ANSWER_CHARS)
    return "" if _secrets_in(t) or _secrets_in(str(text or "")) else t


def run_code(settings, provider, workdir, task: dict, out_patch, failure: str = "",
             env: dict | None = None) -> CodeOutcome:
    """The AI job: checks, the code role in workdir, the patch and its facts (out_patch + ".json")."""
    from ..providers import ProviderError, RoleCall
    env = os.environ if env is None else env
    workdir = Path(workdir)
    spec = settings.role("code")
    notes: list = []
    if spec.engine != "runner":
        raise EngineError(f"the code role's engine is {spec.engine!r}, not runner")
    problems = ai_job_problems(env, workdir, spec.provider)
    if problems:
        raise EngineError("the AI job is not locked down: " + "; ".join(problems))
    if _git(workdir, "status", "--porcelain").strip():
        raise EngineError("the checkout is not clean before the AI runs")
    base_sha = _git(workdir, "rev-parse", "HEAD").strip()
    clean = clean_git_dir(workdir)
    meta_base = {"version": PATCH_VERSION, "issue": int(task.get("issue_number") or 0),
                 "attempt": int(task.get("attempt") or 1), "base_sha": base_sha, "provider": spec.provider,
                 "model": spec.model, "effort": spec.effort}
    if not settings.data_approved:
        return CodeOutcome("", {**meta_base, "refused": StopReason.DATA_NOT_APPROVED.value}, notes=notes,
                           refused=StopReason.DATA_NOT_APPROVED.value)
    withheld = [p for p in _git(workdir, "ls-files").splitlines() if settings.never_send(p)]
    for p in withheld:
        (workdir / p).unlink(missing_ok=True)
    instructions = _instructions(task)
    data = code_data(task, failure)
    # Outside content (the issue as GitHub has it, the gate's failure output) is screened before the
    # call, as roles.call_data does for the text roles (beta.5 INT-UNICODE and INT-PHRASES).
    from ..roles import ai_hidden_hit, issue_outside, outside_hit
    hit = (outside_hit({"issue": issue_outside(data.get("issue") or {}), "failure output": data.get("failure")})
           or ai_hidden_hit({"issue": data.get("issue") or {}, "plan": data.get("plan") or ""}))
    if hit:
        _git(workdir, "checkout", "--", ".", check=False)
        return CodeOutcome("", {**meta_base, "refused": StopReason.INJECTION_SUSPECTED.value}, notes=notes + [
            f"outside content held {hit}: nothing was sent"], refused=StopReason.INJECTION_SUSPECTED.value)
    prompt = instructions + "\n" + json.dumps(data, sort_keys=True)
    if _secrets_in(prompt):
        _git(workdir, "checkout", "--", ".", check=False)
        return CodeOutcome("", {**meta_base, "refused": StopReason.DATA_NOT_APPROVED.value}, notes=notes + [
            "a secret was found in the prompt: nothing was sent"], refused=StopReason.DATA_NOT_APPROVED.value)
    limits = settings.issue_limits(task.get("category") or Category.HARNESS_FIX.value)
    budget = task.get("budget_left_usd")
    budget = float(budget) if isinstance(budget, (int, float)) and not isinstance(budget, bool) else limits.budget_usd
    if budget <= 0:
        # Nothing left of the per-issue budget: no call (a cap of 0 would mean "no cap" to a provider).
        _git(workdir, "checkout", "--", ".", check=False)
        return CodeOutcome("", {**meta_base, "refused": StopReason.LIMIT_BUDGET.value}, notes=notes + [
            "the per-issue AI budget is used up: no call was made"], refused=StopReason.LIMIT_BUDGET.value)
    before = {f.name for f in workdir.iterdir()}
    call = RoleCall(role="code", instructions=instructions, data=data, output_schema=None, tools="code",
                    workdir=str(workdir), max_budget_usd=max(budget, 0.0), max_turns=MAX_TURNS,
                    timeout_s=CODE_TIMEOUT_S)
    try:
        out = provider.run(spec, call)
    except ProviderError as exc:
        limit = getattr(exc, "limit", "")
        if not limit:
            raise EngineError(f"provider {spec.provider}: {str(exc)[:200]}") from None
        # The call reached its turn or time limit (FIX5-10): the edits it made are in the working tree.
        # With a change, it is pushed as this attempt and the gate judges it (a red gate asks for a fix
        # as usual); with none, the task stops as before. The spend is not reported: it is estimated at
        # the call's whole cap where the provider counts USD, never as nothing.
        drop_sandbox_placeholders(workdir, before)
        meta = extract_patch(workdir, base_sha, out_patch, keep=withheld, git_dir=clean)
        if not meta.get("files"):
            raise EngineError(f"provider {spec.provider}: {str(exc)[:200]} (no file changed)") from None
        from ..providers.base import RoleOutput
        counts = bool(getattr(provider, "counts_usd", True))
        out = RoleOutput(text="", usage=Usage(usd=float(call.max_budget_usd) if counts else 0.0, estimated=True),
                         honoured=dict(provider.honours(spec)) if hasattr(provider, "honours") else {},
                         notes=[f"the code call reached its {limit} limit ({one_line_reason(exc)}): the edits made up "
                                "to then are pushed as this attempt and the full gate judges them"])
        print(f"code: {out.notes[0]}", file=sys.stderr)
    drop_sandbox_placeholders(workdir, before)
    meta = extract_patch(workdir, base_sha, out_patch, keep=withheld, git_dir=clean)
    meta.update({k: v for k, v in meta_base.items() if k != "base_sha"})
    if not meta.get("files"):
        # No file changed: keep why, from the role's own final words (one line, made safe, no secret),
        # for the no_change stop a person reads (L47-3).
        meta["answer"] = answer_line(out.text)
        print(f"code: the AI changed no file. Its answer: {meta['answer'] or '(none)'}", file=sys.stderr)
    meta.update(usage=vars(out.usage), honoured=dict(out.honoured), notes=list(out.notes) + notes,
                prompt_sha256=_sha256(prompt.encode()), prompt_bytes=len(prompt.encode()))
    Path(str(out_patch) + ".json").write_text(json.dumps(meta, indent=1, sort_keys=True))
    return CodeOutcome(str(out_patch), meta, out.usage, dict(out.honoured), notes + list(out.notes))


@dataclass
class PushOutcome:
    pushed: bool
    branch: str = ""
    head_sha: str = ""
    pr_number: int | None = None
    created_pr: bool = False
    refused: str = ""
    details: list = field(default_factory=list)
    files: list = field(default_factory=list)
    notes: list = field(default_factory=list)


def resolve_parent(gh, repo: str, branch: str, issue_number: int, base_sha: str = "",
                   dependabot_pr: int | None = None) -> tuple[str, bool, dict | None]:
    """(parent commit, create the branch?, the task's open pull request). An existing branch must
    belong to this task's pull request; a first attempt starts at the default branch's head, or for
    a dependency fix at the Dependabot pull request's head commit (checked on GitHub)."""
    head = branch_head(gh, repo, branch)
    if head:
        pr = task_pr(gh, repo, branch, issue_number)
        if pr is None:
            raise EngineError(f"{branch} exists but has no open pull request for #{issue_number}")
        return head, False, pr
    if dependabot_pr:
        dep = gh.request("GET", f"/repos/{repo}/pulls/{int(dependabot_pr)}") or {}
        if str((dep.get("user") or {}).get("login", "")) != "dependabot[bot]" or dep.get("state") != "open":
            raise EngineError(f"#{dependabot_pr} is not an open Dependabot pull request")
        sha = str((dep.get("head") or {}).get("sha") or "")
        if base_sha and base_sha != sha:
            raise PushBlocked(f"#{dependabot_pr} moved: its head is not {base_sha[:12]}")
        return sha, True, None
    default = str((gh.request("GET", f"/repos/{repo}") or {}).get("default_branch") or "")
    sha = branch_head(gh, repo, default) if default else None
    if not sha:
        raise PushBlocked("the default branch's head could not be read")
    return sha, True, None


def _moved(gh, repo: str, branch_head: str, what: str, issue_number: int | None = None) -> EngineError:
    """The task branch (it exists, with this task's open pull request) is not where this attempt started.
    When its head is the harness's own commit for this task (a newer attempt, or this run is a re-run of
    an old one) that newer run owns the task and its pull request's gate runs: BranchMoved, no stop
    (SI3-3). Anything else (a person's commit, another task's commit, a head that cannot be read) stops
    the task (SI-16). Never used for a first attempt: there the branch does not exist yet (FIX4-4)."""
    try:
        msg = str((gh.request("GET", f"/repos/{repo}/git/commits/{branch_head}") or {}).get("message") or "")
    except Exception:  # noqa: BLE001 - unreadable: treat as not the harness's
        msg = ""
    first = msg.split("\n", 1)[0].strip()
    ours = re.fullmatch(rf"{re.escape(COMMIT_AUTHOR_NOTE)}: attempt \d+ for #(\d+)", first)
    if ours and (issue_number is None or int(ours.group(1)) == int(issue_number)):
        return BranchMoved(f"{what}: a newer harness attempt for this task is on the branch")
    return PushBlocked(f"{what}: the branch moved and its head is not this task's harness commit")


# GitHub's compare answer lists at most this many files; a longer list cannot prove the patch's files untouched.
COMPARE_FILES_CAP = 300
# task_added_files reads at most this many commits of a task branch; a longer branch counts no file as the task's.
TASK_COMMITS_CAP = 50


WEB_FLOW_EMAIL = "noreply" + "@" + "github.com"     # the committer of the commits GitHub makes and signs


def _own_commit(commit: dict, issue_number: int, writers) -> bool:
    """A commit the harness made for this task: the push job's message for this issue, by the App. The
    message and the author name are free text (SEC5-7), so the commit must also be one GitHub signed
    itself and reports verified (the push job makes it through the API with the App's token, which
    GitHub signs, committer GitHub), with the App's own no-reply address as the author email."""
    first = str(commit.get("message") or "").split("\n", 1)[0].strip()
    ours = re.fullmatch(rf"{re.escape(COMMIT_AUTHOR_NOTE)}: attempt \d+ for #(\d+)", first)
    author = commit.get("author") or {}
    who = str(author.get("name") or "")
    ver = commit.get("verification") or {}
    committer = commit.get("committer") or {}
    # SEC6-5: the committer name is free text; the address is not, for a verified commit: GitHub reports a
    # signature valid only for a key of the committer address's owner, and only GitHub signs for its own
    # web-flow address. A person who signs with their own key has their own address there. One live check
    # is still owed: read a commit the push job made and confirm this committer address.
    signed = ver.get("verified") is True and str(ver.get("reason") or "") == "valid" \
        and str(committer.get("name") or "") == "GitHub" and str(committer.get("email") or "").lower() == WEB_FLOW_EMAIL
    email = re.fullmatch(r"\d+\+(.+)@users\.noreply\.github\.com", str(author.get("email") or ""))
    return bool(ours) and int(ours.group(1)) == int(issue_number) and who in writers and signed \
        and bool(email) and email.group(1) == who


def task_added_files(gh, repo: str, branch_head: str, issue_number: int, writers) -> frozenset:
    """The files this task's own attempts added on its branch since the default branch commit the task
    started from (SI-10): added between the merge base and the branch head, less every file that a
    commit not made by the harness for this task touched (a person's push, Dependabot's commit on a
    dependency fix branch). The push guard judges these as new files, as HX-BOTPR judges them against
    the pull request's base, so a later attempt may edit the test file an earlier one added; a person's
    file stays protected. Anything that cannot be read, a merge commit or a branch longer than
    TASK_COMMITS_CAP gives no file (fail closed: the guard then judges against the branch, as before)."""
    try:
        default = str((gh.request("GET", f"/repos/{repo}") or {}).get("default_branch") or "")
        if not default:
            return frozenset()
        cmp = gh.request("GET", f"/repos/{repo}/compare/{default}...{branch_head}") or {}
        base = str((cmp.get("merge_base_commit") or {}).get("sha") or "")
        files = cmp.get("files")
        if not base or not isinstance(files, list) or len(files) >= COMPARE_FILES_CAP:
            return frozenset()
        added = {str(f.get("filename") or "") for f in files if isinstance(f, dict) and f.get("status") == "added"}
        added.discard("")
        if not added:
            return frozenset()
        foreign: set = set()
        sha = branch_head
        for _ in range(TASK_COMMITS_CAP):
            if sha == base:
                return frozenset(added - foreign)
            commit = gh.request("GET", f"/repos/{repo}/git/commits/{sha}") or {}
            parents = [str(p.get("sha") or "") for p in commit.get("parents") or [] if isinstance(p, dict)]
            if len(parents) != 1 or not parents[0]:
                return frozenset()                    # a merge commit or a root: not provable
            if not _own_commit(commit, issue_number, writers):
                one = gh.request("GET", f"/repos/{repo}/compare/{parents[0]}...{sha}") or {}
                touched = one.get("files")
                if not isinstance(touched, list) or len(touched) >= COMPARE_FILES_CAP:
                    return frozenset()
                foreign |= {str(f.get(k) or "") for f in touched if isinstance(f, dict)
                            for k in ("filename", "previous_filename")}
            sha = parents[0]
        return frozenset()
    except Exception:  # noqa: BLE001 - unreadable: no file is the task's (fail closed)
        return frozenset()


def merge_base(gh, repo: str, branch_head: str) -> str:
    """The default branch commit the task branch started from (the compare's merge base), or ''."""
    try:
        default = str((gh.request("GET", f"/repos/{repo}") or {}).get("default_branch") or "")
        if not default:
            return ""
        cmp = gh.request("GET", f"/repos/{repo}/compare/{default}...{branch_head}") or {}
        sha = str((cmp.get("merge_base_commit") or {}).get("sha") or "")
        return sha if re.fullmatch(r"[0-9a-f]{40}", sha) else ""
    except Exception:  # noqa: BLE001 - unreadable: no base (the caller refuses)
        return ""


# At most this many workflow files are read for the push guard's pins; more cannot be proven complete.
BASE_WORKFLOWS_CAP = 100


def base_workflows_tree(gh, repo: str, sha: str, dest) -> Path:
    """dest/.github/workflows with the workflow files of commit sha, read through the API (SEC5-2): the
    pins and names an agent's added workflow step may use come from the default branch commit the task
    started from, never from the task branch an earlier attempt wrote. Any failure is a Refusal."""
    from ..gh import GitHubError
    dest = Path(dest)
    wf = dest / ".github" / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    why = f"the workflows of the default branch commit {sha[:12] or '(unknown)'} could not be read"
    if not re.fullmatch(r"[0-9a-f]{40}", sha or ""):
        raise Refusal(StopReason.PATCH_REFUSED.value, [f"{why}: nothing was pushed"])
    try:
        listing = gh.request("GET", f"/repos/{repo}/contents/.github/workflows", params={"ref": sha})
        if not isinstance(listing, list) or len(listing) > BASE_WORKFLOWS_CAP:
            raise ValueError("not a folder listing")
        for e in listing:
            name = str((e or {}).get("name") or "")
            if (e or {}).get("type") != "file" or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", name) \
                    or not name.endswith((".yml", ".yaml")):
                continue
            blob = gh.request("GET", f"/repos/{repo}/git/blobs/{e.get('sha')}") or {}
            if blob.get("encoding") != "base64":
                raise ValueError("blob encoding")
            (wf / name).write_bytes(base64.b64decode(str(blob.get("content") or "")))
    except (GitHubError, ValueError, TypeError, OSError) as exc:
        raise Refusal(StopReason.PATCH_REFUSED.value, [f"{why} ({type(exc).__name__}): nothing was pushed"]) from None
    return dest


def catch_up(gh, repo: str, start: str, head: str, paths: list) -> None:
    """A first attempt was made on start; the default branch is now at head. The patch goes onto head
    when head is a later commit of start and no file changed between them is a file the patch changes
    (then the patch's files are the same at both commits, so the result is the same change, rebased).
    Otherwise a Refusal (push_blocked, not a guard reason: no SI-1 alert) with the reason: the task stops and a
    person looks; a go-ahead retries on the new head (LIVE4-3, FIX4-4, FIX5-7)."""
    from ..gh import GitHubError
    moved = f"the default branch moved from {start[:12]} to {head[:12]} while the AI worked"
    try:
        cmp = gh.request("GET", f"/repos/{repo}/compare/{start}...{head}") or {}
    except GitHubError as exc:
        raise Refusal(StopReason.PUSH_BLOCKED.value,
                      [f"{moved}, and the change between them could not be read ({exc.status})"]) from None
    status = str(cmp.get("status") or "")
    if status != "ahead":
        raise Refusal(StopReason.PUSH_BLOCKED.value,
                      [f"{moved}, and the new head is not a later commit of the old one ({status or 'unknown'}): "
                       "nothing was pushed"])
    changed = cmp.get("files")
    if not isinstance(changed, list) or len(changed) >= COMPARE_FILES_CAP:
        raise Refusal(StopReason.PUSH_BLOCKED.value,
                      [f"{moved}, with too many changed files to prove the patch's files untouched: nothing was pushed"])
    touched = {str(f.get(k) or "") for f in changed if isinstance(f, dict) for k in ("filename", "previous_filename")}
    both = sorted(set(paths) & (touched - {""}))
    if both:
        raise Refusal(StopReason.PUSH_BLOCKED.value,
                      [f"{moved} and changed {', '.join(both[:5])}{' and more' if len(both) > 5 else ''}, which the "
                       "patch also changes: the patch is not applied over that change; nothing was pushed"])


def run_push(gh, settings, repo: str, issue_number: int, patch_path, workdir, *, harness_repo: bool = False,
             branch: str = "", meta: dict | None = None, dependabot_pr: int | None = None,
             env: dict | None = None) -> PushOutcome:
    """The no-AI job. gh is the App's client wrapped in GuardedGitHub (the switch before each write)."""
    env = os.environ if env is None else env
    meta = meta or {}
    notes: list = []
    facts = task_facts(gh, repo, issue_number, env)
    require_working(gh, repo, issue_number, facts["issue"], env)
    if not branch:
        # A fix attempt names no branch: the task's open pull request says it, not the issue title a
        # person may have changed since (SI-16).
        from .. import ghfacts
        pr_now = ghfacts.find_pr(gh, repo, int(issue_number), facts["issue"], _writers(env))
        ref = str(((pr_now or {}).get("head") or {}).get("ref") or "")
        branch = ref if ref.startswith(names.BRANCH_PREFIX) else ""
    branch = check_branch(branch or names.task_branch(issue_number, facts["title"]))
    if dependabot_pr is None and branch.startswith(names.BRANCH_PREFIX + "dep-"):
        dependabot_pr = int(branch.rsplit("-", 1)[1])
    base = str(meta.get("base_sha") or "")
    parent, create, pr = resolve_parent(gh, repo, branch, issue_number, base, dependabot_pr)
    head = _git(workdir, "rev-parse", "HEAD").strip()
    # A first attempt whose default branch moved while the AI worked (LIVE4-3, FIX4-4): the checkout and
    # the patch are at the commit the AI started from; the branch is made on the default branch's new
    # head when nothing merged meanwhile touches the patch's files (catch_up), else the task stops with
    # that reason. The head of the default branch is never read as if it were this task's branch.
    catching_up = bool(create and not dependabot_pr and base and head == base and parent != head)
    if head != parent and not catching_up:
        if create:
            raise PushBlocked(f"the checkout is at {head[:12]}, the patch was made on {base[:12] or 'an unknown commit'} "
                              f"and the default branch is at {parent[:12]}")
        raise _moved(gh, repo, parent, f"the checkout is at {head[:12]}, the branch at {parent[:12]}", issue_number)
    if base and base != head:
        if create:
            raise PushBlocked(f"the patch was made on {base[:12]}, the checkout is at {head[:12]}")
        raise _moved(gh, repo, parent, f"the patch was made on {base[:12]}, the branch is at {parent[:12]}", issue_number)
    if _git(workdir, "status", "--porcelain").strip():
        raise EngineError("the push job's checkout is not clean")
    raw = Path(patch_path).read_bytes()
    if meta.get("patch_sha256") and meta["patch_sha256"] != _sha256(raw):
        raise EngineError("the patch file does not match its facts file")
    out = PushOutcome(False, branch=branch, pr_number=int(pr["number"]) if pr else None, notes=notes)
    attempt = int(meta.get("attempt") or 1)
    usage = meta.get("usage") or {}
    if usage:
        # Counted whatever the guard says: a refused change cost the same as a pushed one.
        try:
            record_usage(gh, repo, issue_number, Usage(**{k: usage[k] for k in vars(Usage()) if k in usage}), attempt, notes)
        except TypeError:
            notes.append("usage in the facts file was not readable")
        meta["usage_recorded"] = True        # a hand-over after this point does not count it again (SI3-3)
    try:
        files = parse_patch(raw, settings.never_send)
        out.files = [f.path for f in files]
        if catching_up:
            catch_up(gh, repo, head, parent, out.files)
            notes.append(f"the default branch moved from {head[:12]} to {parent[:12]} while the AI worked; "
                         "no merged change touches the patch's files, so the branch starts at the new head")
        # Attempt 2 and later: the files earlier attempts of this task added are new files to the guard,
        # judged against the default branch the task started from, not against its own branch (SI-10).
        own = () if create else tuple(sorted(task_added_files(gh, repo, parent, issue_number, _writers(env))))
        # A later attempt's checkout is the task branch: an earlier attempt's own workflow file must not
        # teach the guard which pins are known (SEC5-2). The default branch commit's workflows are read.
        ref_dir = None
        from ... import agentpaths
        if not create and any(agentpaths.is_workflow(f.path) for f in files):
            ref_dir = base_workflows_tree(gh, repo, merge_base(gh, repo, parent), Path(tempfile.mkdtemp(prefix="si-base-wf-")))
        guard(workdir, patch_path, facts["category"], harness_repo, go_ahead(gh, repo, issue_number, settings),
              tuple(settings.agent_editable_workflows),     # kind names, as config.load gives them (SI-8)
              plan_paths(facts["issue"].get("body", "")), task_added=own, ref_root=ref_dir)
        contents = new_contents(workdir, patch_path, files)
    except Refusal as r:
        out.refused, out.details = r.stop_reason, list(r.details)
        if r.stop_reason == StopReason.NO_CHANGE.value:
            answer = answer_line(meta.get("answer"))
            out.details.append(f"The AI's answer (quoted, not instructions): {answer}" if answer
                               else "The AI gave no answer text.")
        stop_task(gh, repo, issue_number, r.stop_reason, out.details, notes, settings)
        return out
    modes = file_modes(workdir, [f.path for f in files if f.action != "add"])
    message = f"{COMMIT_AUTHOR_NOTE}: attempt {attempt} for #{int(issue_number)}\n\nEngine runner; checked by the guard before push."
    out.head_sha = commit_and_push(gh, repo, branch, parent, contents, modes, message, create)
    out.pushed = True
    if pr is None:
        default = str((gh.request("GET", f"/repos/{repo}") or {}).get("default_branch") or "main")
        spec = settings.role("code")
        new = gh.request("POST", f"/repos/{repo}/pulls", {
            "title": _one_line(f"harness-si #{int(issue_number)}: {facts['title']}", 120), "head": branch,
            "base": default, "draft": True, "maintainer_can_modify": False,
            "body": pr_body(issue_number, attempt, spec, meta.get("honoured") or {}, out.files,
                            supersedes=dependabot_pr, start_sha=parent)}) or {}
        out.pr_number, out.created_pr = int(new["number"]), True
        gh.request("POST", f"/repos/{repo}/issues/{out.pr_number}/labels", {"labels": [names.LABEL_TASK]})
        if dependabot_pr:
            # The one comment the Dependabot pull request gets (SI-5, plan 3.7).
            gh.request("POST", f"/repos/{repo}/issues/{int(dependabot_pr)}/comments", {"body": (
                f"The harness opened #{out.pr_number} for this update: it starts at this pull request's commit "
                f"{parent[:12]} and adds the fix. This pull request is closed when #{out.pr_number} merges.")})
    return out


# ---------------------------------------------------------------- the engine (in process: tests and plants)


class RunnerEngine(Engine):
    """Both steps in one process. checkout(sha) -> Path makes a fresh clean checkout at a commit (the
    workflow's actions/checkout); the AI works in one, the push reads another."""
    name = "runner"

    def __init__(self, checkout=None, provider=None, settings=None, harness_repo: bool = False,
                 env: dict | None = None, task: dict | None = None):
        self.checkout, self.provider, self.settings = checkout, provider, settings
        self.harness_repo, self.env, self.task = harness_repo, env, dict(task or {})

    def honours(self, spec: RoleSpec) -> dict:
        return self.provider.honours(spec) if self.provider is not None else {"model": True, "effort": True}

    def _run(self, gh, req: EngineRequest) -> EngineResult:
        if self.checkout is None or self.provider is None or self.settings is None:
            raise EngineError("engine runner needs checkout, provider and settings (the workflow runs code and push)")
        branch = check_branch(req.branch)
        dep = int(branch.rsplit("-", 1)[1]) if branch.startswith(names.BRANCH_PREFIX + "dep-") else None
        parent, _create, _pr = resolve_parent(gh, req.repo, branch, req.issue_number,
                                              req.base_ref if dep else "", dep)
        issue = gh.request("GET", f"/repos/{req.repo}/issues/{int(req.issue_number)}") or {}
        task = {"repo": req.repo, "issue_number": req.issue_number, "category": req.category, "attempt": req.attempt,
                "issue": {"title": issue.get("title", ""), "body": issue.get("body", "")}, **self.task}
        ai_dir, push_dir = Path(self.checkout(parent)), Path(self.checkout(parent))
        patch = Path(tempfile.mkdtemp(prefix="runner-patch-")) / "change.patch"
        code = run_code(self.settings, self.provider, ai_dir, task, patch, failure=req.instructions
                        if req.attempt > 1 else "", env=self.env if self.env is not None else {})
        if code.refused:
            return EngineResult(False, branch=branch, refused=code.refused, usage=code.usage,
                                honoured=code.honoured, notes=code.notes)
        push = run_push(gh, self.settings, req.repo, req.issue_number, patch, push_dir, harness_repo=self.harness_repo,
                        branch=branch, meta=code.meta, dependabot_pr=dep, env=self.env if self.env is not None else {})
        return EngineResult(push.pushed, branch=branch, head_sha=push.head_sha, pr_number=push.pr_number,
                            patch_path=str(patch), refused=push.refused, usage=code.usage, honoured=code.honoured,
                            notes=code.notes + push.notes + push.details)

    def start(self, gh, req: EngineRequest) -> EngineResult:
        return self._run(gh, req)

    def iterate(self, gh, req: EngineRequest) -> EngineResult:
        if req.pr_number is None:
            raise EngineError("iterate needs the task's pull request")
        return self._run(gh, req)


# ---------------------------------------------------------------- the command line


def add_args(command: str, parser) -> None:
    parser.add_argument("--task", default="", help="task file from decide (issue, plan, signal, attempt, budget)")
    if command == "code":
        parser.add_argument("--attempt", type=int, default=0, help="attempt number (default: the task file's, else 1)")
    if command == "push":
        parser.add_argument("--meta", default="", help="the patch's facts file (default: PATCH.json)")
        parser.add_argument("--branch", default="", help="the task branch (default: from the issue)")
        parser.add_argument("--dependabot-pr", type=int, default=0, help="dependency fix: the Dependabot pull request")
        parser.add_argument("--handover", default="", choices=["", "patch_refused"],
                            help="hand the task over with this stop reason and push nothing (the workflow found "
                                 "the AI job's artifact unusable, e.g. a parent that is not a commit id)")
        parser.add_argument("--rows", default=os.environ.get("HARNESS_SI_ROWS", ""), help="append audit rows (JSON lines)")


def _settings():
    from .. import config
    return config.load(config.repo_settings_file(), allow_fake=bool(os.environ.get("HARNESS_SI_FAKEGH")))


def _task_file(path: str) -> dict:
    if not path:
        return {}
    doc = json.loads(Path(path).read_text())
    if isinstance(doc.get("tasks"), list) and len(doc["tasks"]) == 1:
        doc = doc["tasks"][0]
    return doc.get("task_data") if isinstance(doc.get("task_data"), dict) else doc


def _outputs(pairs: dict) -> None:
    lines = [f"{k}={v}" for k, v in pairs.items()]
    print("\n".join(lines))
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")


def _provider(settings, spec: RoleSpec):
    from .. import providers
    try:
        return providers.get(spec.provider, never_send=settings.never_send_globs())
    except TypeError:
        return providers.get(spec.provider)


HANDOVER_KEYS = ("failed", "refused")     # in the facts file: the code job made no change, the push job hands over


def code_facts_from_github(task: dict, issue_number: int, settings, env: dict | None = None) -> dict:
    """What the AI job reads from GitHub with its read-only token, whatever kind of attempt this is
    (a first start, a fix after a red gate, a fix after the AI review, a resume): the issue text, the
    task's category (trusted, else the strictest one) and the per-issue AI budget left, which is the
    budget (with a person's raise) minus every usage record since the start. The task file may only
    lower the budget, never raise it."""
    from .. import controller, ghfacts, gh as ghmod
    env = dict(os.environ if env is None else env)
    step = controller.Step.from_env(env, settings=settings, client=ghmod.client(env, read_only=True))
    f = step.facts(int(issue_number))
    if not f.is_task:
        raise EngineError(f"#{int(issue_number)} is not a self-improvement task issue written by the harness")
    why = ghfacts.refusal_of(f, step.writers)
    if why:
        # A stopped task, or one nobody started since a re-plan (FR12-4): no AI call, no hand-over.
        raise TaskNotWorking(f"#{int(issue_number)} may not move on ({why}): no code is written")
    # The push job's own rule, before the AI call (a done task, a newer run): what it would refuse is
    # never paid for.
    require_working(step.reader, step.repo, int(issue_number), f.issue, env)
    lim = step.limits_for(f)
    out = dict(task)
    if not out.get("issue"):
        out["issue"] = {"title": f.issue.get("title", ""), "body": f.issue.get("body", "")}
    if not out.get("category"):
        out["category"] = f.task.category
    left = max(round(lim.budget_usd - f.task.usage.usd, 4), 0.0)
    given = out.get("budget_left_usd")
    if isinstance(given, (int, float)) and not isinstance(given, bool):
        left = min(left, max(float(given), 0.0))
    out["budget_left_usd"] = left
    return out


def write_handover(out_patch, issue_number: int, attempt: int, key: str, reason: str, error: str = "") -> None:
    """The facts file of a code job that made no change: the push job (no AI, the App's token) reads it
    and hands the task to a person with the reason. The AI job itself holds no write credential."""
    from .. import sanitize
    p = Path(str(out_patch) + ".json")
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        old = json.loads(p.read_text()) if p.exists() else {}
    except ValueError:
        old = {}
    old = old if isinstance(old, dict) else {}
    old.update({"version": PATCH_VERSION, "issue": int(issue_number), "attempt": int(attempt or 1),
                key: reason, "error": sanitize.text(error, 300) if error else ""})
    p.write_text(json.dumps(old, indent=1, sort_keys=True))
    Path(out_patch).unlink(missing_ok=True)      # no change: never a patch beside a hand-over


def cmd_code(a) -> int:
    """self-improve code (the AI job): edit the checkout and write the patch file. When no change is
    made (the provider failed, the call was refused, the budget is used up) the facts file says why,
    so the push job hands the task over; the exit code stays 2 for a failure, 1 for a refusal."""
    from ..cli import EXIT_ERROR, EXIT_NO, EXIT_OK
    settings = _settings()
    task = _task_file(getattr(a, "task", ""))
    task.setdefault("issue_number", int(a.issue))
    task.setdefault("repo", os.environ.get("GITHUB_REPOSITORY", ""))
    if int(task["issue_number"]) != int(a.issue):
        print(f"code: the task file is for #{task['issue_number']}, not #{a.issue}", file=sys.stderr)
        return EXIT_ERROR
    if getattr(a, "attempt", 0):
        task["attempt"] = int(a.attempt)
    attempt = int(task.get("attempt") or 1)
    try:
        failure = Path(a.failure).read_text(encoding="utf-8", errors="replace")[:20000] if a.failure else ""
        task = code_facts_from_github(task, int(a.issue), settings)
        spec = settings.role("code")
        outcome = run_code(settings, _provider(settings, spec), a.workdir, task, a.out_patch, failure)
    except TaskNotWorking as exc:
        # Refused before the AI call (FR12-4): no patch and no hand-over (the push job refuses too).
        print(f"code: {exc}", file=sys.stderr)
        _outputs({"patch": "", "refused": "not_working"})
        return EXIT_NO
    except EngineError as exc:
        print(f"code: could not run: {exc}", file=sys.stderr)
        write_handover(a.out_patch, int(a.issue), attempt, "failed", StopReason.PROVIDER_ERROR.value, str(exc))
        return EXIT_ERROR
    except Exception as exc:  # noqa: BLE001 - GitHub or provider failure: never a pass
        print(f"code: could not run ({type(exc).__name__}: {str(exc)[:200]})", file=sys.stderr)
        write_handover(a.out_patch, int(a.issue), attempt, "failed", StopReason.PROVIDER_ERROR.value,
                       f"{type(exc).__name__}: {exc}")
        return EXIT_ERROR
    for n in outcome.notes:
        print(f"note: {n}", file=sys.stderr)
    if outcome.refused:
        write_handover(a.out_patch, int(a.issue), attempt, "refused", outcome.refused, "; ".join(outcome.notes))
        _outputs({"patch": "", "refused": outcome.refused})
        return EXIT_NO
    _outputs({"patch": outcome.patch_path, "files": len(outcome.meta.get("files", [])), "refused": ""})
    return EXIT_OK


def _engine_cols(meta: dict, facts: dict | None = None, commit: str = "") -> dict:
    """The audit columns an engine runner row carries besides stage and outcome (SI-6): the run, the
    commit, the task's category and fingerprint, the code role's provider, model, effort and whether
    the effort was honoured, the prompt's hash and size (never its text) and the spend."""
    facts = facts or {}
    usage = meta.get("usage") if isinstance(meta.get("usage"), dict) else {}
    honoured = meta.get("honoured") if isinstance(meta.get("honoured"), dict) else {}
    cols = {"workflow": os.environ.get("GITHUB_WORKFLOW", ""), "run_id": os.environ.get("GITHUB_RUN_ID", ""),
            "commit": commit or str(meta.get("base_sha") or ""), "category": str(facts.get("category") or ""),
            "dedup_key": str(facts.get("fingerprint") or ""), "attempt": int(meta.get("attempt") or 1),
            "provider": str(meta.get("provider") or ""), "model": str(meta.get("model") or ""),
            "effort": str(meta.get("effort") or ""), "prompt_sha256": str(meta.get("prompt_sha256") or "")}
    if "effort" in honoured:
        cols["effort_honoured"] = bool(honoured["effort"])
    if isinstance(meta.get("prompt_bytes"), int) and not isinstance(meta.get("prompt_bytes"), bool):
        cols["prompt_bytes"] = int(meta["prompt_bytes"])
    if usage:
        cols["spend_usd"] = float(usage.get("usd") or 0)
        cols["spend_estimated"] = bool(usage.get("estimated", True))
        cols["minutes"] = int(round(float(usage.get("minutes") or 0)))
    return {k: v for k, v in cols.items() if v != ""}


def _row(rows: str, **values) -> None:
    if not rows:
        return
    from ... import collect
    row = collect.si_row(collect.SI_EVENT, **values)
    with open(rows, "a", encoding="utf-8") as f:
        f.write(json.dumps(row, sort_keys=True) + "\n")


def _handover(client, settings, repo: str, issue_number: int, meta: dict, rows: str) -> int:
    """The code job made no change (write_handover): stop the task with the reason, as for a refused
    patch (harness-needs-human, the stop record, assignment, status, audit rows). Nothing is pushed."""
    from .. import sanitize
    from ..cli import EXIT_NO
    reason = str(meta.get("refused") or meta.get("failed") or "")
    if reason not in {r.value for r in StopReason}:
        reason = StopReason.PROVIDER_ERROR.value
    what = ("the AI call failed" if meta.get("failed") else "the push could not go ahead"
            if reason == StopReason.PUSH_BLOCKED.value else "the call was refused")
    usage = meta.get("usage") or {}
    if usage:
        try:
            record_usage(client, repo, issue_number, Usage(**{k: usage[k] for k in vars(Usage()) if k in usage}),
                         int(meta.get("attempt") or 1), [])
        except TypeError:
            pass
    details = [f"The code role made no change: {what} ({reason})."]
    if meta.get("error"):
        details.append(f"Detail: {sanitize.text(meta['error'], 300)}")
    notes: list = []
    stop_task(client, repo, issue_number, reason, details, notes, settings)
    for n in notes:
        print(f"note: {n}", file=sys.stderr)
    _row(rows, repo=repo, issue_number=issue_number, stage="attempt", actor="engine-runner", outcome="refused",
         reason=reason, **_engine_cols(meta, meta.get("_task")))
    _outputs({"pushed": "false", "refused": reason, "handover": "true"})
    return EXIT_NO


# The highest believable figure of one AI job (SI3-2); a larger one is a broken or forged facts file.
USAGE_CAPS = {"usd": 1000, "minutes": 100_000, "tokens_in": 1_000_000_000, "tokens_out": 1_000_000_000}

_META_TYPES = {"issue": int, "attempt": int, "honoured": dict, "usage": dict, "base_sha": str, "provider": str,
               "model": str, "effort": str, "failed": str, "refused": str, "files": list, "patch_sha256": str,
               "error": str, "answer": str, "prompt_sha256": str, "prompt_bytes": int}


def _check_meta(meta) -> None:
    """The facts file comes from the AI job's artifact: its shape is checked before any use (SI-14)."""
    if not isinstance(meta, dict):
        raise ValueError("not an object")
    for key, typ in _META_TYPES.items():
        if key in meta and meta[key] is not None and not isinstance(meta[key], typ):
            raise ValueError(f"{key} is not a {typ.__name__}")
        if typ is int and isinstance(meta.get(key), bool):
            raise ValueError(f"{key} is not a number")
    for k, v in (meta.get("usage") or {}).items():
        if not isinstance(v, (int, float, bool)):
            raise ValueError(f"usage.{k} is not a number")
        # The budget and spend limits add these up: never NaN, infinite, negative or absurd (SI3-2).
        if not isinstance(v, bool) and (not math.isfinite(v) or v < 0 or v > USAGE_CAPS.get(k, 10_000_000)):
            raise ValueError(f"usage.{k} is not a finite number between 0 and {USAGE_CAPS.get(k, 10_000_000)}")
    if meta.get("attempt") is not None and not 1 <= meta["attempt"] <= 99:
        raise ValueError("attempt is not between 1 and 99")


def _warn(text: str) -> None:
    """A warning annotation on the job (the step maps exit 1 to a green job: SI3-3) and the log line."""
    print(f"::warning title=self-improve push::{_one_line(text, 400)}")
    print(text, file=sys.stderr)


def _usage_once(gh, repo: str, issue_number: int, meta: dict) -> bool:
    """Record the facts file's usage unless the same figures for the same attempt are already recorded
    (a re-run of the push job alone reads the same artifact). True when it was recorded (FIX4-6)."""
    usage = meta.get("usage") or {}
    if not usage:
        return False
    try:
        from .. import ghfacts
        u = Usage(**{k: usage[k] for k in vars(Usage()) if k in usage})
        attempt = int(meta.get("attempt") or 1)
        want = {"usd": f"{u.usd:.4f}", "tokens_in": str(int(u.tokens_in)), "tokens_out": str(int(u.tokens_out)),
                "role": "code", "attempt": str(attempt)}
        for r in ghfacts.records(gh, repo, issue_number, _writers(os.environ)):
            if r.kind == "usage" and not r.edited and all(str(r.fields.get(k, "")) == v for k, v in want.items()):
                return False
        ghfacts.record_usage(gh, repo, issue_number, u, "code", attempt)
        return True
    except Exception as exc:  # noqa: BLE001 - usage is best effort here; nothing else is written
        print(f"note: usage not recorded ({type(exc).__name__})", file=sys.stderr)
        return False


def cmd_push(a) -> int:
    """self-improve push (the no-AI job): guard the patch, push, open or update the draft pull request."""
    from ... import paths
    from .. import config, gh as ghmod
    from ..cli import EXIT_ERROR, EXIT_NO, EXIT_OK
    settings = _settings()
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    task = _task_file(getattr(a, "task", ""))
    meta_path = getattr(a, "meta", "") or (str(a.patch) + ".json")
    try:
        meta = json.loads(Path(meta_path).read_text()) if Path(meta_path).exists() else {}
        _check_meta(meta)
        meta.pop("usage_recorded", None)     # the push job's own mark, never the artifact's
        meta.pop("_task", None)              # the same: the task's facts for the audit rows (SI-6)
    except (OSError, ValueError, TypeError) as exc:
        print(f"push: the facts file is not usable ({str(exc)[:200]})", file=sys.stderr)
        return EXIT_ERROR
    if meta and int(meta.get("issue") or a.issue) != int(a.issue):
        print(f"push: the patch is for #{meta.get('issue')}, not #{a.issue}", file=sys.stderr)
        return EXIT_ERROR
    rows = getattr(a, "rows", "")
    client = None
    facts: dict = {}
    try:
        inner = ghmod.client()

        def check():
            config.require_live(inner, repo, os.environ, settings)   # unreadable: exit 2 (FX-R1a, SI-2)
        client = ghmod.GuardedGitHub(inner, check)
        # Every path, the hand-overs included, acts only for a task being worked on by this run (SI3-3,
        # FIX4-6): a re-run of an old run, or a second run that lost a race, pushes nothing and stops
        # nothing on a task that stopped, is done or is worked on under a newer run. Only the AI call's
        # usage is recorded: it was spent.
        try:
            facts = task_facts(client, repo, int(a.issue), os.environ)
            meta["_task"] = {"category": facts.get("category"), "fingerprint": facts.get("fingerprint")}
        except EngineError as exc:
            print(f"push: {str(exc)[:300]}: nothing pushed or written", file=sys.stderr)
            _outputs({"pushed": "false", "refused": "not_working"})
            return EXIT_NO
        try:
            require_working(client, repo, int(a.issue), facts["issue"], os.environ)
        except TaskNotWorking as exc:
            kept = _usage_once(client, repo, int(a.issue), meta)
            _working_label_notice(client, repo, int(a.issue), exc)
            _warn(f"push: {str(exc)[:300]}: nothing pushed and the task keeps its state"
                  + ("; the AI call's usage is recorded" if kept else ""))
            _outputs({"pushed": "false", "refused": "not_working"})
            return EXIT_NO
        if getattr(a, "handover", ""):
            meta = dict(meta, refused=a.handover, failed="")
        if any(meta.get(k) for k in HANDOVER_KEYS):
            return _handover(client, settings, repo, int(a.issue), meta, rows)
        out = run_push(client, settings, repo, int(a.issue), a.patch, a.workdir, harness_repo=paths.is_central(),
                       branch=getattr(a, "branch", "") or str(task.get("branch") or ""), meta=meta,
                       dependabot_pr=getattr(a, "dependabot_pr", 0) or task.get("dependabot_pr") or None)
    except config.SwitchedOff as exc:
        print(f"self-improvement is off: {exc} (push stopped before the next write)")
        _outputs({"pushed": "false", "refused": StopReason.SWITCHED_OFF.value})
        return EXIT_OK
    except TaskNotWorking as exc:
        _warn(f"push: {str(exc)[:300]}: nothing pushed")
        _outputs({"pushed": "false", "refused": "not_working"})
        return EXIT_NO
    except BranchMoved as exc:
        # The task branch's head is this task's newer harness attempt, and resolve_parent proved the
        # task's open pull request: that run owns the task and the gate runs on its commit. This run
        # pushes nothing and stops nothing; the job shows a warning, not a silent green (FIX4-6).
        _warn(f"push: {str(exc)[:300]}. Nothing pushed; the task keeps its state and its pull request's newer attempt")
        _row(rows, repo=repo, issue_number=int(a.issue), stage="attempt", actor="engine-runner", outcome="refused",
             reason="branch_moved", **_engine_cols(meta, facts))
        _outputs({"pushed": "false", "refused": "branch_moved"})
        return EXIT_NO
    except EngineError as exc:
        # The push could not go ahead (the branch moved, a checkout mismatch, an unusable patch): the
        # task stops with the reason instead of staying "working" with nobody told (SI-16). A moved branch
        # or checkout is push_blocked (no SI-1 alert, a go-ahead retries); anything else, a patch that
        # does not match its facts file included, stays patch_refused (FIX5-7).
        print(f"push: could not run: {str(exc)[:300]}", file=sys.stderr)
        if client is None:
            return EXIT_ERROR
        try:
            return _handover(client, settings, repo, int(a.issue),
                             {**{k: meta.get(k) for k in ("provider", "model", "effort", "honoured", "base_sha",
                                                          "prompt_sha256", "prompt_bytes")},
                              "refused": (StopReason.PUSH_BLOCKED.value if isinstance(exc, PushBlocked)
                                          else StopReason.PATCH_REFUSED.value), "error": str(exc)[:300],
                              "attempt": meta.get("attempt"),
                              "usage": None if meta.get("usage_recorded") else meta.get("usage"),
                              "_task": meta.get("_task")}, rows)
        except (config.SwitchedOff, ghmod.GitHubError, EngineError) as exc2:
            print(f"push: the task could not be handed over: {str(exc2)[:300]}", file=sys.stderr)
            return EXIT_ERROR
    except (ghmod.GitHubError, OSError, ValueError) as exc:
        print(f"push: could not run: {str(exc)[:300]}", file=sys.stderr)
        return EXIT_ERROR
    for n in out.notes:
        print(f"note: {n}", file=sys.stderr)
    common = dict(repo=repo, issue_number=int(a.issue), stage="attempt", actor="engine-runner",
                  **_engine_cols(meta, facts, out.head_sha))
    if out.refused:
        for d in out.details:
            print(f"refused: {d}", file=sys.stderr)
        _row(rows, outcome="refused", reason=out.refused, **common)
        _outputs({"pushed": "false", "refused": out.refused, "branch": out.branch, "pr_number": out.pr_number or ""})
        return EXIT_NO
    _row(rows, outcome="ok", reason="", pr_number=out.pr_number, **common)
    _outputs({"pushed": "true", "refused": "", "branch": out.branch, "head_sha": out.head_sha,
              "pr_number": out.pr_number or "", "created_pr": str(out.created_pr).lower()})
    return EXIT_OK
