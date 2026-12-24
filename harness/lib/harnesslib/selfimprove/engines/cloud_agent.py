"""Engine cloud-agent (group A3, plan 3.2 and 4.3): the Copilot cloud agent does the code role.

    start    assign the task issue to the agent with the issue-assignment API (copilotapi.assign:
             model per task, the custom agent profile, harness-written instructions); for a task
             whose draft pull request the controller already opened (a broken Dependabot update on
             harness-si/dep-<n>), one @copilot comment on that pull request instead.
    iterate  one @copilot comment on the agent's pull request with the harness-written failure
             summary (C11); the agent pushes its next commits to the same branch.
    approve-runs  (a pull_request_target job: default-branch code, no checkout of the pull request,
             API reads only) runs the HX-BOTPR guard on the pushed head and, only when it passes,
             approves that commit's workflow runs held for "Approve and run workflows" (C12).

What this engine never does: merge, approve a pull request, mark it ready (the controller, C1),
let workflows run on a head the guard has not passed, ask the agent to work on a pull request
outside the reserved branch spaces (names.RESERVED_BRANCH_PREFIXES), or start with anything but a
person's token (C3: HARNESS_SI_AGENT_TOKEN, environment harness-self-improve only).

What it cannot honour: effort (no effort field in the API, C4/C5; reported, never an error), a
model on an @copilot comment (the session keeps the model it was assigned with), and stopping a
session already running (no cancel endpoint; switching off makes the controller ignore its pushes).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

from .. import config, copilotapi, ghfacts, names
from .. import gh as ghmod
from ..model import Usage
from .base import Engine, EngineError, EngineRequest, EngineResult

WRITE_PERMISSIONS = ("admin", "maintain", "write")

RULES = """You are working on issue #{issue} in {repo} for the security harness.
- Follow the plan in the issue. Change only what the issue's category allows ({category}).
  A collapsed block "Earlier plans" holds plans that were replaced: never follow them.
- A failing check is fixed in the code, never in the check: do not add suppressions, baseline
  entries, skips or allowlist lines, do not delete or weaken tests, do not lower a rollout mode.
- Do not edit workflows, .github/, .harness/, AGENTS.md, CLAUDE.md or other agent-locked files:
  the harness refuses the pull request and no workflow runs on it.
- Keep the pull request a draft. Start its description with "Fixes #{issue}".
- Build and run the tests before you finish."""


def _effort_note(spec) -> str:
    return (f"effort {spec.effort} not honoured: Copilot cloud agent has no effort setting "
            "(closest option: engine runner, or a stronger or lighter model)")


class CloudAgentEngine(Engine):
    name = "cloud-agent"

    def __init__(self, custom_agent: str = copilotapi.AGENT_PROFILE, settings=None):
        self.custom_agent, self.settings = custom_agent, settings

    def honours(self, spec) -> dict:
        return {"model": True, "effort": False}

    # -- checks before any write
    def _person(self, gh, repo: str) -> str:
        """The token's user: a person with write access (C3, C10). Returns the login."""
        try:
            who = copilotapi.token_user(gh)["login"]
        except copilotapi.CopilotApiError as exc:
            raise EngineError(str(exc)) from None
        perm = ghmod.permission(gh, repo, who)
        if perm not in WRITE_PERMISSIONS:
            raise EngineError(f"the agent token's user {who} has {perm} access to {repo}: the cloud agent "
                              "only takes work from a user with write access (C10)")
        return who

    def _check(self, req: EngineRequest) -> str:
        """'' to go on, else a model.StopReason value."""
        if req.spec.provider != "copilot":
            raise EngineError(f"engine cloud-agent needs provider copilot for the code role, not {req.spec.provider}")
        if self.settings is not None and not self.settings.data_approved:
            return "data_not_approved"
        return ""

    def _pull(self, gh, repo: str, number: int) -> dict:
        pr = gh.request("GET", f"/repos/{repo}/pulls/{int(number)}") or {}
        ref = str((pr.get("head") or {}).get("ref", ""))
        if pr.get("state") != "open":
            raise EngineError(f"pull request #{number} is not open")
        if not ref.startswith(names.RESERVED_BRANCH_PREFIXES):
            raise EngineError(f"pull request #{number} is on {ref!r}, outside {', '.join(names.RESERVED_BRANCH_PREFIXES)}: "
                              "the agent is never asked to push there")
        return pr

    def _result(self, req: EngineRequest, who: str, branch: str, pr_number, notes: list) -> EngineResult:
        honoured = self.honours(req.spec)
        if req.spec.effort:
            notes.append(_effort_note(req.spec))
        notes.append(f"started with {who}'s token: {who} cannot approve the agent's pull request (C13)")
        return EngineResult(started=True, branch=branch, pr_number=pr_number,
                            usage=Usage(usd=copilotapi.ESTIMATED_USD_PER_SESSION, estimated=True),
                            honoured=honoured, notes=notes)

    def _instructions(self, req: EngineRequest) -> str:
        rules = RULES.format(issue=req.issue_number, repo=req.repo, category=req.category or "unknown: the strictest set")
        extra = copilotapi.clean(req.instructions)
        return rules + ("\n\n" + extra if extra else "")

    # -- the interface
    def start(self, gh, req: EngineRequest) -> EngineResult:
        refused = self._check(req)
        if refused:
            return EngineResult(started=False, refused=refused, honoured=self.honours(req.spec))
        who = self._person(gh, req.repo)
        if req.pr_number:
            pr = self._pull(gh, req.repo, req.pr_number)
            copilotapi.ask(gh, req.repo, req.pr_number, self._instructions(req))
            notes = []
            if req.spec.model not in ("", "auto"):
                notes.append(f"model {req.spec.model} not settable on an @copilot comment: the session picks its model (C5)")
            res = self._result(req, who, str(pr["head"]["ref"]), req.pr_number, notes)
            res.honoured = {**res.honoured, "model": req.spec.model in ("", "auto")}
            return res
        try:
            copilotapi.assign(gh, req.repo, req.issue_number, req.spec.model, req.base_ref,
                              self._instructions(req), custom_agent=self.custom_agent)
        except copilotapi.CopilotApiError as exc:
            raise EngineError(str(exc)) from None
        # The agent names its own branch (copilot/...); the controller finds the pull request later.
        return self._result(req, who, "", None, [])

    def iterate(self, gh, req: EngineRequest) -> EngineResult:
        refused = self._check(req)
        if refused:
            return EngineResult(started=False, refused=refused, honoured=self.honours(req.spec))
        if not req.pr_number:
            raise EngineError(f"issue #{req.issue_number}: no agent pull request to ask for a fix")
        who = self._person(gh, req.repo)
        pr = self._pull(gh, req.repo, req.pr_number)
        copilotapi.ask(gh, req.repo, req.pr_number, self._instructions(req))
        notes = []
        if req.spec.model not in ("", "auto"):
            notes.append(f"model {req.spec.model} not settable on an @copilot comment: the session keeps its model (C5)")
        res = self._result(req, who, str(pr["head"]["ref"]), req.pr_number, notes)
        res.honoured = {**res.honoured, "model": req.spec.model in ("", "auto")}
        res.head_sha = str((pr.get("head") or {}).get("sha", ""))
        return res


# ------------------------------------------------------------------ finding the task and its pull request


def labels_of(item: dict) -> list[str]:
    return [str(x.get("name", x) if isinstance(x, dict) else x) for x in item.get("labels") or []]


def category_of(issue: dict) -> str:
    cats = [lab[len(names.CATEGORY_LABEL_PREFIX):] for lab in labels_of(issue)
            if lab.startswith(names.CATEGORY_LABEL_PREFIX) and lab[len(names.CATEGORY_LABEL_PREFIX):] in names.CATEGORIES]
    return cats[0] if len(cats) == 1 else ""


def linked_issue(pr: dict) -> int | None:
    """The task issue a pull request's text names (ghfacts.pr_task_claim: the harness marker on its
    first line, or on a copilot/ branch one closing keyword). Who wrote it is checked by proven_task."""
    return ghfacts.pr_task_claim(str((pr.get("head") or {}).get("ref", "")), str(pr.get("body") or ""))


def task_pr(gh, repo: str, issue_number: int) -> dict | None:
    """The open pull request working on this task (ghfacts.pr_issue_number: reserved branch of this
    repo, written by the harness or the agent, naming the issue)."""
    for pr in gh.paginate(f"/repos/{repo}/pulls", params={"state": "open"}):
        if ghfacts.pr_issue_number(pr, repo) == int(issue_number):
            return pr
    return None


def proven_task(gh, repo: str, pr: dict) -> tuple[int | None, str, dict]:
    """(issue, category, issue dict) when the harness can prove the pull request belongs to a task
    (SI-7): ghfacts.pr_issue_number (this repo's reserved branch, the harness or the agent as author),
    the issue is open, written by the harness (label harness-si, marker) and, for copilot/, assigned
    to the author. Else (None, '', {}): HX-BOTPR then refuses (no task)."""
    n = ghfacts.pr_issue_number(pr, repo)
    if not n:
        return None, "", {}
    try:
        issue = gh.request("GET", f"/repos/{repo}/issues/{n}") or {}
    except ghmod.GitHubError:
        return None, "", {}
    if (issue.get("state") != "open" or not ghfacts.is_task_issue(issue, ghfacts.writer_logins())
            or not ghfacts.agent_owns_issue(pr, issue)):
        return None, "", {}
    return n, category_of(issue), issue


def task_refusal(gh, repo: str, issue_number: int) -> str:
    """Why the agent may not be asked to work on the task, or its runs approved ('' when it may): the same
    check as every step that moves a task on (ghfacts.advance_refusal, FR12-4), read from the records.
    Unreadable: refused."""
    writers = ghfacts.writer_logins()
    try:
        issue = gh.request("GET", f"/repos/{repo}/issues/{int(issue_number)}") or {}
        recs = ghfacts.records(gh, repo, int(issue_number), writers)
        events = ghfacts.label_events(gh, repo, int(issue_number))
    except ghmod.GitHubError as exc:
        return f"the task's records could not be read ({exc.status})"
    return ghfacts.advance_refusal(recs, events, ghfacts.labels_of(issue), writers)


# ------------------------------------------------------------------ the commands


def add_args(command: str, parser) -> None:
    parser.add_argument("--out", default="", help="also write the result as JSON here")
    if command == "assign":
        parser.add_argument("--custom-agent", default=copilotapi.AGENT_PROFILE,
                            help="custom agent profile name (.github/agents/<name>.agent.md); '' for none")
    if command == "approve-runs":
        parser.add_argument("--base-root", default="",
                            help="the default-branch checkout the guard compares against (default $GITHUB_WORKSPACE)")


def _repo(env) -> str:
    repo = str(env.get("GITHUB_REPOSITORY", "")).strip()
    if not repo:
        raise ghmod.GitHubError(0, "GITHUB_REPOSITORY is not set", "")
    return repo


def _settings(env):
    return config.load(config.repo_settings_file(), allow_fake=bool(env.get(ghmod.FAKE_ENV)))


def _clients(env, repo: str, settings):
    """(reader, writer): the workflow token reads (the switch variable among it); the agent token
    writes, wrapped so the live switch is read again before every write (plan 3.9)."""
    reader = ghmod.client(env, read_only=True)
    raw = ghmod.client(env, token_env=names.SECRET_AGENT_TOKEN)

    def check() -> None:
        # A deleted variable is off; an unreadable one is gh.SwitchUnreadable, exit 2 (FX-R1a, SI-2).
        config.require_live(reader, repo, env, settings)
    return reader, ghmod.GuardedGitHub(raw, check)


def _emit(a, data: dict, env) -> None:
    keys = ("started", "approved", "refused", "reason", "pr", "branch", "head_sha", "usage_usd", "usage_estimated",
            "effort_honoured", "model_honoured", "runs")
    lines = [f"{k}={data[k]}" for k in keys if k in data]
    print("\n".join(lines))
    for n in data.get("notes") or []:
        print(f"note: {n}")
    if env.get("GITHUB_OUTPUT"):
        with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    if getattr(a, "out", ""):
        Path(a.out).write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def _row(stage: str, outcome: str, **kw) -> dict:
    from ...collect import si_row
    return si_row(names.RECORD_EVENT, stage=stage, outcome=outcome, **kw)


def _off(exc: config.SwitchedOff, command: str) -> int:
    print(f"self-improvement is off: {exc} ({command} stopped before the next write)")
    return 0


def cmd_assign(a, env=None) -> int:
    """self-improve assign: assign the issue to the cloud agent (first attempt) or ask it for a fix
    (--failure: the harness-written failure summary of the last attempt)."""
    env = os.environ if env is None else env
    repo, settings = _repo(env), _settings(env)
    spec = settings.role("code")
    if spec.engine != "cloud-agent":
        print(f"assign: the code role's engine is {spec.engine}, not cloud-agent (nothing done)", file=sys.stderr)
        return 3
    reader, writer = _clients(env, repo, settings)
    issue = reader.request("GET", f"/repos/{repo}/issues/{a.issue}") or {}
    if issue.get("pull_request") or issue.get("state") != "open" or names.LABEL_TASK not in labels_of(issue):
        _emit(a, {"started": "false", "refused": "no_task",
                  "notes": [f"#{a.issue} is not an open harness task issue (label {names.LABEL_TASK})"]}, env)
        return 1
    why = task_refusal(reader, repo, int(a.issue))
    if why:
        # A stopped task, or one nobody started since a re-plan (FR12-4): the agent is not asked.
        _emit(a, {"started": "false", "refused": "not_working",
                  "notes": [f"#{a.issue} may not move on ({why}): the agent is not asked"]}, env)
        return 1
    failure = Path(a.failure).read_text(encoding="utf-8") if a.failure else ""
    pr = task_pr(reader, repo, a.issue)
    if failure and not pr:
        print(f"assign: issue #{a.issue} has no open agent pull request to ask for a fix", file=sys.stderr)
        return 2
    base = str((reader.request("GET", f"/repos/{repo}") or {}).get("default_branch") or "main")
    category = category_of(issue)
    req = EngineRequest(repo=repo, issue_number=int(a.issue), category=category, spec=spec,
                        instructions=failure, branch=str(((pr or {}).get("head") or {}).get("ref", "")),
                        base_ref=base, attempt=1, pr_number=int(pr["number"]) if pr else None)
    engine = CloudAgentEngine(custom_agent=getattr(a, "custom_agent", copilotapi.AGENT_PROFILE), settings=settings)
    try:
        res = engine.iterate(writer, req) if failure else engine.start(writer, req)
    except config.SwitchedOff as exc:
        return _off(exc, "assign")
    except (EngineError, ghmod.GitHubError) as exc:
        print(f"assign: could not start the cloud agent: {exc}", file=sys.stderr)
        return 2
    stage = "attempt" if failure else "start"
    data = {"started": str(res.started).lower(), "refused": res.refused, "pr": res.pr_number or "",
            "branch": res.branch, "head_sha": res.head_sha, "usage_usd": f"{res.usage.usd:.4f}",
            "usage_estimated": str(res.usage.estimated).lower(),
            "effort_honoured": str(res.honoured.get("effort", False)).lower(),
            "model_honoured": str(res.honoured.get("model", False)).lower(), "notes": res.notes,
            "row": _row(stage, "ok" if res.started else "refused", issue_number=int(a.issue),
                        pr_number=int(res.pr_number or 0), category=category, provider=spec.provider,
                        model=spec.model, effort=spec.effort, effort_honoured=bool(res.honoured.get("effort")),
                        reason=res.refused, spend_usd=float(res.usage.usd), spend_estimated=bool(res.usage.estimated))}
    _emit(a, data, env)
    return 0 if res.started else 1


# ------------------------------------------------------------------ approve-runs: guard, then approve


def head_tree(gh, repo: str, base_root: Path, files: list, dest: Path) -> list[str]:
    """dest = the base checkout with the pull request's changed files laid over it from their blobs
    (data only: nothing from the pull request runs). Returns the changed paths (old and new names)."""
    shutil.copytree(base_root, dest, ignore=shutil.ignore_patterns(".git"), symlinks=True)
    changed: list[str] = []
    for f in files:
        path, status = str(f.get("filename", "")), str(f.get("status", ""))
        if not path or path.startswith("/") or ".." in Path(path).parts:
            raise EngineError(f"refusing a changed path {path!r}")
        changed.append(path)
        prev = str(f.get("previous_filename") or "")
        if prev:
            if prev.startswith("/") or ".." in Path(prev).parts:
                raise EngineError(f"refusing a changed path {prev!r}")
            changed.append(prev)
            (dest / prev).unlink(missing_ok=True)
        target = dest / path
        if status == "removed":
            target.unlink(missing_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.is_symlink():
            target.unlink()
        target.write_bytes(copilotapi.blob_text(gh, repo, str(f["sha"])))
    return changed


def _files_of(gh, repo: str, pr: dict, head_sha: str) -> list:
    """The files the pull request changes AT head_sha (SEC10-1): the compare of its base with that commit,
    never the pull request's live file list, which follows the next push. A commit id names one tree, so
    what the guard judges is what the approved runs run."""
    from urllib.parse import quote
    if not re.fullmatch(r"[0-9a-f]{40}", str(head_sha or "")):
        raise EngineError(f"refusing a head commit id {str(head_sha)[:50]!r}")
    base = pr.get("base") or {}
    left = str(base.get("sha") or "")
    if not re.fullmatch(r"[0-9a-f]{40}", left):
        left = quote(str(base.get("ref") or ""), safe="")
    if not left:
        raise EngineError(f"#{pr.get('number')}: no base commit or branch; nothing is approved")
    data = gh.request("GET", f"/repos/{repo}/compare/{left}...{head_sha}") or {}
    return [f for f in (data.get("files") or []) if isinstance(f, dict)]


def guard_head(gh, repo: str, pr: dict, base_root: Path, settings, harness_repo: bool, head_sha: str = ""):
    """The HX-BOTPR verdict on the pull request at head_sha (its head when not given), built from the
    API only: the changed files of that commit and their blobs."""
    from ... import botpr
    n = int(pr["number"])
    files = _files_of(gh, repo, pr, head_sha or str((pr.get("head") or {}).get("sha", "")))
    want = pr.get("changed_files")
    if not isinstance(want, int) or len(files) < want:
        # Every changed file must be seen before runs are approved (SI-20): the files API stops at
        # 3,000 and paging at 1,000; the count GitHub reports is the check.
        raise EngineError(f"#{n}: {len(files)} of {want if isinstance(want, int) else 'an unknown number of'} "
                          "changed files could be read; the guard cannot see the rest, so nothing is approved")
    commits = list(gh.paginate(f"/repos/{repo}/pulls/{n}/commits"))
    authors = sorted({str((c.get("author") or {}).get("login") or (c.get("commit") or {}).get("author", {}).get("name", ""))
                      for c in commits} - {""})
    task, _category, issue = proven_task(gh, repo, pr)
    user = pr.get("user") or {}
    with tempfile.TemporaryDirectory(prefix="si-head-") as d:
        head_root = Path(d) / "head"
        changed = head_tree(gh, repo, base_root, files, head_root)
        facts = botpr.PrFacts(repo=repo, pr_number=n, author_login=str(user.get("login", "")),
                              author_type=str(user.get("type", "")), head_ref=str(pr["head"]["ref"]),
                              commit_authors=authors, changed_files=changed)
        if task:
            # The same task facts HX-BOTPR reads (botpr.fill_task): category, scope, go-ahead, policy (SI-7).
            botpr.fill_task(gh, repo, task, issue, settings, facts)
        return botpr.judge(facts, base_root, head_root, harness_repo,
                           editable_workflow_kinds=tuple(settings.agent_editable_workflows)), facts


def approve(reader, writer, repo: str, pr_number: int, head_sha: str, base_root: Path, settings,
            harness_repo: bool) -> dict:
    """The approve-runs decision. {approved: bool, reason, runs: [ids], notes}."""
    pr = reader.request("GET", f"/repos/{repo}/pulls/{int(pr_number)}") or {}
    ref, sha = str((pr.get("head") or {}).get("ref", "")), str((pr.get("head") or {}).get("sha", ""))
    if pr.get("state") != "open":
        return {"approved": False, "reason": "not_open", "runs": [], "notes": [f"#{pr_number} is not open"]}
    if not ref.startswith(names.RESERVED_BRANCH_PREFIXES):
        return {"approved": False, "reason": "not_agent_pr", "runs": [],
                "notes": [f"#{pr_number} is on {ref!r}: not an agent pull request, nothing is approved"]}
    if not ghfacts.same_repo_head(pr, repo):
        return {"approved": False, "reason": "not_agent_pr", "runs": [],
                "notes": [f"#{pr_number} comes from another repository: nothing is approved"]}
    if str((pr.get("user") or {}).get("login", "")).lower() not in ghfacts.agent_logins():
        return {"approved": False, "reason": "not_agent_pr", "runs": [],
                "notes": [f"#{pr_number} was not opened by the agent: nothing is approved"]}
    if sha != head_sha:
        return {"approved": False, "reason": "stale_head", "runs": [],
                "notes": [f"head is {sha[:12]}, not {head_sha[:12]}: runs are approved for the current head only"]}
    # The guard lays the changed files over the default branch's checkout: a pull request into any
    # other branch would be judged against the wrong tree (SEC10-1).
    base_ref = str((pr.get("base") or {}).get("ref", ""))
    default = str(((pr.get("base") or {}).get("repo") or {}).get("default_branch") or "")
    if not default:
        default = str((reader.request("GET", f"/repos/{repo}") or {}).get("default_branch") or "")
    if not default or base_ref != default:
        return {"approved": False, "reason": "not_default_base", "runs": [],
                "notes": [f"#{pr_number} targets {base_ref!r}, not the default branch {default!r}: nothing is approved"]}
    n, _category, _issue = proven_task(reader, repo, pr)
    why = task_refusal(reader, repo, n) if n else ""
    if why:
        # The task is stopped (or not started since a re-plan): its runs wait for a person (FR12-4).
        return {"approved": False, "reason": "not_working", "runs": [],
                "notes": [f"task #{n} may not move on ({why}): nothing is approved; a person approves the runs"]}
    verdict, facts = guard_head(reader, repo, pr, base_root, settings, harness_repo, head_sha)
    if not verdict.ok:
        return {"approved": False, "reason": verdict.reason or "check_weakened", "runs": [],
                "notes": [f"HX-BOTPR {verdict.reason}: {d}" for d in verdict.details][:20]
                or [f"HX-BOTPR refused ({verdict.reason})"]}
    # Read the pull request again before approving: a push after the first read makes the judged commit
    # an old one; its runs are no longer the pull request's and nothing is approved.
    now = reader.request("GET", f"/repos/{repo}/pulls/{int(pr_number)}") or {}
    now_sha = str((now.get("head") or {}).get("sha", ""))
    if now.get("state") != "open" or now_sha != head_sha or str((now.get("base") or {}).get("ref", "")) != base_ref:
        return {"approved": False, "reason": "stale_head", "runs": [],
                "notes": [f"the pull request moved while it was judged (head {now_sha[:12] or '-'}, judged {head_sha[:12]}): "
                          "nothing is approved; the next push's event judges the new head"]}
    # Only runs of exactly the judged commit and of this pull request.
    runs = copilotapi.approve_runs(writer, repo, head_sha, int(pr_number))
    return {"approved": True, "reason": "", "runs": runs,
            "notes": [f"guard passed on {head_sha[:12]} (task #{facts.task_issue or '-'}, category {facts.category or 'strictest'})"]}


def cmd_approve_runs(a, env=None) -> int:
    """self-improve approve-runs: guard the pushed head, then approve its held workflow runs."""
    from ... import paths
    env = os.environ if env is None else env
    repo, settings = _repo(env), _settings(env)
    base_root = Path(getattr(a, "base_root", "") or env.get("GITHUB_WORKSPACE") or os.getcwd())
    reader, writer = _clients(env, repo, settings)
    try:
        out = approve(reader, writer, repo, a.pr, a.head_sha, base_root, settings, paths.is_central())
    except config.SwitchedOff as exc:
        return _off(exc, "approve-runs")
    except (EngineError, copilotapi.CopilotApiError) as exc:
        print(f"approve-runs: could not guard the head: {exc}", file=sys.stderr)
        return 2
    except ghmod.GitHubError as exc:
        # L1: if GitHub refuses the approval, a person clicks "Approve and run workflows" (plan 4.3).
        print(f"approve-runs: GitHub refused ({exc}); a person with write access approves the runs in the "
              "pull request, or see the guide on the 'Require approval for workflow runs' setting", file=sys.stderr)
        return 2
    data = {"approved": str(out["approved"]).lower(), "reason": out["reason"],
            "runs": ",".join(str(r) for r in out["runs"]), "pr": a.pr, "head_sha": a.head_sha, "notes": out["notes"]}
    _emit(a, data, env)
    return 0 if out["approved"] else 1
