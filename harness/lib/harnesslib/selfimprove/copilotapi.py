"""The Copilot cloud agent API calls (issue assignment with agent_assignment, @copilot comments,
agent tasks, run approval). One adapter file, so a preview API change touches only this file
(plan 3.2, risk "preview APIs change").

Group A3 (4.0.0). Every call goes through the client it is given (harnesslib.selfimprove.gh): the
engine hands in the agent token's client wrapped in GuardedGitHub, so the kill switch is read
before each write. Facts this file builds on (plan 1.1):

- C2  assign by REST: POST /repos/{o}/{r}/issues/{n}/assignees with the agent's login and an
      `agent_assignment` object (target_repo, base_branch, custom_instructions, custom_agent, model).
- C3  a user token only: GitHub App installation tokens are not supported, the workflow token is
      not listed. token_user() proves the token belongs to a person (type User) before any write.
- C4  agent tasks: GET /agents/repos/{o}/{r}/tasks. No effort field, no cancel endpoint.
- C5  model per task by API (`model`); "auto" means leave it out (GitHub's default is Auto).
- C11 an @copilot comment on a pull request makes the agent push to that pull request's branch.
- C12 workflow runs on the agent's pushes are held for approval; approve_runs() approves the held
      runs of one head commit. Whether this endpoint approves runs held for a Copilot push is live
      check L1 (C18): an error here is reported, never treated as approved.

Not confirmed by the docs and left to the live tier (plan 7.3): L1 run approval, L2 @copilot
comment by the token user (also on a branch the controller created), L4 the author login and
branch prefix of agent pull requests, L6 an unknown model id (error or silent Auto).
"""
from __future__ import annotations

import base64
import re

from .gh import GitHubError

# The cloud agent's identity as the issues API takes it (C2) and as pull requests show it (L4).
AGENT_ASSIGNEE = "copilot-swe-agent[bot]"
AGENT_LOGINS = ("copilot-swe-agent[bot]", "copilot-swe-agent", "Copilot")
MENTION = "@copilot"
# The custom agent profile the setup step installs as .github/agents/<name>.agent.md
# (template harness/templates/copilot/harness-self-improve.agent.md).
AGENT_PROFILE = "harness-self-improve"
# Instructions longer than this are cut (the issue itself carries the full text; C2 custom_instructions).
MAX_INSTRUCTIONS = 8000
# Session cost when the agent tasks API does not report usage: an estimate (plan 3.6, section 8),
# replaced by the measured figure as soon as the token can read it.
ESTIMATED_USD_PER_SESSION = 1.0
# Copilot AI credits are priced at USD 0.01 each (plan section 8: 19 a seat for 1,900 credits).
USD_PER_AI_CREDIT = 0.01

_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
_HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)


class CopilotApiError(Exception):
    """The cloud agent could not be started or asked (a refused token, an agent not enabled)."""


def clean(text: str, limit: int = MAX_INSTRUCTIONS) -> str:
    """Harness-written text for the agent: hidden characters and HTML comments removed (GitHub
    filters them from the agent's input anyway, C10; nothing meant for the agent is ever hidden), capped."""
    text = _HTML_COMMENT.sub("", _CTRL.sub("", str(text or ""))).strip()
    if len(text) > limit:
        text = text[: limit - 40].rstrip() + "\n\n[cut: the issue holds the full text]"
    return text


def token_user(gh) -> dict:
    """{login, type} of the token's owner. Refuses anything but a person's (or a machine user's)
    token: a GitHub App or the workflow token cannot start the agent (C3)."""
    try:
        me = gh.request("GET", "/user") or {}
    except GitHubError as exc:
        raise CopilotApiError(f"the agent token cannot read its own user ({exc.status}): "
                              "the cloud agent needs a person's token (C3), not an App or workflow token") from None
    login, kind = str(me.get("login") or ""), str(me.get("type") or "")
    if not login or kind != "User" or login.endswith("[bot]"):
        raise CopilotApiError(f"the agent token belongs to {login or 'nobody'} ({kind or 'unknown'}): "
                              "the cloud agent starts only with a person's token (C3)")
    return {"login": login, "type": kind}


def assign(gh, repo: str, issue_number: int, model: str, base_branch: str, instructions: str,
           custom_agent: str = AGENT_PROFILE) -> dict:
    """Assign the issue to the cloud agent (C2). Returns {issue, assignees, request}."""
    assignment = {"target_repo": repo, "base_branch": base_branch,
                  "custom_instructions": clean(instructions)}
    if custom_agent:
        assignment["custom_agent"] = custom_agent
    if model and model != "auto":
        assignment["model"] = model
    body = {"assignees": [AGENT_ASSIGNEE], "agent_assignment": assignment}
    data = gh.request("POST", f"/repos/{repo}/issues/{int(issue_number)}/assignees", body) or {}
    got = [str(a.get("login", "")) for a in data.get("assignees") or []]
    if not set(got) & set(AGENT_LOGINS):
        # GitHub answers 201 and silently leaves out an assignee it cannot add (agent not enabled).
        raise CopilotApiError(f"issue #{issue_number}: the cloud agent was not assigned "
                              "(is Copilot cloud agent enabled for this repo and the token's user?)")
    return {"issue": int(issue_number), "assignees": got, "request": body}


def ask(gh, repo: str, pr_number: int, instructions: str) -> dict:
    """One @copilot comment on the pull request: the agent pushes its next commits to that pull
    request's branch (C11). Written by the token's user; a bot's comment may not count (C18, L2)."""
    body = f"{MENTION} {clean(instructions)}"
    return gh.request("POST", f"/repos/{repo}/issues/{int(pr_number)}/comments", {"body": body}) or {}


def held_runs(gh, repo: str, head_sha: str) -> list[dict]:
    """Workflow runs of this head commit that wait for "Approve and run workflows" (C12)."""
    data = gh.request("GET", f"/repos/{repo}/actions/runs",
                      params={"head_sha": head_sha, "status": "action_required", "per_page": 100}) or {}
    return [r for r in data.get("workflow_runs") or []
            if r.get("head_sha") == head_sha
            and "action_required" in (r.get("status"), r.get("conclusion"))]


def approve_runs(gh, repo: str, head_sha: str, pr_number: int | None = None) -> list:
    """Run ids approved for this head commit. Only runs of exactly this commit; with pr_number, only
    the runs GitHub lists for that pull request (SEC10-1: another pull request from the same commit into
    another base runs that base's workflows, which the guard never judged). An error on any of them
    raises (a run is never reported approved when GitHub did not say so)."""
    approved = []
    for run in held_runs(gh, repo, head_sha):
        if pr_number is not None and int(pr_number) not in {
                int(p.get("number") or 0) for p in (run.get("pull_requests") or []) if isinstance(p, dict)}:
            continue
        rid = int(run["id"])
        gh.request("POST", f"/repos/{repo}/actions/runs/{rid}/approve")
        approved.append(rid)
    return approved


def blob_text(gh, repo: str, sha: str) -> bytes:
    """A file's content by its blob sha (the pull request files list carries it): read as data only."""
    data = gh.request("GET", f"/repos/{repo}/git/blobs/{sha}") or {}
    if data.get("encoding") != "base64":
        raise CopilotApiError(f"blob {sha}: unexpected encoding {data.get('encoding')!r}")
    return base64.b64decode(str(data.get("content", "")))


def tasks(gh, repo: str) -> list[dict]:
    """The repo's agent tasks (C4). [] when the token cannot read them (the API is for Copilot
    Business and Enterprise; a 403 or 404 is not an error here)."""
    try:
        data = gh.request("GET", f"/agents/repos/{repo}/tasks")
    except GitHubError as exc:
        if exc.status in (401, 403, 404):
            return []
        raise
    if isinstance(data, dict):
        data = data.get("tasks") or data.get("items") or []
    return [t for t in data or [] if isinstance(t, dict)]


def _task_matches(t: dict, pr_number: int | None, head_ref: str) -> bool:
    pr = t.get("pull_request") or {}
    if pr_number and int(pr.get("number") or 0) == int(pr_number):
        return True
    return bool(head_ref) and head_ref in (t.get("head_ref"), pr.get("head_ref"), (pr.get("head") or {}).get("ref"))


def session_usage(gh, repo: str, pr_number: int | None = None, head_ref: str = "", sessions: int = 1):
    """What the agent's sessions on this pull request used: measured from the agent tasks API when
    a matching task reports usage (USD or AI credits), else the configured estimate per session."""
    from .model import Usage
    usd = None
    for t in tasks(gh, repo):
        if not _task_matches(t, pr_number, head_ref):
            continue
        u = t.get("usage") or {}
        for key, rate in (("usd", 1.0), ("cost_usd", 1.0), ("ai_credits", USD_PER_AI_CREDIT), ("credits", USD_PER_AI_CREDIT)):
            v = u.get(key)
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                usd = (usd or 0.0) + float(v) * rate
                break
    if usd is not None:
        return Usage(usd=usd, estimated=False)
    return Usage(usd=ESTIMATED_USD_PER_SESSION * max(1, int(sessions)), estimated=True)
