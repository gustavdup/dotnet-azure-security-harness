"""Who made this pull request: agent, person or dependabot (beta.5, PR A; P10, MF3). Core module: HX-BOTPR,
PR-06 and the add-on's Integrity checks import it from here.

classify(event, gh) is the one rule. HX-BOTPR (botpr.applies), PR-06's agent-PR test, the lock, the
light checks and the sentinel all use it.

agent when any of these holds:
  - the author is an agent login (HARNESS_AGENT_LOGINS plus KNOWN_AGENT_LOGINS, with and without
    "[bot]");
  - the author is a Bot other than dependabot[bot];
  - any commit in pulls/{n}/commits has an agent login as author or committer (a commit the API proves
    is already on the default branch, in a pull request into another branch, is not counted: it was
    reviewed and merged there; as botpr.gather);
  - the head ref starts with a reserved prefix (selfimprove.names.RESERVED_BRANCH_PREFIXES);
  - the commit list holds 250 entries (GitHub's cap: the rest cannot be read);
  - the commit list cannot be read (fail closed).
person instead of agent (the promotion exception, MF3) when all of these hold: the head branch is in
the base repo, that branch has branch rules with `pull_request` and a required status check named
"Branch verdict", and the author is not an agent (login or Bot). Reason "promotion: <head ref>".
A reserved-prefix head ref is never a promotion.
dependabot when the author is dependabot[bot] (type Bot) and every commit's author is dependabot[bot]
and every committer is dependabot[bot] or web-flow. Any other commit makes it agent.
"""
from __future__ import annotations

import os
import re
import urllib.parse

from .ghread import ApiError, get, pages

# The cloud agents' own logins (more in HARNESS_AGENT_LOGINS). Here, not in botpr, so the integrity jobs
# that run base code import no more than they must (review of #330, M5); botpr re-exports it.
KNOWN_AGENT_LOGINS = ("copilot", "copilot-swe-agent", "copilot-swe-agent[bot]")

AGENT, PERSON, DEPENDABOT = "agent", "person", "dependabot"
DEPENDABOT_LOGIN = "dependabot[bot]"
DEPENDABOT_COMMITTERS = ("dependabot[bot]", "web-flow")
COMMIT_CAP = 250                  # GitHub lists at most 250 commits of a pull request
PROMOTION_CHECK = "Branch verdict"
AGENT_LOGINS_ENV = "HARNESS_AGENT_LOGINS"


def _norm(login) -> str:
    return str(login or "").strip().lower()


def _both(login: str) -> set:
    base = login[:-5] if login.endswith("[bot]") else login
    return {base, base + "[bot]"} if base else set()


def agent_logins(extra=None) -> set:
    """Every agent login, lower case, in both spellings (x and x[bot]): HARNESS_AGENT_LOGINS (or extra)
    plus KNOWN_AGENT_LOGINS."""
    raw = os.environ.get(AGENT_LOGINS_ENV, "") if extra is None else extra
    if isinstance(raw, str):
        raw = re.split(r"[\s,]+", raw)
    out: set = set()
    for x in list(raw or []) + list(KNOWN_AGENT_LOGINS):
        out |= _both(_norm(x))
    return out


def _reserved(head_ref: str) -> bool:
    from .selfimprove import names
    return str(head_ref or "").lower().startswith(tuple(p.lower() for p in names.RESERVED_BRANCH_PREFIXES))


def _commit_logins(c: dict) -> tuple:
    def login(who):
        return _norm(((c or {}).get(who) or {}).get("login"))
    return login("author"), login("committer")


def commits(gh, repo: str, number: int) -> list:
    """The pull request's commits (at most COMMIT_CAP). ApiError when they cannot be read."""
    return pages(gh, f"/repos/{repo}/pulls/{number}/commits", max_pages=3)


def on_default_branch(gh, event: dict, sha: str) -> bool:
    """True only when the API proves the commit is reachable from the default branch and the pull
    request does not target it. Unknown counts as not (the commit is then counted: fail closed)."""
    repo = (event.get("repository") or {})
    name = str(repo.get("full_name") or "")
    default = str(repo.get("default_branch") or "")
    base_ref = str(((event.get("pull_request") or {}).get("base") or {}).get("ref") or "")
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        return False
    try:
        if not default:     # the event may not carry it: read it from the API
            default = str((get(gh, f"/repos/{name}") or {}).get("default_branch") or "")
        if not default or base_ref == default:
            return False
        cmp_ = get(gh, f"/repos/{name}/compare/{urllib.parse.quote(default, safe='/')}...{sha}")
    except ApiError:
        return False
    return str((cmp_ or {}).get("status") or "") in ("behind", "identical")


def is_promotion(gh, event: dict) -> tuple:
    """(True, reason) when the head branch is a protected branch of the base repo (MF3). Any read
    failure is (False, why)."""
    pr = event.get("pull_request") or {}
    repo = str((event.get("repository") or {}).get("full_name") or "")
    head = pr.get("head") or {}
    head_repo = str((head.get("repo") or {}).get("full_name") or "")
    ref = str(head.get("ref") or "")
    if not repo or not ref or head_repo.lower() != repo.lower():
        return False, "the head branch is not in this repository"
    if _reserved(ref):
        return False, f"{ref} is a reserved agent branch"
    try:
        rules = pages(gh, f"/repos/{repo}/rules/branches/{urllib.parse.quote(ref, safe='/')}", max_pages=5)
    except ApiError as exc:
        return False, f"the branch rules of {ref} could not be read ({exc})"
    types = {str(r.get("type")) for r in rules}
    checks = set()
    for r in rules:
        if r.get("type") == "required_status_checks":
            for c in ((r.get("parameters") or {}).get("required_status_checks") or []):
                checks.add(str((c or {}).get("context") or ""))
    if "pull_request" in types and PROMOTION_CHECK in checks:
        return True, f"promotion: {ref}"
    return False, f"{ref} has no branch rules requiring a pull request and {PROMOTION_CHECK!r}"


def classify(event: dict, gh, agent_logins_extra=None) -> tuple:
    """(AGENT | PERSON | DEPENDABOT, reasons). Reads pulls/{n}/commits and, for a possible promotion,
    the head branch's rules. Never raises for an API failure: that is AGENT with the reason."""
    pr = (event or {}).get("pull_request") or {}
    repo = str(((event or {}).get("repository") or {}).get("full_name") or "")
    user = pr.get("user") or {}
    author, atype = _norm(user.get("login")), str(user.get("type") or "")
    head_ref = str((pr.get("head") or {}).get("ref") or "")
    agents = agent_logins(agent_logins_extra)
    if not author or not repo or not isinstance(pr.get("number"), int):
        return AGENT, ["the event names no pull request, repository or author (fail closed)"]
    if author in agents:
        return AGENT, [f"the author {author} is an agent login"]
    dependabot = author == DEPENDABOT_LOGIN and atype == "Bot"
    if (atype == "Bot" or author.endswith("[bot]")) and not dependabot:
        return AGENT, [f"the author {author} is a bot"]
    reasons: list = []
    try:
        listed = commits(gh, repo, pr["number"])
    except ApiError as exc:
        listed, reasons = None, [f"the commit list could not be read ({exc}): judged as an agent's"]
    if listed is not None:
        if len(listed) >= COMMIT_CAP:
            reasons.append(f"{len(listed)} commits (GitHub's cap): the rest cannot be read")
        for c in listed:
            a, cm = _commit_logins(c)
            sha = str(c.get("sha") or "")[:12]
            if dependabot:
                if a != DEPENDABOT_LOGIN or cm not in DEPENDABOT_COMMITTERS:
                    reasons.append(f"commit {sha} by {a or 'an unknown author'} (committer {cm or 'unknown'}) "
                                   "is not Dependabot's")
                elif ((c.get("commit") or {}).get("verification") or {}).get("verified") is not True:
                    # The logins come from the commit's e-mail, which anyone can set; GitHub's signature
                    # check cannot be forged (as updates.py for the auto-merge; review of #330, M3).
                    reasons.append(f"commit {sha} carries Dependabot's name but not GitHub's verified signature")
            else:
                hits = sorted({x for x in (a, cm) if x in agents})
                if hits and on_default_branch(gh, event, str(c.get("sha") or "")):
                    # Already on the default branch: reviewed and merged there (a branch that merges the
                    # default branch in carries it). Not this pull request's agent work (as botpr.gather).
                    continue
                if hits:
                    reasons.append(f"commit {sha} has an agent as author or committer ({', '.join(hits)})")
    if dependabot:
        return (AGENT, reasons) if reasons else (DEPENDABOT, ["the author and every commit are Dependabot's"])
    if _reserved(head_ref):
        reasons.append(f"the head branch {head_ref} has a reserved agent prefix")
    if not reasons:
        return PERSON, [f"the author {author} is a person and no commit is an agent's"]
    ok, why = is_promotion(gh, event)
    if ok:
        return PERSON, [why] + [f"(not counted: {r})" for r in reasons]
    return AGENT, reasons + [f"not a promotion: {why}"]
