"""The one acceptance rule (beta.5, PR A; MF4, S1, SM1). Used by the Integrity lock (label
harness-integrity-change) and by the sentinel (label harness-integrity-loosen).

accepted(label, head_sha, gh, event) holds only when all of these hold:
  1. the label is on the pull request now (issues/{n}/labels);
  2. the newest `labeled` event for that label (issues/{n}/events, read in full; more than
     EVENT_PAGES pages fails closed) was made by an actor of type User whose permission on the repo
     is write, maintain or admin (collaborators/{login}/permission). An App, a bot or a Triage user
     never accepts;
  3. that event is later than the NEWEST `pull_request` run of gate.yml for the head commit
     (actions/workflows/gate.yml/runs?head_sha=...&event=pull_request, in full). Both clocks are
     GitHub's. Every push, also a push back to an older commit, starts a new run, so a label added
     before it no longer counts (SM1). Zero runs: not accepted. Marking a draft ready also starts a
     run: label last;
  4. classify() says person, or dependabot with dependabot_ok (MF2: the workflow change is a pin bump
     only);
  5. every API read worked.
The harness never adds or removes a label (S1).
"""
from __future__ import annotations

import os

import urllib.parse
from dataclasses import dataclass, field

from .. import prclass as agentpr
from . import ApiError, get, pages, parse_time

EVENT_PAGES = 30
RUN_PAGES = 10
GATE_WORKFLOW = "gate.yml"
WRITE_ROLES = ("write", "maintain", "admin")


@dataclass
class Acceptance:
    ok: bool
    reason: str                       # why not (or "accepted")
    login: str = ""                   # who added the label
    labeled_at: str = ""              # GitHub's created_at of that labeled event
    run_at: str = ""                  # created_at of the newest gate run for the head commit
    cls: str = ""
    cls_reasons: list = field(default_factory=list)

    def line(self) -> str:
        if self.ok:
            return f"accepted by {self.login}, label added {self.labeled_at}, newest gate run {self.run_at}"
        return f"not accepted: {self.reason}"


def newest_labeled(events: list, label: str) -> dict | None:
    hits = [e for e in events if e.get("event") == "labeled" and str((e.get("label") or {}).get("name")) == label]
    return max(hits, key=lambda e: (parse_time(e.get("created_at")) is not None, str(e.get("created_at") or ""),
                                    int(e.get("id") or 0))) if hits else None


def writer(gh, repo: str, login: str) -> bool:
    data = get(gh, f"/repos/{repo}/collaborators/{urllib.parse.quote(login)}/permission")
    if not isinstance(data, dict):
        raise ApiError("collaborator permission: not an object")
    # `permission` maps maintain to write and triage to read, custom roles included; a custom role's
    # role_name is its own name (review of #330, S6).
    return str(data.get("permission") or "").lower() in ("write", "admin")


def newest_gate_run(gh, repo: str, head_sha: str, workflow: str = GATE_WORKFLOW) -> str:
    """created_at of the newest pull_request run of the gate for head_sha ('' when there is none)."""
    runs = pages(gh, f"/repos/{repo}/actions/workflows/{workflow}/runs", max_pages=RUN_PAGES, key="workflow_runs",
                 params={"head_sha": head_sha, "event": "pull_request"})
    times = [(parse_time(r.get("created_at")), str(r.get("created_at"))) for r in runs
             if r.get("head_sha") == head_sha and r.get("event") == "pull_request"]
    if any(t is None for t, _ in times):
        raise ApiError("a gate run has no readable created_at")
    return max(times)[1] if times else ""


def accepted(label: str, head_sha: str, gh, event: dict, *, cls: tuple | None = None,
             dependabot_ok: bool = False, workflow: str = GATE_WORKFLOW) -> Acceptance:
    """The acceptance decision. cls: a classify() answer already made (else it is made here).
    dependabot_ok: the MF2 pin-only rule holds for this change (lock only)."""
    pr = (event or {}).get("pull_request") or {}
    repo = str(((event or {}).get("repository") or {}).get("full_name") or "")
    n = pr.get("number")
    if not repo or not isinstance(n, int) or not head_sha:
        return Acceptance(False, "the event names no pull request")
    c, why = cls if cls is not None else agentpr.classify(event, gh)
    try:
        labels = {str(x.get("name")) for x in pages(gh, f"/repos/{repo}/issues/{n}/labels", max_pages=5)}
        if label not in labels:
            return Acceptance(False, f"the label {label} is not on the pull request", cls=c, cls_reasons=why)
        events = pages(gh, f"/repos/{repo}/issues/{n}/events", max_pages=EVENT_PAGES)
        ev = newest_labeled(events, label)
        moved = [str(e.get("created_at") or "") for e in events if e.get("event") == "base_ref_changed"]
        if ev is None:
            return Acceptance(False, f"no labeled event for {label}", cls=c, cls_reasons=why)
        actor = ev.get("actor") or {}
        login, at = str(actor.get("login") or ""), str(ev.get("created_at") or "")
        # A person, as the pin check's rollback rule (#324 R1): a User account, no [bot] login, not an
        # agent login (KNOWN_AGENT_LOGINS, HARNESS_AGENT_LOGINS, HARNESS_FULL_DRAFT_AUTHORS).
        from ..prclass import agent_logins
        drafts = os.environ.get("HARNESS_FULL_DRAFT_AUTHORS", "")
        not_people = agent_logins() | agent_logins(drafts)
        if (str(actor.get("type")) != "User" or not login or login.lower().endswith("[bot]")
                or login.lower() in not_people):
            return Acceptance(False, f"{label} was added by {login or 'an unknown actor'}, not a person", login, at,
                              cls=c, cls_reasons=why)
        if not writer(gh, repo, login):
            return Acceptance(False, f"{login} has no write access", login, at, cls=c, cls_reasons=why)
        run_at = newest_gate_run(gh, repo, head_sha, workflow)
    except ApiError as exc:
        return Acceptance(False, f"a GitHub read failed ({exc})", cls=c, cls_reasons=why)
    if not run_at:
        return Acceptance(False, f"no gate run for the head commit {head_sha[:12]} yet; add the label again after it starts",
                          login, at, cls=c, cls_reasons=why)
    if parse_time(at) is None or parse_time(at) <= parse_time(run_at):
        return Acceptance(False, f"{label} was added at {at}, before the newest gate run for this commit ({run_at}); "
                          "a person adds it again", login, at, run_at, c, why)
    # The pull request moved to another base after the label: the person read the diff against the
    # old one (`edited` starts no gate run, so the run clock does not see it; review of #330, S6).
    if any(parse_time(m) is None or parse_time(m) >= parse_time(at) for m in moved):
        return Acceptance(False, f"the pull request moved to another base after {label} was added; a person "
                          "adds it again", login, at, run_at, c, why)
    if c == agentpr.AGENT:
        return Acceptance(False, "an agent's pull request cannot be accepted", login, at, run_at, c, why)
    if c == agentpr.DEPENDABOT and not dependabot_ok:
        return Acceptance(False, "a Dependabot change other than a workflow pin bump cannot be accepted: a person redoes it",
                          login, at, run_at, c, why)
    return Acceptance(True, "accepted", login, at, run_at, c, why)
