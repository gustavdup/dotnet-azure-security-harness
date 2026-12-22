"""Ownership routing: who is assigned a self-improvement issue and who reviews its pull request
(plan 3.11). Group C2, 4.0.0.

The people come from the repo's own owners.yml (`owners:` role -> "@login" or "@org/team", written by
repo-baseline init), so nothing here names a person:

    category          assignee            reviewers
    dependency-fix    [Dev lead]          [Dev lead]
    missing-test      [Dev lead]          [Dev lead]
    repo-config       [Dev lead]          [Dev lead], [Security owner]
    new-gate          [Security owner]    [Security owner], [Dev lead]
    harness-fix       [Security owner]    [Security owner], [Dev lead]

Optional `routes:` in owners.yml refines it by path (the first rule that matches wins):

    routes:
      - paths: ["infra/**", "**/*.tf"]       # globs; any changed or affected path matching
        category: repo-config                # optional: only this category
        assignee: "[Network owner]"          # a role from owners: or a login
        reviewers: ["[Network owner]", "[Security owner]"]

A team cannot be assigned (GitHub assigns people only), so a team goes to `teams` (review requests).
A bot or agent login is never routed to. A role with no owner means nobody, never the role text.
"""
from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

ROLE_DEV, ROLE_SEC, ROLE_NET = "[Dev lead]", "[Security owner]", "[Network owner]"
DEFAULTS = {
    "dependency-fix": (ROLE_DEV, (ROLE_DEV,)),
    "missing-test": (ROLE_DEV, (ROLE_DEV,)),
    "repo-config": (ROLE_DEV, (ROLE_DEV, ROLE_SEC)),
    "new-gate": (ROLE_SEC, (ROLE_SEC, ROLE_DEV)),
    "harness-fix": (ROLE_SEC, (ROLE_SEC, ROLE_DEV)),
}
FALLBACK = (ROLE_DEV, (ROLE_DEV,))
_LOGIN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_TEAM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$")


@dataclass
class Route:
    assignees: list = field(default_factory=list)
    reviewers: list = field(default_factory=list)
    teams: list = field(default_factory=list)      # "org/team" review requests (team_reviewers: the part after "/")


def owners_path() -> Path:
    from .. import paths
    return paths.settings_dir() / "owners.yml"


def _agents() -> set:
    raw = os.environ.get("HARNESS_AGENT_LOGINS", "")
    return {x.strip().lower() for x in re.split(r"[\s,]+", raw) if x.strip()}


def _load(owners_file) -> tuple[dict, list]:
    from ..policy import PolicyError, load_owners, load_yaml
    if not owners_file or not Path(owners_file).exists():
        return {}, []
    roles = load_owners(Path(owners_file))
    routes = (load_yaml(Path(owners_file)) or {}).get("routes") or []
    if not isinstance(routes, list) or not all(isinstance(r, dict) for r in routes):
        raise PolicyError("owners.yml: routes must be a list of {paths, category?, assignee?, reviewers?}")
    for i, r in enumerate(routes):
        if set(r) - {"paths", "category", "assignee", "reviewers"}:
            raise PolicyError(f"owners.yml routes[{i}]: only paths, category, assignee and reviewers")
        if not isinstance(r.get("paths", []), list) or not isinstance(r.get("reviewers", []), list):
            raise PolicyError(f"owners.yml routes[{i}]: paths and reviewers are lists")
    return roles, routes


def _resolve(who: str, roles: dict) -> list[str]:
    """A role or a login -> cleaned logins and teams (no "@", no bots, no agents, no unmapped role)."""
    who = str(who or "").strip()
    if not who:
        return []
    if who.startswith("["):
        who = roles.get(who, "")
    out = []
    for part in re.split(r"[\s,]+", who):
        p = part.strip().lstrip("@")
        if not p or p.lower().endswith("[bot]") or p.lower() in _agents():
            continue
        if _LOGIN.match(p) or _TEAM.match(p):
            out.append(p)
    return out


def _match(paths: list, globs: list) -> bool:
    for p in paths:
        q = str(p).replace("\\", "/").lstrip("./")
        for g in globs:
            g = str(g)
            if fnmatch.fnmatch(q, g) or fnmatch.fnmatch(q, g.removeprefix("**/")) or q.startswith(g.rstrip("*").rstrip("/") + "/"):
                return True
    return False


def route(category: str, paths: list, owners_file) -> Route:
    """Assignees and reviewers for a task of this category touching these paths."""
    roles, routes = _load(owners_file)
    assignee, reviewers = DEFAULTS.get(category, FALLBACK)
    for r in routes:
        if r.get("category") and r["category"] != category:
            continue
        if r.get("paths") and not _match(paths or [], r["paths"]):
            continue
        assignee = r.get("assignee", assignee)
        reviewers = tuple(r.get("reviewers") or reviewers)
        break
    out = Route()
    for x in _resolve(assignee, roles):
        (out.teams if "/" in x else out.assignees).append(x)
    for who in reviewers:
        for x in _resolve(who, roles):
            target = out.teams if "/" in x else out.reviewers
            if x not in target:
                target.append(x)
    return out


def owner_logins(owner: str, owners_file) -> list[str]:
    """People to assign for a check's owner text ("[Dev lead]", "@login"); teams are left out."""
    roles, _routes = _load(owners_file)
    return [x for x in _resolve(owner, roles) if "/" not in x]
