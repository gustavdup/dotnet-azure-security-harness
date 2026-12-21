"""GH-ORG: who can access the organisation (3.4.0, Part B, job 3a in the harness repo).

GH-ACCESS (access.py) stays per repo. GH-ORG reads what belongs to the organisation that owns the
harness repo, once for the estate:

    owners       organisation members with the admin role         new one: FAIL (always blocks)
    apps         GitHub Apps installed on the organisation         new one: FAIL (always blocks)
    members      every other organisation member                   new one: WARN (backlog)
    two_factor   the organisation requires two-factor sign-in      off: FAIL
    base         default repository permission for members         write or admin: FAIL

"New" is against the baseline: the inventory recorded on the first run (state file, restored from
the cache like GH-ACCESS's). The baseline is not moved by later runs, so a new owner or app keeps
failing until it is accepted in the harness repo's estate.yml:

    github_org:
      baseline_recorded_at: 2026-12-22      # commit after reviewing the first run's inventory
      accepted_owners: [octocat]
      accepted_apps: [dependabot]           # app slug
      accepted_members: []

A lost cache with `baseline_recorded_at` set is never a quiet re-baseline: every owner and app not
accepted is reported (state_lost). The harness repo owned by a personal account has no organisation:
GH-ORG reports NOT_CONFIGURED there (D22), so it is optional in checks.yml.

Every GitHub read goes through an injected pager, so the logic is tested offline.
"""
from __future__ import annotations

import json
import re
import sys
from datetime import date, datetime, timezone
from pathlib import Path

from .scanners import Outcome

CHECK_ID = "GH-ORG"
STATE_VERSION = 1
WIDE_BASE = ("write", "admin")
_LOGIN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:\[bot\])?$")
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")


class CannotRead(Exception):
    """A GitHub read the token is not allowed (or that failed): ERROR, never a pass."""


def _all(pager, path: str) -> list:
    """Every item of a paged GitHub list. pager(path) -> (status, body, next path or None)."""
    out: list = []
    nxt: str | None = path
    pages = 0
    while nxt:
        pages += 1
        if pages > 50:
            raise CannotRead(f"{path}: more than 50 pages")
        code, body, nxt = pager(nxt)
        if code != 200:
            raise CannotRead(f"{path}: HTTP {code}")
        if isinstance(body, dict):   # the installations list is wrapped
            body = body.get("installations")
        if not isinstance(body, list):
            raise CannotRead(f"{path}: not a list")
        out.extend(body)
    return out


def inventory(pager, org: str) -> dict:
    """{owners, members, apps, two_factor, base} for one organisation. Raises CannotRead."""
    code, meta, _ = pager(f"/orgs/{org}")
    if code != 200 or not isinstance(meta, dict):
        raise CannotRead(f"/orgs/{org}: HTTP {code}")
    owners = sorted({str(m.get("login")) for m in _all(pager, f"/orgs/{org}/members?role=admin&per_page=100")
                     if isinstance(m, dict) and m.get("login")})
    everyone = sorted({str(m.get("login")) for m in _all(pager, f"/orgs/{org}/members?per_page=100")
                       if isinstance(m, dict) and m.get("login")})
    apps = sorted({str(i.get("app_slug") or i.get("app_id")) for i in _all(pager, f"/orgs/{org}/installations?per_page=100")
                   if isinstance(i, dict) and (i.get("app_slug") or i.get("app_id"))})
    # Both fields are only shown to an owner's token (or Administration: read); absent is unknown.
    tf = meta.get("two_factor_requirement_enabled")
    base = meta.get("default_repository_permission")
    return {"owners": owners, "members": [m for m in everyone if m not in owners], "apps": apps,
            "two_factor": tf if isinstance(tf, bool) else None, "base": str(base) if isinstance(base, str) else None}


def _accepted(cfg: dict, key: str, pattern) -> tuple[set[str], list[str]]:
    raw = (cfg or {}).get(key) or []
    if not isinstance(raw, list):
        return set(), [f"estate.yml github_org.{key} must be a list"]
    bad = [str(x) for x in raw if not isinstance(x, str) or not pattern.match(x)]
    return {str(x).lower() for x in raw if isinstance(x, str)}, ([f"estate.yml github_org.{key}: {', '.join(bad)} is not valid"] if bad else [])


def run(pager, repo_meta: tuple[int, dict], prev: dict | None, cfg: dict, now: datetime) -> tuple[Outcome, dict | None, dict]:
    """(outcome, new state or None to keep the old, report for the run archive).

    repo_meta: (HTTP status, /repos/<harness repo> body); its owner.type says whether there is an
    organisation at all."""
    code, meta = repo_meta
    rep: dict = {"check": CHECK_ID, "entries": []}
    if code != 200 or not isinstance(meta, dict):
        return Outcome("ERROR", "github_api_error", detail=f"the harness repo is not readable (HTTP {code})"), None, rep
    owner = meta.get("owner") if isinstance(meta.get("owner"), dict) else {}
    if owner.get("type") != "Organization":
        return (Outcome("NOT_RUN", "not_configured",
                        detail=f"the harness repo belongs to the personal account {owner.get('login', '?')}, which has no "
                               "organisation members, base permission or organisation apps to check"), None, rep)
    org = str(owner.get("login") or "")
    rep["organisation"] = org
    problems: list[str] = []
    acc_owners, p1 = _accepted(cfg, "accepted_owners", _LOGIN)
    acc_apps, p2 = _accepted(cfg, "accepted_apps", _SLUG)
    acc_members, p3 = _accepted(cfg, "accepted_members", _LOGIN)
    problems += p1 + p2 + p3
    marker = (cfg or {}).get("baseline_recorded_at")
    if marker is not None and not isinstance(marker, (date, str)):
        problems.append("estate.yml github_org.baseline_recorded_at must be a date (YYYY-MM-DD)")
    if problems:
        return Outcome("ERROR", "configuration_error", detail="; ".join(problems)), None, rep
    try:
        inv = inventory(pager, org)
    except CannotRead as exc:
        return (Outcome("ERROR", "token_cannot_read",
                        detail=f"{exc}: ESTATE_GITHUB_TOKEN needs organisation Members: read and Administration: read "
                               "(an owner's fine-grained token, or a GitHub App with those permissions)"), None, rep)
    rep["inventory"] = inv
    unknown = [k for k in ("two_factor", "base") if inv[k] is None]
    if unknown:
        return (Outcome("ERROR", "token_cannot_read",
                        detail=f"the organisation's {' and '.join(unknown)} setting is hidden from this token: give "
                               "ESTATE_GITHUB_TOKEN organisation Administration: read"), None, rep)

    base_ok = isinstance(prev, dict) and prev.get("version") == STATE_VERSION and prev.get("organisation") == org
    baseline = prev if base_ok else None
    new_state = None
    high, low = [], []
    if inv["two_factor"] is False:
        high.append("two-factor sign-in is not required for the organisation's members (Settings, Authentication security)")
    if inv["base"] in WIDE_BASE:
        high.append(f"the base permission for members is {inv['base']}: every member can {inv['base']} every repo "
                    "(set it to read or none)")
    if baseline is None:
        if marker:
            # The cache was lost after a reviewed baseline: compare with the accepted lists only.
            for o in inv["owners"]:
                if o.lower() not in acc_owners:
                    high.append(f"owner {o} is not in github_org.accepted_owners (state lost)")
            for a in inv["apps"]:
                if a.lower() not in acc_apps:
                    high.append(f"organisation app {a} is not in github_org.accepted_apps (state lost)")
            reason_if_high = "state_lost"
        else:
            reason_if_high = "org_settings_weak"
        new_state = {"version": STATE_VERSION, "organisation": org, "owners": inv["owners"], "members": inv["members"],
                     "apps": inv["apps"], "recorded_at": now.strftime("%Y-%m-%dT%H:%M:%SZ")}
        for k in ("owners", "apps", "members"):
            for x in inv[k]:
                rep["entries"].append({"kind": k[:-1], "key": x, "state": "Baseline"})
        if high:
            return (Outcome("FAIL", reason_if_high, 0, len(high), new_findings=len(high), detail="; ".join(high)[:900]),
                    new_state, rep)
        if not marker:
            # BASELINE (result.BASELINE_ALLOWED): the run is not green until someone reviews it.
            return (Outcome("BASELINE", "baseline_recorded",
                            detail=f"first run for {org}: recorded {len(inv['owners'])} owner(s), {len(inv['apps'])} app(s) and "
                                   f"{len(inv['members'])} member(s). Review them in the run archive (orgaccess.json), then "
                                   "commit github_org.baseline_recorded_at to the harness repo's .harness/estate.yml"),
                    new_state, rep)
        return Outcome("PASS", "ok", 1, 1, detail=f"state rebuilt for {org}; every owner and app is accepted"), new_state, rep

    # Compare with the baseline. It keeps what it recorded, minus what is gone.
    for kind, key, acc in (("owner", "owners", acc_owners), ("app", "apps", acc_apps), ("member", "members", acc_members)):
        before = {str(x).lower() for x in baseline.get(key) or []}
        for x in inv[key]:
            if x.lower() in before:
                state = "Baseline"
            elif x.lower() in acc:
                state = "Accepted"
            else:
                state = "New"
                (low if kind == "member" else high).append(
                    f"new organisation {kind} {x}" + (" (add it to github_org.accepted_members, or remove it)" if kind == "member"
                                                     else f" (confirm it, then add it to github_org.accepted_{key}, or remove it)"))
            rep["entries"].append({"kind": kind, "key": x, "state": state, "severity": "low" if kind == "member" else "high"})
    kept = {k: [x for x in baseline.get(k) or [] if str(x).lower() in {y.lower() for y in inv[k]}] for k in ("owners", "apps", "members")}
    new_state = {**baseline, **kept}
    total = len(inv["owners"]) + len(inv["apps"]) + len(inv["members"]) + 2
    if high:
        return (Outcome("FAIL", "org_access_drift" if any(s.startswith("new organisation") for s in high) else "org_settings_weak",
                        total - len(high) - len(low), total, new_findings=len(high), backlog_findings=len(low),
                        detail="; ".join(high + low)[:900]), new_state, rep)
    if low:
        return (Outcome("FAIL", "org_access_drift_warn", total - len(low), total, backlog_findings=len(low),
                        detail="; ".join(low)[:900]), new_state, rep)
    return Outcome("PASS", "ok", total, total, detail=f"{org}: no new owner, app or member; two-factor required; base {inv['base']}"), new_state, rep


def main(argv=None) -> int:
    """python -m harnesslib.orgaccess --state <file> [--archive-out <file>]: one GH-ORG run."""
    import argparse
    import os

    from . import __main__ as M
    from . import policy, tokens

    ap = argparse.ArgumentParser(prog="harnesslib.orgaccess")
    ap.add_argument("--state", required=True, help="state JSON (restored from the cache; written back)")
    ap.add_argument("--archive-out", default="", help="inventory report JSON for the run archive")
    a = ap.parse_args(argv)
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    state_path = Path(a.state)

    def go():
        reader = tokens.pick(os.environ, CHECK_ID)
        print(f"{CHECK_ID} reads with {reader[0]}", file=sys.stderr)
        prev = None
        if state_path.exists():
            try:
                prev = json.loads(state_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                prev = None
        cfg = (policy.load_yaml(M.S("estate.yml")) or {}).get("github_org") or {}
        o, st, rep = run(lambda p: M.gh_get_page(p, reader), M.gh_get(f"/repos/{repo}", reader), prev, cfg,
                         datetime.now(timezone.utc))
        if st is not None:
            state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = state_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(st, sort_keys=True), encoding="utf-8")
            tmp.replace(state_path)
        if a.archive_out:
            Path(a.archive_out).parent.mkdir(parents=True, exist_ok=True)
            Path(a.archive_out).write_text(json.dumps(rep, indent=1, sort_keys=True), encoding="utf-8")
        return o

    return M._with_start(CHECK_ID, go)


if __name__ == "__main__":
    sys.exit(main())
