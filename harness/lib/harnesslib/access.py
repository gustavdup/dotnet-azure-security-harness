"""GH-ACCESS: who and what can get into the repo, and what changed since the last run (3.3.0).

Read-only. Inventories, per repo:

    collaborator  people with access (affiliation=all) and their role; outside collaborators marked
    invitation    pending collaborator invitations and their permission
    team          teams with access (organisation repos)
    deploy_key    deploy keys and whether they can write
    webhook       webhooks: the URL host only (never the path, query, user info or secret)
    app           GitHub Apps installed on the organisation, with their permissions
    runner        self-hosted runners registered on the repo

Every entry has a stable key (collaborator:<login>:<role>, deploy_key:<id>:write, ...). A change
of permission is a new key, so read -> admin shows as a new admin entry.

Decision (harness/README.md, "GH-ACCESS"):

- The first run that can read a category records its baseline: BASELINE baseline_recorded (3.3.0,
  review A1: quiet, shown as "baseline recorded", no Teams post, never a pass; any FAIL or ERROR of the
  same run wins over it). The detail lists the unaccepted high entries it absorbed. The owner
  removes what is not expected, accepts every expected high entry, then commits
  `baseline_recorded_at: YYYY-MM-DD` to accepted-access.yml.
- From the second night on the marker is required: without it the run is FAIL baseline_marker_missing
  with the line to commit, every night until it is committed (3.3.0 final round, R1-I2/R2-I6). "Not
  the first night" means a saved state exists OR the nightly workflow has an earlier completed run in
  the Actions run history (Actions: read), so deleting the cache before every night does not make
  each night a quiet first baseline. History that cannot be read, with no state and no marker, is
  ERROR. Remaining limit: someone who can delete workflow runs as well as caches can still make a
  night look like the first.
- With that marker present, a category with no saved state (the cache was cleared or evicted, the
  file was not in the expected shape, or the category could not be read on the night the state was
  rebuilt) is not re-baselined (3.3.0 review M2): it is compared
  with accepted-access.yml only. Every unaccepted high entry is FAIL state_lost and stays
  pending (a finding every night) until it is accepted or removed; warn entries are taken into
  the new baseline and listed. The cache can be cleared by anyone with write access, while
  accepted-access.yml changes only through a reviewed pull request, so only the file can say
  "a baseline was recorded before". To re-baseline on purpose, remove the marker in a reviewed
  pull request, let one nightly record the baseline, then commit the marker again.
- An entry first seen after the baseline is pending: a finding every run until it is accepted in
  accepted-access.yml or removed. High (admin, maintain or write access, a write deploy key, a
  webhook, an app, a runner) counts as NEW_FINDINGS; warn (triage or read access, a read deploy
  key) as BACKLOG_FINDINGS. The GH-ACCESS gate is block-new, so warn-only shows WARN.
- A category the token cannot read (401, 403, 404, a body that is not a list) is ERROR naming the
  permission it needs, never "none". A category GitHub cannot show for this owner (apps on a
  personal account) is NOT_CONFIGURED with the reason; it is never counted as passed.
- PASS only when every readable category was read in full, has a baseline, and nothing is pending.

State ("since the last run") is a JSON file restored from the actions cache of the default
branch. It holds SHA-256 hashes of the keys and first-seen dates, never logins or hosts in clear
(pull request runs can read the default branch's caches). A missing or malformed state file is
untrusted: the run records a baseline, never passes. A category that could not be read keeps its
previous state, so a partial inventory never becomes the baseline.

Every external call goes through an injected function (gh_pages), so the logic is unit tested
offline from recorded fixtures.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from . import tokens
from .scanners import Outcome

CHECK_ID = "GH-ACCESS"
STATE_VERSION = 1
MAX_ITEMS = 1000            # per category; more is reported as truncated (partial), never silently cut
MAX_ACCEPT_DAYS = 365       # an accepted-access entry may last at most this long (created to expires)
SOON_DAYS = 14
KINDS = ("collaborator", "invitation", "team", "deploy_key", "webhook", "app", "runner")
HIGH_ROLES = {"admin", "maintain", "write", "push"}
WARN_ROLES = {"triage", "read", "pull"}
_HASH = re.compile(r"^[0-9a-f]{32}$")
_DAY = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# Fine-grained permission each endpoint needs. VERIFY against GitHub's per-endpoint permission
# tables (as repo-baseline verify does): the job token has none of the Administration or Webhooks
# permissions, so these categories need BASELINE_TOKEN (or ESTATE_READER_TOKEN).
PERMISSION = {
    "collaborator": "repository permission 'Metadata: read' (private repos: 'Administration: read')",
    "invitation": "repository permission 'Administration: read'",
    "team": "repository permission 'Administration: read'",
    "deploy_key": "repository permission 'Administration: read'",
    "webhook": "repository permission 'Webhooks: read'",
    "app": "organisation permission 'Administration: read' (an organisation owner's token)",
    "runner": "repository permission 'Administration: read'",
}
TOKEN_HELP = ("BASELINE_TOKEN or ESTATE_READER_TOKEN: one fine-grained token with read-only "
              + tokens.READER_PERMISSIONS)
PERSONAL_APPS = ("personal account: GitHub has no API that lists the apps installed on a personal account for a "
                 "personal access token (it needs a GitHub App user token). Review Settings > Applications > "
                 "Installed GitHub Apps by hand, or move the repo to an organisation")
FIX = {
    "collaborator": "remove the collaborator or lower the role (Settings > Collaborators and teams)",
    "invitation": "cancel the invitation (Settings > Collaborators and teams)",
    "team": "remove the team or lower its role (Settings > Collaborators and teams)",
    "deploy_key": "delete the deploy key (Settings > Deploy keys); a write key can push past pull requests",
    "webhook": "delete the webhook (Settings > Webhooks) and rotate its secret if it was not yours",
    "app": "uninstall the app or reduce its repository access (Organization settings > GitHub Apps)",
    "runner": "remove the runner (Settings > Actions > Runners); a self-hosted runner runs workflow code on that machine",
}


class AccessConfigError(ValueError):
    """accepted-access.yml is unreadable or an entry is invalid: ERROR configuration_error, never PASS."""


@dataclass
class Entry:
    kind: str
    key: str
    name: str
    permission: str
    severity: str                  # high | warn
    note: str = ""                 # "outside collaborator", app repository_selection, runner labels


@dataclass
class Category:
    kind: str
    status: str                    # ok | infra | not_configured | not_applicable
    entries: list[Entry] = field(default_factory=list)
    why: str = ""
    truncated: bool = False

    @property
    def complete(self) -> bool:
        return self.status == "ok" and not self.truncated


# --------------------------------------------------------------------------- reading


def read_list(gh_pages, path: str, key: str | None = None) -> tuple[int, list | None, bool]:
    """(status, items, truncated) for a list endpoint, every page. gh_pages(path) -> (status, body,
    next path or None). key: the list inside an object body (runners, installations). A body that
    is not the expected shape is status -1 (unreadable)."""
    items: list = []
    nxt = path
    while nxt:
        code, body, nxt = gh_pages(nxt)
        if code != 200:
            return code, None, False
        if key is not None:
            body = body.get(key) if isinstance(body, dict) else None
        if not isinstance(body, list):
            return -1, None, False
        items += body
        if len(items) >= MAX_ITEMS:
            return 200, items[:MAX_ITEMS], bool(nxt) or len(items) > MAX_ITEMS
    return 200, items, False


def _unreadable(kind: str, code: int) -> Category:
    what = {0: "GitHub could not be reached", -1: "GitHub returned a body that is not a list"}.get(
        code, f"HTTP {code}" + (" (GitHub also answers 404 for what the token may not see)" if code == 404 else ""))
    return Category(kind, "infra", why=f"{kind}: {what}; the token cannot read it. Needs {PERMISSION[kind]} "
                                       f"({TOKEN_HELP})")


def _role(c: dict) -> str:
    r = str(c.get("role_name") or "").strip().lower()
    if r:
        return r
    p = c.get("permissions") or {}
    for name in ("admin", "maintain", "push", "triage", "pull"):
        if p.get(name):
            return {"push": "write", "pull": "read"}[name] if name in ("push", "pull") else name
    return "unknown"


def _role_severity(role: str) -> str:
    # A custom repository role or an unknown value is treated as high: it may include write.
    return "warn" if role in WARN_ROLES else "high"


def webhook_host(url) -> str:
    """The host of a webhook URL and nothing else: urlparse().hostname drops user:password@, the
    port, the path and the query (netloc would keep the user info)."""
    try:
        host = urlparse(str(url or "")).hostname
    except ValueError:
        host = None
    return (host or "unknown-host").lower()


def inventory(gh_pages, repo: str, meta: dict) -> dict[str, Category]:
    """Every category for one repo. meta: GET /repos/{repo}."""
    owner = meta.get("owner") or {}
    org = owner.get("type") == "Organization"
    login = str(owner.get("login") or repo.split("/")[0])
    base = f"/repos/{repo}"
    cats: dict[str, Category] = {}

    code, items, trunc = read_list(gh_pages, f"{base}/collaborators?affiliation=all&per_page=100")
    if items is None:
        cats["collaborator"] = _unreadable("collaborator", code)
    else:
        outside: set[str] = set()
        note = ""
        if org:
            oc, out, _ = read_list(gh_pages, f"{base}/collaborators?affiliation=outside&per_page=100")
            if out is None:
                note = f"outside collaborators not marked (HTTP {oc})"
            outside = {str(x.get("login")) for x in out or []}
        cat = Category("collaborator", "ok", truncated=trunc, why=note)
        for c in items:
            who, role = str(c.get("login") or "?"), _role(c)
            mark = "outside collaborator" if who in outside else ("" if org or who == login else "collaborator on a personal account")
            cat.entries.append(Entry("collaborator", f"collaborator:{who}:{role}", who, role, _role_severity(role), mark))
        cats["collaborator"] = cat

    code, items, trunc = read_list(gh_pages, f"{base}/invitations?per_page=100")
    if items is None:
        cats["invitation"] = _unreadable("invitation", code)
    else:
        cat = Category("invitation", "ok", truncated=trunc)
        for i in items:
            who = str((i.get("invitee") or {}).get("login") or (i.get("invitee") or {}).get("id") or "?")
            perm = str(i.get("permissions") or "unknown").lower()
            perm = {"pull": "read", "push": "write"}.get(perm, perm)
            cat.entries.append(Entry("invitation", f"invitation:{who}:{perm}", who, perm, _role_severity(perm), "pending invitation"))
        cats["invitation"] = cat

    if org:
        code, items, trunc = read_list(gh_pages, f"{base}/teams?per_page=100")
        if items is None:
            cats["team"] = _unreadable("team", code)
        else:
            cat = Category("team", "ok", truncated=trunc)
            for t in items:
                slug = str(t.get("slug") or "?")
                perm = str(t.get("permission") or "unknown").lower()
                perm = {"pull": "read", "push": "write"}.get(perm, perm)
                cat.entries.append(Entry("team", f"team:{slug}:{perm}", slug, perm, _role_severity(perm)))
            cats["team"] = cat
    else:
        cats["team"] = Category("team", "not_applicable", why="personal account: no teams")

    code, items, trunc = read_list(gh_pages, f"{base}/keys?per_page=100")
    if items is None:
        cats["deploy_key"] = _unreadable("deploy_key", code)
    else:
        cat = Category("deploy_key", "ok", truncated=trunc)
        for k in items:
            # read_only missing is treated as write: never assume less access than GitHub shows.
            rw = "read" if k.get("read_only") is True else "write"
            cat.entries.append(Entry("deploy_key", f"deploy_key:{k.get('id')}:{rw}", str(k.get("title") or k.get("id")),
                                     rw, "high" if rw == "write" else "warn"))
        cats["deploy_key"] = cat

    code, items, trunc = read_list(gh_pages, f"{base}/hooks?per_page=100")
    if items is None:
        cats["webhook"] = _unreadable("webhook", code)
    else:
        cat = Category("webhook", "ok", truncated=trunc)
        for h in items:
            host = webhook_host((h.get("config") or {}).get("url"))
            state = "active" if h.get("active", True) else "inactive"
            cat.entries.append(Entry("webhook", f"webhook:{h.get('id')}:{host}", host, state, "high"))
        cats["webhook"] = cat

    if org:
        code, items, trunc = read_list(gh_pages, f"/orgs/{login}/installations?per_page=100", key="installations")
        if items is None:
            cats["app"] = _unreadable("app", code)
        else:
            cat = Category("app", "ok", truncated=trunc)
            for a in items:
                slug = str(a.get("app_slug") or a.get("app_id") or "?")
                perms = ",".join(f"{k}={v}" for k, v in sorted((a.get("permissions") or {}).items()))
                sel = str(a.get("repository_selection") or "unknown")
                cat.entries.append(Entry("app", f"app:{slug}:{perms}", slug, perms or "none", "high",
                                         f"repository_selection={sel} (counted for every repo)"))
            cats["app"] = cat
    else:
        cats["app"] = Category("app", "not_configured", why=PERSONAL_APPS)

    code, items, trunc = read_list(gh_pages, f"{base}/actions/runners?per_page=100", key="runners")
    if items is None:
        cats["runner"] = _unreadable("runner", code)
    else:
        cat = Category("runner", "ok", truncated=trunc)
        for r in items:
            name = str(r.get("name") or r.get("id") or "?")
            labels = ",".join(sorted(str(x.get("name")) for x in r.get("labels") or [] if isinstance(x, dict)))
            cat.entries.append(Entry("runner", f"runner:{name}", name, "self-hosted", "high", f"labels={labels}"))
        cats["runner"] = cat
    return cats


# --------------------------------------------------------------------------- accepted list


@dataclass
class Accepted:
    id: str
    key: str
    reason: str
    owner: str
    approved_by: str
    created: date
    expires: date


ACCEPT_REQUIRED = ("id", "key", "reason", "owner", "approved_by", "created", "expires")


def _day(v, what: str) -> date:
    if isinstance(v, datetime):
        return v.date()
    if isinstance(v, date):
        return v
    s = str(v or "").strip()
    if not _DAY.match(s):
        raise AccessConfigError(f"{what} must be YYYY-MM-DD, not {s!r}")
    try:
        return date.fromisoformat(s)
    except ValueError:
        raise AccessConfigError(f"{what} is not a real date: {s!r}") from None


def baseline_marker(data, today: date) -> date | None:
    """accepted-access.yml `baseline_recorded_at` (the owner commits it after reviewing the first
    baseline), or None. A value that is not a real date, or is in the future, is AccessConfigError."""
    if not isinstance(data, dict) or data.get("baseline_recorded_at") in (None, ""):
        return None
    v = data["baseline_recorded_at"]
    d = v if isinstance(v, date) and not isinstance(v, datetime) else _day(v, "accepted-access.yml baseline_recorded_at")
    if d > today:
        raise AccessConfigError(f"accepted-access.yml baseline_recorded_at {d} is in the future")
    return d


def load_accepted(data, today: date) -> tuple[dict[str, Accepted], list[str]]:
    """({key: entry} for active entries, notes). Raises AccessConfigError for an invalid file or
    entry (the check is then ERROR, never PASS). Expired entries are notes and accept nothing."""
    if data is None:
        return {}, []
    if not isinstance(data, dict):
        raise AccessConfigError("accepted-access.yml must be a mapping with `accepted:`")
    entries = data.get("accepted")
    if entries is None:
        return {}, []
    if not isinstance(entries, list):
        raise AccessConfigError("accepted-access.yml: `accepted` must be a list")
    active: dict[str, Accepted] = {}
    notes: list[str] = []
    seen: set[str] = set()
    for n, e in enumerate(entries, 1):
        where = f"accepted-access.yml entry {n}"
        if not isinstance(e, dict):
            raise AccessConfigError(f"{where}: not a mapping")
        missing = [k for k in ACCEPT_REQUIRED if not str(e.get(k) or "").strip()]
        if missing:
            raise AccessConfigError(f"{where} ({e.get('id', '?')}): missing {', '.join(missing)}")
        a = Accepted(str(e["id"]).strip(), str(e["key"]).strip(), str(e["reason"]).strip(), str(e["owner"]).strip(),
                     str(e["approved_by"]).strip(), _day(e["created"], f"{where} created"), _day(e["expires"], f"{where} expires"))
        where = f"accepted access {a.id}"
        if a.id in seen:
            raise AccessConfigError(f"{where}: duplicate id")
        seen.add(a.id)
        if a.key.split(":", 1)[0] not in KINDS or ":" not in a.key:
            raise AccessConfigError(f"{where}: key must start with one of {', '.join(KINDS)} and a colon "
                                    f"(copy it from the GH-ACCESS detail), not {a.key[:60]!r}")
        if a.approved_by.casefold() == a.owner.casefold():
            raise AccessConfigError(f"{where}: approver must not be the owner")
        if a.created > today:
            raise AccessConfigError(f"{where}: created {a.created} is in the future")
        if a.created > a.expires:
            raise AccessConfigError(f"{where}: created {a.created} is after expires {a.expires}")
        if (a.expires - a.created).days > MAX_ACCEPT_DAYS:
            raise AccessConfigError(f"{where}: may last at most {MAX_ACCEPT_DAYS} days ({a.created} to {a.expires})")
        if a.expires < today:
            notes.append(f"accepted access {a.id} ({a.key}) expired on {a.expires}; owner {a.owner}")
            continue
        if (a.expires - today).days <= SOON_DAYS:
            notes.append(f"accepted access {a.id} expires {a.expires}; owner {a.owner}")
        active[a.key] = a
    return active, notes


# --------------------------------------------------------------------------- state


def key_hash(repo: str, key: str) -> str:
    return hashlib.sha256(f"{repo.lower()}\n{key}".encode("utf-8")).hexdigest()[:32]


def valid_state(raw) -> dict | None:
    """The restored state when it has exactly the expected shape, else None. The cache is
    untrusted input: anything unexpected means "no state" (a baseline run), never "nothing new"."""
    if not isinstance(raw, dict) or raw.get("version") != STATE_VERSION or not isinstance(raw.get("categories"), dict):
        return None
    out = {}
    for kind, c in raw["categories"].items():
        if kind not in KINDS or not isinstance(c, dict):
            return None
        base, pend = c.get("baseline"), c.get("pending")
        if not isinstance(base, list) or not isinstance(pend, dict):
            return None
        if not all(isinstance(h, str) and _HASH.match(h) for h in base):
            return None
        if not all(isinstance(h, str) and _HASH.match(h) and isinstance(d, str) and _DAY.match(d) for h, d in pend.items()):
            return None
        if len(base) > 10 * MAX_ITEMS or len(pend) > 10 * MAX_ITEMS:
            return None
        out[kind] = {"baseline": sorted(set(base)), "pending": dict(pend)}
    return {"version": STATE_VERSION, "recorded_at": str(raw.get("recorded_at") or "")[:30], "categories": out}


# --------------------------------------------------------------------------- decision


def _auto_accepted(e: Entry, meta: dict) -> bool:
    """The owner of a personal-account repo is always an admin collaborator and cannot be removed."""
    owner = meta.get("owner") or {}
    return (owner.get("type") != "Organization" and e.kind == "collaborator"
            and e.name == str(owner.get("login") or "") and e.permission == "admin")


def _line(e: Entry, extra: str = "") -> str:
    bits = [e.key] + ([e.note] if e.note else []) + ([extra] if extra else [])
    return " ".join([bits[0]] + [f"({b})" for b in bits[1:]])


def evaluate(cats: dict[str, Category], repo: str, meta: dict, prev_raw, accepted_raw, today: date,
             now: datetime | None = None, history: tuple[bool | None, str] = (None, "run history not read")
             ) -> tuple[Outcome, dict, dict]:
    """(outcome, new state, report). Pure: no I/O. history: earlier_runs() for this nightly."""
    now = now or datetime.now(timezone.utc)
    try:
        accepted, notes = load_accepted(accepted_raw, today)
        marker = baseline_marker(accepted_raw, today)
    except AccessConfigError as exc:
        prev = valid_state(prev_raw)
        return (Outcome("ERROR", "configuration_error", detail=str(exc)[:300]),
                prev or {"version": STATE_VERSION, "recorded_at": "", "categories": {}}, {"error": str(exc)})
    prev = valid_state(prev_raw)
    if prev_raw is not None and prev is None:
        notes.append("the saved state was not in the expected shape and was ignored (a new baseline is recorded)")
    prev_cats = (prev or {}).get("categories") or {}
    new_state = {"version": STATE_VERSION, "recorded_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                 "categories": {k: {"baseline": list(v["baseline"]), "pending": dict(v["pending"])} for k, v in prev_cats.items()}}

    high, warn, absorbed, removed, baseline_kinds, lost_kinds = [], [], [], [], [], []
    # The reviewed marker says a baseline was recorded: from then on a category with no saved state
    # (the whole state lost or malformed, or a category that was unreadable on the night the state
    # was rebuilt) is compared with accepted-access.yml only, never quietly re-baselined.
    state_lost = marker is not None
    # No marker although a baseline exists from an earlier night: FAIL baseline_marker_missing
    # (decision 4 of the 3.3.0 final round: from the second night, no grace period). The date to
    # commit is any day up to today; today is offered.
    # The saved state lives in the Actions cache, which anyone with write access can delete before
    # every night; so the first night is also decided by the Actions run history (an earlier
    # completed run of this nightly means it is not the first night). Unreadable history without
    # the marker and without a state is ERROR, never a quiet baseline.
    earlier, history_why = history
    marker_missing = marker is None and (bool(prev_cats) or earlier is True)
    history_unknown = marker is None and not prev_cats and earlier is None
    marker_day = today.isoformat()
    rep_entries = []
    infra, not_conf, partial = [], [], []
    read_kinds = []
    for kind in KINDS:
        cat = cats.get(kind)
        if cat is None or cat.status == "not_applicable":
            continue
        if cat.status == "not_configured":
            not_conf.append(f"{kind}: {cat.why}")
            continue
        if cat.status != "ok":
            infra.append(cat.why)
            continue
        if cat.truncated:
            partial.append(f"{kind}: more than {MAX_ITEMS} entries; only the first {MAX_ITEMS} were read")
        if cat.why:
            notes.append(cat.why)
        pc = prev_cats.get(kind)
        hashes = {e.key: key_hash(repo, e.key) for e in cat.entries}
        if pc is None and state_lost:
            # A baseline was recorded before (the reviewed marker says so) but the state is gone:
            # compare with accepted-access.yml only. High entries are findings, kept pending.
            lost_kinds.append(kind)
            pend_new = {}
            base = set()
            for e in cat.entries:
                h = hashes[e.key]
                if e.key in accepted or _auto_accepted(e, meta):
                    a = accepted.get(e.key)
                    rep_entries.append({**_entry_dict(e), "state": "Accepted",
                                        **({"owner": a.owner, "expires": a.expires.isoformat()} if a else {})})
                    base.add(h)
                elif e.severity == "high":
                    pend_new[h] = today.isoformat()
                    rep_entries.append({**_entry_dict(e), "state": "New", "first_seen": today.isoformat()})
                    high.append((e, f"no saved state for {kind}; not in accepted-access.yml (baseline recorded {marker})"))
                else:
                    rep_entries.append({**_entry_dict(e), "state": "Baseline"})
                    absorbed.append(_line(e))
                    base.add(h)
            new_state["categories"][kind] = {"baseline": sorted(base), "pending": pend_new}
            if cat.complete:
                read_kinds.append(kind)
            continue
        if pc is None:
            # First readable run for this category: its baseline. Never a pass by itself.
            baseline_kinds.append(kind)
            for e in cat.entries:
                acc = e.key in accepted or _auto_accepted(e, meta)
                rep_entries.append({**_entry_dict(e), "state": "Accepted" if acc else "Baseline"})
                if not acc and e.severity == "high":
                    absorbed.append(_line(e))
            base = set(hashes.values())
            new_state["categories"][kind] = {"baseline": sorted(base), "pending": {}}
            if cat.complete:
                read_kinds.append(kind)
            continue
        base = set(pc["baseline"])
        pend_prev = pc["pending"]
        pend_new: dict[str, str] = {}
        for e in cat.entries:
            h = hashes[e.key]
            if e.key in accepted or _auto_accepted(e, meta):
                a = accepted.get(e.key)
                rep_entries.append({**_entry_dict(e), "state": "Accepted",
                                    **({"owner": a.owner, "expires": a.expires.isoformat()} if a else {})})
                continue
            if h in base:
                rep_entries.append({**_entry_dict(e), "state": "Baseline"})
                continue
            first = pend_prev.get(h) or today.isoformat()
            pend_new[h] = first
            is_new = h not in pend_prev
            extra = "new since last run" if is_new else f"pending since {first}"
            rep_entries.append({**_entry_dict(e), "state": "New" if is_new else "Pending", "first_seen": first})
            (high if e.severity == "high" else warn).append((e, extra))
        if cat.complete:
            current = set(hashes.values())
            gone = (base | set(pend_prev)) - current
            if gone:
                removed.append(f"{kind}: {len(gone)} removed")
            base &= current
            read_kinds.append(kind)
        else:
            # Partial: never drop what was not seen, and keep earlier pending first-seen dates.
            pend_new = {**{h: d for h, d in pend_prev.items()}, **pend_new}
        new_state["categories"][kind] = {"baseline": sorted(base), "pending": pend_new}

    infra += partial
    report = {"generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "repository": repo, "check_id": CHECK_ID,
              "owner_type": (meta.get("owner") or {}).get("type"), "entries": rep_entries,
              "unreadable": infra, "not_configured": not_conf, "baseline_recorded": baseline_kinds,
              "state_lost": lost_kinds, "baseline_marker": marker.isoformat() if marker else None,
              "removed": removed, "notes": notes,
              "summary": {"high": len(high), "warn": len(warn), "accepted": sum(1 for r in rep_entries if r["state"] == "Accepted"),
                          "baseline": sum(1 for r in rep_entries if r["state"] == "Baseline")}}

    findings = [{"file": None, "line": None, "rule": e.key, "severity": "high" if e.severity == "high" else "low",
                 "message": f"{_line(e, extra)}: {FIX[e.kind]}, or accept it in accepted-access.yml (key {e.key})"}
                for e, extra in high + warn]
    tail = []
    if lost_kinds:
        tail.append(f"no saved state for {', '.join(lost_kinds)} (baseline_recorded_at {marker} in accepted-access.yml): "
                    "compared with accepted-access.yml only"
                    + (f"; warn entries taken into the new baseline: {'; '.join(absorbed[:8])}" if absorbed else ""))
    if baseline_kinds:
        tail.append("baseline recorded for " + ", ".join(baseline_kinds)
                    + (f"; unaccepted high entries absorbed: {'; '.join(absorbed[:8])}" if absorbed and not lost_kinds else "")
                    + ("; remove what is not expected, accept every expected high entry in accepted-access.yml, "
                       f"then commit `baseline_recorded_at: {today.isoformat()}` to it so a lost state is never re-baselined"
                       if marker is None else ""))
    if infra:
        tail.append("cannot read: " + "; ".join(infra))
    if not_conf:
        tail.append("NOT_CONFIGURED: " + "; ".join(not_conf))
    if removed:
        tail.append("removed since last run: " + ", ".join(removed))
    tail += notes
    tail_s = ". ".join(tail)
    total = len(read_kinds)
    if high or warn:
        items = [f"{'HIGH' if e.severity == 'high' else 'warn'} {_line(e, extra)}" for e, extra in high + warn]
        lost_high = any(x.startswith("no saved state for ") for _, x in high)
        reason = "state_lost" if lost_high else "access_drift" if high else "access_drift_warn"
        if marker_missing:
            tail_s = (f"accepted-access.yml has no `baseline_recorded_at: {marker_day}` line (commit it once the "
                      "baseline is reviewed)" + (f". {tail_s}" if tail_s else ""))
        detail = (f"{len(high)} high, {len(warn)} warn access entries not accepted: " + "; ".join(items[:8])
                  + (f" (+{len(items) - 8} more)" if len(items) > 8 else "") + (f". {tail_s}" if tail_s else ""))
        bad_kinds = {e.kind for e, _ in high + warn}
        passed = sum(1 for k in read_kinds if k not in bad_kinds)
        return (Outcome("FAIL", reason, passed, max(total, 1), new_findings=len(high), backlog_findings=len(warn),
                        detail=detail, findings=findings), new_state, report)
    if marker_missing:
        # A baseline was recorded on an earlier night (a saved state exists) and the reviewed marker is
        # still not committed: never a pass (3.3.0 R1-I2/R2-I6). Without the marker a deleted cache
        # would turn new access into a quiet baseline.
        line = f"baseline_recorded_at: {marker_day}"
        why = "a saved state exists" if prev_cats else f"no saved state, but {history_why} (the cache was cleared?)"
        msg = (f"accepted-access.yml has no `{line}` line: not the first night ({why}) and nothing reviewed says a "
               "baseline was recorded, so a deleted cache would re-baseline new access quietly. Review the baseline "
               f"(access.json), accept every expected high entry, then commit `{line}` to accepted-access.yml")
        passed = max(total - 1, 0)
        return (Outcome("FAIL", "baseline_marker_missing", passed, max(total, 1), new_findings=1,
                        detail=msg + (f". {tail_s}" if tail_s else ""),
                        findings=[{"file": None, "line": None, "rule": "baseline_marker_missing", "severity": "high",
                                   "message": msg}]), new_state, report)
    if infra or history_unknown:
        if history_unknown:
            tail_s = (f"no saved state and no baseline_recorded_at, and {history_why}: cannot tell a first night "
                      "from a deleted cache" + (f". {tail_s}" if tail_s else ""))
        return Outcome("ERROR", "token_cannot_read", detail=tail_s), new_state, report
    if lost_kinds:
        # Nothing unaccepted and high, but the state was lost: said once, never a quiet pass.
        return Outcome("NOT_RUN", "state_lost", detail=tail_s), new_state, report
    if baseline_kinds:
        findings = [{"file": None, "line": None, "rule": a.split(" ")[0], "severity": "high",
                     "message": f"absorbed into the baseline, not accepted: {a}"} for a in absorbed]
        return Outcome("BASELINE", "baseline_recorded", detail=tail_s, findings=findings), new_state, report
    if total == 0:
        return Outcome("ERROR", "nothing_read", detail=tail_s or "no category could be read"), new_state, report
    return (Outcome("PASS", "ok" if not not_conf else "ok_" + "_".join(sorted(k.split(":")[0] for k in not_conf)) + "_not_configured",
                    total, total, detail=(f"{total} categories read, nothing new. {tail_s}").strip()), new_state, report)


def _entry_dict(e: Entry) -> dict:
    return {"kind": e.kind, "key": e.key, "name": e.name, "permission": e.permission, "severity": e.severity,
            **({"note": e.note} if e.note else {})}


def workflow_file(workflow_ref: str) -> str:
    """The nightly's workflow file name from GITHUB_WORKFLOW_REF (owner/repo/.github/workflows/<file>@<ref>),
    "" when it is not one."""
    path = (workflow_ref or "").split("@", 1)[0]
    m = re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/\.github/workflows/([A-Za-z0-9_.-]+\.ya?ml)", path)
    return m.group(1) if m else ""


def earlier_runs(gh_pages, repo: str, workflow: str, run_id: str = "") -> tuple[bool | None, str]:
    """Has this nightly workflow finished a run before this one? (3.3.0 final round: the Actions run
    history, which a cache delete does not touch, decides whether a missing state may be the first
    night.) (True|False, why) or (None, why) when it cannot be read. A cancelled or skipped run does
    not count. Repository permission Actions: read."""
    if not workflow:
        return None, "the nightly's workflow file is not known (GITHUB_WORKFLOW_REF)"
    code, body, _ = gh_pages(f"/repos/{repo}/actions/workflows/{workflow}/runs?status=completed&per_page=20")
    if code != 200 or not isinstance(body, dict) or not isinstance(body.get("workflow_runs"), list):
        return None, (f"cannot read the run history of {workflow}: HTTP {code}; the token needs the repository "
                      "permission 'Actions: read'")
    done = [r for r in body["workflow_runs"] if isinstance(r, dict) and str(r.get("id")) != str(run_id)
            and r.get("conclusion") not in (None, "cancelled", "skipped")]
    return bool(done), f"{len(done)} earlier completed run(s) of {workflow}"


def run(gh_pages, repo: str, prev_raw, accepted_raw, today: date, now: datetime | None = None,
        workflow: str = "", run_id: str = "") -> tuple[Outcome, dict | None, dict]:
    """Read and decide. The state is None when nothing may be saved (the repo itself was unreadable)."""
    code, meta, _ = gh_pages(f"/repos/{repo}")
    if code != 200 or not isinstance(meta, dict):
        return (Outcome("ERROR", "token_cannot_read", detail=f"cannot read {repo}: HTTP {code}; {TOKEN_HELP}"),
                None, {"repository": repo, "error": f"HTTP {code}"})
    cats = inventory(gh_pages, repo, meta)
    history = earlier_runs(gh_pages, repo, workflow, run_id)
    return evaluate(cats, repo, meta, prev_raw, accepted_raw, today, now, history=history)


# --------------------------------------------------------------------------- Azure rows


# notify sends every Azure row in one Logs Ingestion call (1 MB; see __main__.MAX_VULN_ROWS). Access
# rows are capped so the batch stays under the limit: New and Pending first (they are findings),
# then Accepted, then Baseline. test_access checks the worst case together with the vuln_alert cap.
MAX_ACCESS_ROWS = 100
_FIELD = 150   # characters per text column in a row; the full key is in access.json
_ROW_ORDER = {"New": 0, "Pending": 1, "Accepted": 2, "Baseline": 3}


def azure_rows(rep: dict, run_states=("New", "Pending")) -> tuple[list[dict], str]:
    """(access_entry rows for the HarnessResults table, note). Existing columns only. dedup_key is
    stable per entry (a hash of the key, not the login or host in clear). Baseline and Accepted
    rows carry severity info and no due date or Open state, so no alert rule fires on them.
    note says how many rows were left out above MAX_ACCESS_ROWS ('' when none)."""
    repo = str(rep.get("repository") or "") or None
    out = []
    for e in rep.get("entries") or []:
        st = e.get("state")
        sev = ("high" if e.get("severity") == "high" else "low") if st in run_states else "info"
        out.append({"RecordType": "access_entry", "check_id": CHECK_ID, **({"repo": repo} if repo else {}),
                    "dedup_key": f"{CHECK_ID}:{e.get('kind')}:{key_hash(repo or '', str(e.get('key')))[:16]}",
                    "state": st, "severity": sev, "component_type": e.get("kind"),
                    "alert_title": f"{e.get('kind')} {e.get('name')}"[:_FIELD], "finding": str(e.get("key"))[:_FIELD],
                    "summary": (f"{e.get('permission')}" + (f"; {e['note']}" if e.get("note") else ""))[:_FIELD],
                    **({"owner": str(e["owner"])[:60]} if e.get("owner") else {}),
                    **({"expires": e["expires"]} if e.get("expires") else {})})
    out.sort(key=lambda r: _ROW_ORDER.get(r["state"], 9))
    note = ""
    if len(out) > MAX_ACCESS_ROWS:
        note = (f"access_entry rows: sent {MAX_ACCESS_ROWS} of {len(out)} (findings first); the full inventory is "
                f"access.json in the run archive")
        out = out[:MAX_ACCESS_ROWS]
    return out, note


# --------------------------------------------------------------------------- command line


def main(argv=None) -> int:
    """python -m harnesslib.access --state <file> [--archive-out <file>]: one GH-ACCESS run."""
    import argparse
    import os

    from . import __main__ as M
    from . import report as R
    from . import tokens

    ap = argparse.ArgumentParser(prog="harnesslib.access")
    ap.add_argument("--state", required=True, help="state JSON (restored from the cache; written back)")
    ap.add_argument("--archive-out", default="", help="inventory report JSON for the run archive and the Azure rows")
    a = ap.parse_args(argv)
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    state_path = Path(a.state)

    def go():
        import yaml
        reader = tokens.pick(os.environ, CHECK_ID)
        print(f"{CHECK_ID} reads with {reader[0]}", file=sys.stderr)
        prev = None
        if state_path.exists():
            try:
                prev = json.loads(state_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                prev = {"unreadable": True}   # not valid_state: a baseline is recorded, never a pass
        acc_path = M.S("accepted-access.yml")
        try:
            acc = yaml.safe_load(acc_path.read_text(encoding="utf-8")) if acc_path.exists() else None
        except (OSError, yaml.YAMLError) as exc:
            return Outcome("ERROR", "configuration_error", detail=f"accepted-access.yml unreadable: {type(exc).__name__}")
        o, st, rep = run(lambda p: M.gh_get_page(p, reader), repo, prev, acc, M._today(),
                         workflow=workflow_file(os.environ.get("GITHUB_WORKFLOW_REF", "")),
                         run_id=os.environ.get("GITHUB_RUN_ID", ""))
        if st is not None:
            state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = state_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(st, sort_keys=True), encoding="utf-8")
            tmp.replace(state_path)
        if a.archive_out:
            Path(a.archive_out).parent.mkdir(parents=True, exist_ok=True)
            Path(a.archive_out).write_text(json.dumps(rep, indent=1, sort_keys=True), encoding="utf-8")
        for e in rep.get("entries") or []:
            if e.get("state") == "New":
                lvl = "error" if e.get("severity") == "high" else "warning"
                print(R.annotation(lvl, f"{CHECK_ID}: new {e['kind']} {e['key']}", title=f"{CHECK_ID} new access"))
        return o

    return M._with_start(CHECK_ID, go)


if __name__ == "__main__":
    sys.exit(main())
