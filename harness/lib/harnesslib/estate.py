"""Nightly estate checks that stay in GitHub Actions.

EST-01 KEV full sweep, EST-02 .NET currency (dotnet_currency.py), EST-04 FortiGate diff
(optional), EST-05 deployed runtime and package hash (optional), EST-06 dependency rescan
(scanners.parse_dotnet_log), EST-07 GitHub alerts summary, AW-HEARTBEAT, and GH-BASELINE
(the vendored repo-baseline tool writes its own result file).

Every external call goes through an injected function, so the logic is unit tested offline.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
import urllib.parse
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from . import paths
from .scanners import Outcome

# AW-HEARTBEAT limit in the harness repo itself, whose own watch runs once a day (3.2.0).
CENTRAL_WATCH_MAX_HOURS = 30.0
# The advisory watch runs on a schedule; a person may start it by hand. Other events do not count.
HEARTBEAT_EVENTS = ("schedule", "workflow_dispatch")

_REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}$")

HERE = Path(__file__).resolve().parent
AW = HERE.parents[1] / "github" / "advisory-watch"
if str(AW) not in sys.path:
    sys.path.insert(0, str(AW))


def not_configured(detail: str) -> Outcome:
    return Outcome("NOT_RUN", "not_configured", detail=detail)


def _parse_ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


# --------------------------------------------------------------------------- EST-01


def fetch_kev(url: str, http=None) -> dict:
    """The KEV catalogue through the advisory watch's client: allowlisted hosts on every redirect
    hop, a size cap and a deadline (3.3.0 review M6). Raises FeedError (a JSON error included)."""
    from advisory_watch.http import Http
    data = (http or Http(retries=1)).get(url).json()
    if not isinstance(data, dict):
        from advisory_watch.http import FeedError
        raise FeedError(f"{url}: top level is not an object")
    return data


# The scope each EST-01 check sweeps (3.4.0): the repo nightly the repo's own components, the
# GitHub estate nightly in the harness repo the shared services (stack-manifest.yml `scope`).
KEV_SCOPES = {"EST-01": "repo", "EST-01-ESTATE": "estate"}
# The watch whose state each sweep reads, for the messages.
KEV_WATCH = {"repo": "advisory watch", "estate": "estate advisory watch"}
# The workflow that runs each watch and saves its state.
KEV_WATCH_WORKFLOW = {"repo": "repo-watch.yml", "estate": "estate-watch.yml"}


def _state_not_saved(scope: str) -> str:
    """The usual cause of a missing or older state, and its fix (SI-off D5). The watch saves its state
    only when notify delivered every alert ("seen" means delivered, 3.3.0 review I9), so with no alert
    channel it never saves and this stays ERROR every night. Saving it anyway would mark KEV matches as
    alerted that nobody saw, so the fix is a channel, not a saved state."""
    wf = KEV_WATCH_WORKFLOW[scope]
    return (f"{wf} saves it only once every alert is delivered. Usual cause: no alert channel delivers (no "
            "TEAMS_WEBHOOK_URL secret and Azure off) or a delivery failed. Open the latest "
            f"{wf} run ('save watch state false'), connect Teams or Azure (SETUP-GUIDE.md), then run it again.")


# Dedup key prefixes a watch records an alert under: the repo watch's check id, and the estate watch's.
# 4.0.0: the repo watch's is repo-watch (was advisory-watch; its state schema rose to 3, so an older
# state reads as an older schema here until the watch re-seeds it).
WATCH_KEY_PREFIXES = ("repo-watch", "estate-watch")


def kev_sweep(kev_json: dict, manifest_path: Path, aw_state: dict | None, now: datetime, cfg: dict,
              scope: str = "repo") -> Outcome:
    """FAIL: a high-confidence manifest match in KEV that the advisory watch never alerted (not in
    its state's "seen"; a match a baseline run absorbed is kev_match_absorbed_by_baseline).
    ERROR: format changed, too few entries, catalogue too old, or no (or an older schema of the)
    advisory-watch state.

    scope (3.4.0): only the manifest components with this `scope` are swept, so an estate component
    is swept once, in the harness repo (EST-01-ESTATE against the estate watch's state), never once
    per product repo."""
    from advisory_watch.feeds.base import FeedError
    from advisory_watch.feeds.cisa_kev import CisaKev
    from advisory_watch.manifest import ConfigError, load_manifest
    from advisory_watch.matching import match_all

    class _Http:
        def __init__(self, data):
            self.data = data

        def get(self, url, params=None, headers=None):
            class R:
                status = 200
                text = ""

                def json(_self):
                    return self.data
            return R()

    if scope not in KEV_WATCH:
        raise ValueError(f"unknown EST-01 scope {scope!r}")
    try:
        every = load_manifest(manifest_path)
    except ConfigError as exc:
        return Outcome("ERROR", "manifest_unreadable", detail=str(exc)[:300])
    comps = [c for c in every if getattr(c, "scope", "repo") == scope]
    if not comps:
        # Nothing to sweep is never a pass: a manifest with no component of this scope proves nothing.
        where = ("the harness repo's .harness/stack-manifest.yml lists the shared services (scope: estate) every "
                 "product repo uses; copy them from harness/templates/settings/stack-manifest.yml"
                 if scope == "estate" else
                 "list this repo's own components (scope: repo, the default) in its stack-manifest.yml; estate "
                 "components are swept once, in the harness repo")
        return Outcome("ERROR", "no_components_in_scope",
                       detail=f"the stack manifest has no scope: {scope} component, so there is nothing to sweep: {where}")
    from advisory_watch.feeds.base import FetchContext

    try:
        res = CisaKev().fetch(FetchContext(http=_Http(kev_json), components=comps, cache={}, options={}))
    except (FeedError, Exception) as exc:  # format change is ERROR
        return Outcome("ERROR", "kev_format", detail=f"{type(exc).__name__}: {exc}"[:300])
    if res.items_fetched < int(cfg.get("min_entries", 1000)):
        return Outcome("ERROR", "kev_entry_count_dropped", detail=f"{res.items_fetched} entries")
    released = str(kev_json.get("dateReleased") or "")
    try:
        age = (now - _parse_ts(released if "T" in released else released + "T00:00:00Z")).days
    except ValueError:
        return Outcome("ERROR", "kev_date_unreadable", detail=released)
    if age > int(cfg.get("max_catalogue_age_days", 14)):
        return Outcome("ERROR", "kev_catalogue_stale", detail=f"dateReleased {released}, {age} days old")
    from advisory_watch.state import STATE_SCHEMA_VERSION
    if not aw_state or not isinstance(aw_state.get("feeds"), dict):
        return Outcome("ERROR", "advisory_watch_state_missing",
                       detail=f"no saved {KEV_WATCH[scope]} state to compare with. " + _state_not_saved(scope))
    if aw_state.get("schema_version") != STATE_SCHEMA_VERSION:
        # Before schema 2 "seen" also held matches a baseline absorbed without an alert (3.3.0 review I5).
        return Outcome("ERROR", "advisory_watch_state_missing",
                       detail=f"the {KEV_WATCH[scope]}'s saved state has schema {aw_state.get('schema_version')!r}, not "
                              f"{STATE_SCHEMA_VERSION}. " + _state_not_saved(scope))
    feed = (aw_state["feeds"].get("cisa_kev") or {})
    # Only alerted matches count as recorded; a match a baseline absorbed (seen_baseline) does not.
    seen = set(feed.get("seen") or {})
    absorbed = set(feed.get("seen_baseline") or {})
    pairs = {(m.advisory.advisory_id, m.component.id) for m in match_all(res.advisories, comps, "high") if m.confidence == "high"}
    # The same CVE join as the watch (3.3.0 review I11): a KEV entry whose CVE the watch matched to a
    # component through another feed is a KEV match for it, whatever CISA's product spelling.
    index = aw_state.get("cve_index") if isinstance(aw_state.get("cve_index"), dict) else {}
    by_id = {c.id for c in comps}
    for adv in res.advisories:
        for cid, idx in index.items():
            if cid in by_id and isinstance(idx, dict) and any(str(c).upper() in idx for c in adv.cves):
                pairs.add((adv.advisory_id, cid))
    # A mis-spelt manifest matches nothing and looks like "all recorded": never a pass (M32, I11).
    # A manifest with no canary at all (one copied before 3.3.0, or the keys misspelt) proves
    # nothing either (3.3.0 final review F4-2): named on the first nightly.
    if not any(c.kev_canary for c in comps):
        return Outcome("ERROR", "kev_canary_missing",
                       detail=f"no scope: {scope} component of the stack manifest has a kev_canary, so a manifest that matches "
                              "nothing in KEV cannot be told apart from a clean one. Copy kev_canary and "
                              "match.kev_product_patterns from harness/templates/settings/stack-manifest.yml for each component")
    matched_cves = {(a, c) for a, c in pairs}
    canary_missing = sorted(f"{cv} {c.id}" for c in comps for cv in c.kev_canary if (cv, c.id) not in matched_cves)
    if canary_missing:
        return Outcome("ERROR", "kev_canary_not_matched",
                       detail="KEV canary entries the manifest must match did not match (spelling or manifest changed): "
                              + "; ".join(canary_missing[:10]))
    # Here at least one canary matched, so pairs is never empty: "no matches at all" is the
    # kev_canary_missing or kev_canary_not_matched ERROR above (3.3.1 removed the unreachable
    # kev_no_matches branch).
    missed, by_baseline = set(), set()
    for adv_id, cid in pairs:
        keys = {f"{pre}:cisa_kev:{adv_id}:{cid}" for pre in WATCH_KEY_PREFIXES}
        if keys & seen:
            continue
        (by_baseline if keys & absorbed else missed).add(f"{adv_id} {cid}")
    total = len(pairs)
    if missed or by_baseline:
        bad = sorted(by_baseline) + sorted(missed)
        reason = "kev_match_absorbed_by_baseline" if by_baseline else "kev_match_not_recorded_by_watch"
        detail = "; ".join(bad[:10]) + (f" (+{len(bad) - 10} more)" if len(bad) > 10 else "")
        if by_baseline:
            detail = (f"{len(by_baseline)} KEV match(es) absorbed by a baseline run without an alert"
                      + (f", {len(missed)} never recorded" if missed else "") + f": {detail}")
        return Outcome("FAIL", reason, total - len(bad), total, new_findings=len(bad), detail=detail)
    return Outcome("PASS", "ok", total, total,
                   detail=f"{total} KEV matches for {len(comps)} scope: {scope} component(s), all alerted by the {KEV_WATCH[scope]}")


# --------------------------------------------------------------------------- EST-07

# Days from first detection (the alert's created_at) until an open alert is overdue. KEV: 2 days, or
# the KEV catalogue's due date when that is earlier. They match the suppression caps by severity
# (policy.MAX_LIFE_DAYS), so "how long may it stay open" has one answer. Low has no deadline.
DEADLINE_DAYS = {"kev": 2, "critical": 7, "high": 30, "medium": 90}


def kev_alert_pages(rep: dict, run_url: str | None = None) -> list[dict]:
    """One page payload (source dependabot-kev) per open, unsuppressed Dependabot alert whose CVE
    is in KEV (3.3.0 review D5), from the EST-07 report. Sent every night; the notify step pages
    the first time (stable dedup_key and summary: a repeat goes to the summary route only). When
    the KEV catalogue cannot be read there are no KEV rows, so no page; EST-07 is then ERROR."""
    from advisory_watch import payload as AWP
    from advisory_watch.state import utcnow_iso
    out = []
    for r in rep.get("dependabot_alerts") or []:
        if not r.get("kev") or r.get("suppressed") or not isinstance(r.get("number"), int):
            continue
        ids = ", ".join([x for x in [r.get("ghsa")] + list(r.get("cves") or []) if x])
        out.append(AWP.make(
            check_id="EST-07", source="dependabot-kev", severity="critical", status="FAIL", confidence="high",
            title=f"Exploited vulnerability in {str(r.get('package') or '?')[:100]} (Dependabot alert #{r['number']})",
            summary=(f"Dependabot alert #{r['number']}: {r.get('package')} ({r.get('ecosystem') or '?'}, {r.get('manifest') or '?'}), "
                     f"{ids}. Listed in CISA KEV (exploited in the wild). Fix by {r.get('due') or 'now'}"
                     + (f"; fixed in {r['fixed_version']}." if r.get("fixed_version") else "; no fixed version yet."))[:1500],
            component_id=None, advisory_id=(r.get("cves") or [r.get("ghsa") or None])[0], url=r.get("url"), run_url=run_url,
            dedup_key=f"EST-07:dependabot-kev:{r['number']}", page=True, timestamp=utcnow_iso()))
    return out
SEVERITY_ORDER = ("kev", "critical", "high", "medium", "low")
# Dependabot names medium "medium" in REST and "MODERATE" in GraphQL; NuGet says "Moderate".
_SEV_ALIASES = {"moderate": "medium"}

ALERTS_QUERY = """query($owner: String!, $name: String!, $after: String) {
  repository(owner: $owner, name: $name) {
    vulnerabilityAlerts(first: 100, states: OPEN, after: $after) {
      pageInfo { hasNextPage endCursor }
      nodes { number dependabotUpdate { error { errorType body } pullRequest { number } } }
    }
  }
}"""


def norm_severity(s) -> str:
    s = str(s or "").strip().lower()
    return _SEV_ALIASES.get(s, s)


class DeadlineError(ValueError):
    """A deadline in estate.yml that is not a whole number of days from 1 to 365."""


def _days(v, key: str) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= 365:
        raise DeadlineError(f"estate.yml github_alerts.{key} must be a whole number of days from 1 to 365, not {v!r}")
    return v


MAX_ALERTS = 2000   # pages of 100; more than this is reported as truncated, never silently cut


ALERT_KEYS = {"deadlines", "closed_lookback_days"}           # estate.yml github_alerts (FIX10-5: nothing else is read)
REMOVED_ALERT_KEYS = {"code_scanning", "secret_scanning"}     # never read; the tier variables are the switch


def deadlines(cfg: dict) -> tuple[dict, list[str]]:
    """Days per class from estate.yml github_alerts.deadlines (defaults DEADLINE_DAYS). The 3.1.x key
    max_age_days_high (accepted in 3.2.x only) is a configuration error from 3.3.0, with the line to
    write instead. The notes list stays for callers; it is always empty."""
    days = dict(DEADLINE_DAYS)
    raw = cfg.get("deadlines")
    old = cfg.get("max_age_days_high")
    if old is not None:
        valid = isinstance(old, int) and not isinstance(old, bool) and 1 <= old <= 365
        keep = raw.get("high", DEADLINE_DAYS["high"]) if isinstance(raw, dict) else (old if valid else DEADLINE_DAYS["high"])
        raise DeadlineError(
            f"estate.yml github_alerts.max_age_days_high ({old!r}) was removed in 3.3.0 (accepted in 3.2.x only). "
            f"Delete it and write `deadlines: {{kev: 2, critical: 7, high: {keep}, medium: 90}}` under github_alerts "
            "(harness/templates/settings/estate.yml)")
    for k in cfg:
        if k in REMOVED_ALERT_KEYS:
            raise DeadlineError(
                f"estate.yml github_alerts.{k} was removed in 4.0.0-beta.5: it was never read. EST-07 reads code "
                "scanning alerts when the repo variable HARNESS_CODE_SECURITY is true and secret scanning alerts when "
                "HARNESS_SECRET_PROTECTION is true (SETUP-GUIDE 1.5). Delete the line")
        if k not in ALERT_KEYS:
            raise DeadlineError(f"estate.yml github_alerts.{k} is not a setting; the settings are {', '.join(sorted(ALERT_KEYS))}")
    if raw is not None and not isinstance(raw, dict):
        raise DeadlineError("estate.yml github_alerts.deadlines must be a mapping (kev, critical, high, medium)")
    if isinstance(raw, dict):
        for k, v in raw.items():
            if k not in days:
                raise DeadlineError(f"estate.yml github_alerts.deadlines.{k} is not one of {', '.join(days)}")
            days[k] = _days(v, f"deadlines.{k}")
    return days, []


def kev_due_dates(kev_json) -> dict[str, date]:
    """CVE id -> KEV due date, from the CISA catalogue JSON. Entries without a readable date are left out."""
    out = {}
    for v in (kev_json or {}).get("vulnerabilities") or []:
        if not isinstance(v, dict) or not v.get("cveID"):
            continue
        try:
            out[str(v["cveID"]).upper()] = date.fromisoformat(str(v.get("dueDate"))[:10])
        except ValueError:
            out[str(v["cveID"]).upper()] = None
    return out


def _alert_cves(a: dict) -> list[str]:
    adv = a.get("security_advisory") or {}
    cves = [str(adv.get("cve_id") or "").upper()] if adv.get("cve_id") else []
    cves += [str(i.get("value") or "").upper() for i in adv.get("identifiers") or []
             if isinstance(i, dict) and str(i.get("type", "")).upper() == "CVE"]
    return sorted({c for c in cves if c})


# A parent that pins the vulnerable range, as Dependabot words it ("gulp@4.0.2 requires glob@^7.1.1",
# "postcss-url@10.1.3 requires minimatch@~3.0.4"). Only the name@version token is kept, and only when
# it is a valid npm package name and a plain semantic version: never other text from the body.
_PARENT = re.compile(r"(?<![\w@/.-])(?P<name>(?:@[a-z0-9][a-z0-9._-]{0,100}/)?[a-z0-9][a-z0-9._-]{0,100})@"
                     r"(?P<ver>\d{1,6}\.\d{1,6}\.\d{1,6}(?:-[0-9A-Za-z.-]{1,40})?) requires ")


def parent_from_error(body) -> str | None:
    """'gulp@4.0.2' from Dependabot's error body when it names the parent that holds the vulnerable
    version back; None otherwise."""
    m = _PARENT.search(str(body or "")[:2000])
    return f"{m.group('name')}@{m.group('ver')}" if m else None


def fix_hint(row: dict) -> str:
    """What a person does when Dependabot could not make the security update. Built from structured
    fields (package, parent, manifest, fixed version) only."""
    pkg, parent, manifest = row["package"], row.get("update_parent"), row.get("manifest") or ""
    want = f"{pkg}@{row['fixed_version']}" if row.get("fixed_version") else f"a patched {pkg}"
    if row.get("ecosystem") == "npm" or manifest.endswith(("yarn.lock", "package-lock.json", "package.json")):
        pin = ("a yarn `resolutions` entry" if manifest.endswith("yarn.lock") else
               "an npm `overrides` entry" if manifest.endswith("package-lock.json") else
               "a yarn `resolutions` (or npm `overrides`) entry")
        who = (f"the parent package{'s' if parent and ', ' in parent else ''} {parent}" if parent
           else "the parent package that pins it (yarn why / npm ls)")
        return f"upgrade or replace {who}, or add {pin} forcing {want}; then Dependabot or a manual lock update can move it"
    who = f"the parent package {parent}" if parent else "the package that pins it"
    return f"upgrade or replace {who}, or reference {want} directly"


def failed_updates(gh_graphql, repo: str) -> tuple[dict[int, dict] | None, str]:
    """{alert number: {"error_type", "parent"}} for open alerts whose security update failed (an error
    and no pull request), and {alert number: {"pr_number"}} for those with a Dependabot pull request, from GraphQL RepositoryVulnerabilityAlert.dependabotUpdate. Kept: the error
    code, and the parent package@version when the body names one (parent_from_error, strict
    pattern). Never the error's title or other body text. (None, why) when it cannot be read."""
    if gh_graphql is None:
        return None, "no GraphQL reader"
    owner, _, name = repo.partition("/")
    out: dict = {}
    after = None
    for _ in range(MAX_ALERTS // 100):
        try:
            code, body = gh_graphql(ALERTS_QUERY, {"owner": owner, "name": name, "after": after})
        except Exception as exc:  # a reader problem must never hide overdue alerts
            return None, type(exc).__name__
        if code != 200 or not isinstance(body, dict) or body.get("errors") or not body.get("data"):
            return None, f"GraphQL HTTP {code}" + (" (errors)" if isinstance(body, dict) and body.get("errors") else "")
        va = ((body["data"].get("repository") or {}).get("vulnerabilityAlerts")) or {}
        for n in va.get("nodes") or []:
            upd = (n or {}).get("dependabotUpdate") or {}
            err = upd.get("error")
            pr = (upd.get("pullRequest") or {}).get("number")
            if err and not pr:
                out[int(n["number"])] = {
                    "error_type": re.sub(r"[^a-z0-9_.-]", "", str(err.get("errorType") or "unknown").lower())[:60] or "unknown",
                    "parent": parent_from_error(err.get("body"))}
            elif isinstance(pr, int):
                out[int(n["number"])] = {"pr_number": pr}
        info = va.get("pageInfo") or {}
        if not info.get("hasNextPage") or not info.get("endCursor"):
            break
        after = info["endCursor"]
    return out, ""


def all_alerts(gh_get, gh_pages, path: str) -> tuple[int, list | None, bool]:
    """(status, every item, truncated) for a list endpoint. gh_pages(path) -> (status, items, next
    path or None) follows the Link header; without it, one gh_get page. Stops at MAX_ALERTS."""
    if gh_pages is None:
        code, body = gh_get(path)
        return code, body, False
    items: list = []
    nxt = path
    while nxt:
        code, body, nxt = gh_pages(nxt)
        if code != 200 or not isinstance(body, list):
            return code, None, False
        items += body
        if len(items) >= MAX_ALERTS:
            return 200, items[:MAX_ALERTS], bool(nxt) or len(items) > MAX_ALERTS
    return 200, items, False


# --------------------------------------------------------------------------- EST-07: the parent from the lock file
#
# Dependabot's error body often names no parent ("Could not find a compatible non-vulnerable version",
# seen on the test app, 16 Dec 2026). The nightly has the repo checked out, so the parent is read
# from the alert's own lock file: the direct dependency in package.json whose tree holds the
# vulnerable version (3.3.1 item 20). Only names and versions that pass the strict token patterns
# are kept; nothing else from the file.

_PKG_NAME = re.compile(r"(?:@[a-z0-9][a-z0-9._-]{0,100}/)?[a-z0-9][a-z0-9._-]{0,100}")
_PKG_VER = re.compile(r"\d{1,6}\.\d{1,6}\.\d{1,6}(?:-[0-9A-Za-z.-]{1,40})?")
LOCK_MAX_BYTES = 30 * 1024 * 1024
_YARN_HEAD = re.compile(r"^(?P<h>\S.*):\s*$")
_YARN_VER = re.compile(r'^  version:?\s+"?(?P<v>[^"\s]+)"?\s*$')
_YARN_DEPS = re.compile(r"^  (dependencies|optionalDependencies):\s*$")
_YARN_DEP = re.compile(r'^    "?(?P<n>@?[^"\s:]+)"?:?\s+"?(?P<r>[^"]*?)"?\s*$')


def _vt(v: str) -> tuple | None:
    m = re.match(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?", str(v or "").strip())
    return tuple(int(x or 0) for x in m.groups()) if m else None


def in_vulnerable_range(version: str, rng: str | None, fixed: str | None) -> bool:
    """version inside Dependabot's vulnerable_version_range (">= 10.0.0, < 10.2.3"); without a
    readable range, below the first patched version; without either, True."""
    v = _vt(version)
    if v is None:
        return False
    parts = [p.strip() for p in str(rng or "").split(",") if p.strip()]
    ops = {">=": lambda a, b: a >= b, "<=": lambda a, b: a <= b, ">": lambda a, b: a > b,
           "<": lambda a, b: a < b, "=": lambda a, b: a == b}
    ok = bool(parts)
    for p in parts:
        m = re.match(r"^(>=|<=|>|<|=)\s*(\S+)$", p)
        b = _vt(m.group(2)) if m else None
        if b is None:
            ok = False
            break
        if not ops[m.group(1)](v, b):
            return False
    if ok:
        return True
    f = _vt(fixed) if fixed else None
    return v < f if f else True


def _descriptor_name(desc: str) -> tuple[str, str]:
    desc = desc.strip().strip('"')
    at = desc.find("@", 1)
    if at < 0:
        return desc, ""
    rng = desc[at + 1:]
    return desc[:at], rng[4:] if rng.startswith("npm:") else rng


def parse_yarn_lock(text: str) -> dict[str, tuple[str, dict]]:
    """yarn.lock (v1 and berry) -> {"name@range": (version, {dep: range})}."""
    out: dict = {}
    keys: list[str] = []
    in_deps = False
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = _YARN_HEAD.match(line)
        if m:
            keys, in_deps = [], False
            for d in m.group("h").split(","):
                n, r = _descriptor_name(d)
                keys.append(f"{n}@{r}")
                out.setdefault(f"{n}@{r}", ["", {}])
            continue
        m = _YARN_VER.match(line)
        if m and keys:
            for k in keys:
                out[k][0] = m.group("v")
            in_deps = False
            continue
        if _YARN_DEPS.match(line):
            in_deps = True
            continue
        if line.startswith("  ") and not line.startswith("    "):
            in_deps = False
            continue
        m = _YARN_DEP.match(line)
        if m and in_deps and keys:
            r = m.group("r")
            r = r[4:] if r.startswith("npm:") else r
            for k in keys:
                out[k][1][m.group("n")] = r
    return {k: (v[0], v[1]) for k, v in out.items()}


def _yarn_parents(lock: dict, direct: dict[str, str], pkg: str, vuln) -> set[str]:
    found = set()
    for dname, drange in direct.items():
        root = lock.get(f"{dname}@{drange}")
        if not root or dname == pkg:
            continue
        seen, todo = set(), [f"{dname}@{drange}"]
        while todo:
            k = todo.pop()
            if k in seen or k not in lock:
                continue
            seen.add(k)
            ver, deps = lock[k]
            if k.rsplit("@", 1)[0] == pkg and vuln(ver):
                found.add(f"{dname}@{root[0]}")
                break
            todo += [f"{n}@{r}" for n, r in deps.items()]
    return found


def _npm_parents(data: dict, pkg: str, vuln) -> set[str]:
    """package-lock.json v2/v3 ("packages"): resolve each dependency the way node does (nearest
    node_modules up the path) from every direct dependency of the root."""
    pk = data.get("packages") if isinstance(data, dict) else None
    if not isinstance(pk, dict):
        return set()
    root = pk.get("") or {}

    def deps_of(e):
        out = {}
        for key in ("dependencies", "optionalDependencies", "devDependencies", "peerDependencies"):
            if isinstance(e.get(key), dict) and (key != "devDependencies" or e is root):
                out.update(e[key])
        return out

    def resolve(frm: str, name: str) -> str | None:
        base = frm
        while True:
            cand = f"{base}/node_modules/{name}" if base else f"node_modules/{name}"
            if cand in pk:
                return cand
            if not base:
                return None
            i = base.rfind("/node_modules/")
            base = base[:i] if i >= 0 else ""

    found = set()
    for dname in deps_of(root):
        start = resolve("", dname)
        if not start or dname == pkg:
            continue
        seen, todo = set(), [start]
        while todo:
            p = todo.pop()
            if p in seen:
                continue
            seen.add(p)
            e = pk.get(p) or {}
            if p.rsplit("node_modules/", 1)[-1] == pkg and vuln(str(e.get("version") or "")):
                found.add(f"{dname}@{(pk.get(start) or {}).get('version') or '?'}")
                break
            todo += [q for q in (resolve(p, n) for n in deps_of(e)) if q]
    return found


def lock_parents(root: Path | None, manifest: str, pkg: str, rng: str | None, fixed: str | None,
                 cache: dict | None = None) -> str | None:
    """'gulp@4.0.2' (or 'gulp@4.0.2, postcss-url@10.1.3'): the direct dependencies whose tree holds a
    vulnerable pkg, read from the alert's lock file in the checked-out repo. None when the file is
    missing, unreadable, outside the repo, or names nothing."""
    if root is None or not manifest or not _PKG_NAME.fullmatch(pkg or ""):
        return None
    rel = Path(manifest)
    if rel.is_absolute() or ".." in rel.parts:
        return None
    if rel.name not in ("yarn.lock", "package-lock.json", "package.json"):
        return None
    folder = rel.parent
    lock_name = rel.name if rel.name != "package.json" else None
    cache = {} if cache is None else cache
    try:
        base = Path(root).resolve()
        names = [lock_name] if lock_name else ["yarn.lock", "package-lock.json"]
        for name in names:
            lp = (base / folder / name).resolve()
            if base not in lp.parents or not lp.is_file() or lp.stat().st_size > LOCK_MAX_BYTES:
                continue
            pj = (base / folder / "package.json").resolve()
            key = str(lp)
            if key not in cache:
                text = lp.read_text(encoding="utf-8", errors="replace")
                if name == "yarn.lock":
                    direct = {}
                    if base in pj.parents and pj.is_file():
                        pdata = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
                        for k in ("dependencies", "devDependencies", "optionalDependencies"):
                            if isinstance(pdata.get(k), dict):
                                direct.update({str(n): str(r) for n, r in pdata[k].items()})
                    cache[key] = ("yarn", parse_yarn_lock(text), direct)
                else:
                    cache[key] = ("npm", json.loads(text), None)
            kind, data, direct = cache[key]
            vuln = lambda v: in_vulnerable_range(v, rng, fixed)  # noqa: E731
            found = _yarn_parents(data, direct or {}, pkg, vuln) if kind == "yarn" else _npm_parents(data, pkg, vuln)
            ok = sorted(p for p in found if "@" in p[1:] and _PKG_NAME.fullmatch(p.rsplit("@", 1)[0])
                        and _PKG_VER.fullmatch(p.rsplit("@", 1)[1]))
            if ok:
                return ", ".join(ok[:3]) + (f" (+{len(ok) - 3} more)" if len(ok) > 3 else "")
    except (OSError, ValueError, AttributeError, TypeError, RecursionError):
        return None
    return None


# --------------------------------------------------------------------------- EST-07: closed alerts

# Dismissed or resolved alerts in the last N days (3.3.1, R2-331-2): closing an alert on GitHub
# skips the harness's exception path (owner, approver, expiry). Each one FAILs unless a live
# suppression covers it.
CLOSED_LOOKBACK_DAYS = 30
_LOGIN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:\[bot\])?")
_REASON = re.compile(r"[^a-z0-9 _'-]")


def _login(u) -> str:
    login = str((u or {}).get("login") or "") if isinstance(u, dict) else ""
    return login if _LOGIN.fullmatch(login) else "?"


def _enum(v) -> str:
    return _REASON.sub("", str(v or "").lower())[:40] or "no reason given"


# 4.0.0-beta.6: Gitleaks v8.30.1's default config lists 16 Google API key look-alikes in its gcp-api-key
# allowlist (upstream test values, no key of anyone's). 4.0.0-beta.5 shipped them as literals in the vendored
# defaults and install-hooks.sh copied them into each product repo's .githooks/gitleaks.toml, where GitHub
# secret scanning opened an alert for each. The alerts stay in git history, so closing them is the only way
# out; this lets such a closing pass without 16 suppressions. It applies only when all of these hold: the
# alert is resolved as false positive or used in tests, its type is google_api_key, GitHub's first location
# is one of the two paths the harness wrote, and the value's sha256 is one of the 16 below (the values are
# not stored). One notice names them on every run in the look-back window.
HARNESS_SHIPPED_KEY_PATHS = (".githooks/gitleaks.toml", "harness/github/pr-gate/PR-04-gitleaks/default/gitleaks.toml")
HARNESS_SHIPPED_KEY_RESOLUTIONS = ("false_positive", "used_in_tests")
HARNESS_SHIPPED_KEY_SHA256 = frozenset({
    "f56e323494a6ffc2064e7a955908957d84f0755e5f975dabd64328d0359a8f7c",
    "2037abcaffb2b77785da716cf7ccff4ff4d00c4ea930db0167b7d71f50af7eb4",
    "3f370c9dd8225c63b5c77de1f785edc9712958f18bb612d5fa2e0ae33aeca682",
    "e4a5542bb7fd7b67e943c71ad29c34b5972c9840597e7eda53e666f44d5da0b9",
    "a19f89ab3555eac10c40741f6df79ecf0935998f15569f8db9d67bce0181fff6",
    "0b476bdf9acf2123d547b5ae76f1e59884d8ec9553ee0c47e9f31fd4768f3f3c",
    "eb540d2b6ee2a0a47c5779bc8a0141784c6b753840d4c6f4e2428a6e86e9e0b1",
    "37f8f09bdf12c2f2eae4ead7273a62ddb0c23459cbf902892f282b57f7ed6619",
    "8731261cb72d86267a32a532ebd3df429e2144e5e4ced7e13568bc9e6c8fb1b1",
    "49f777db995e8260da7ca9ffdf0c08d66f0453e97ec967018baf2cdfe3b582d0",
    "27a9a42931dff7eb2f8434e20a9bce976ea364e7bee49187f19d5cfeca9c7045",
    "dc0fcf046c61640cbd1e8b999ada3262d722c2ca4bf42dceac999020ffdbb614",
    "4c98242dcadc8b29005c6b4aad526552d5ea1842149154c0694adeec75847583",
    "ea9bb1082cf95663f5faca23b8b15ef2aa0fce0a5c6df9c32dcb85b2e0a4513d",
    "3a8b61d0f636b007840c0d40ba12bcf48465dc054cdc1a68704a33521d84b665",
    "a6c814bc555ae62c7bd8b58ec07bf559c7ed3a009976a1e0acc9cef0d4473b41",
})
HARNESS_SHIPPED_NOTE = "harness-shipped test key:"


def harness_shipped_key(a: dict) -> str | None:
    """The path of a resolved secret scanning alert on one of the upstream Gitleaks test values a harness
    release wrote there (see HARNESS_SHIPPED_KEY_SHA256), else None. Never returns or logs the value."""
    loc = a.get("first_location_detected")
    path = loc.get("path") if isinstance(loc, dict) else None
    secret = a.get("secret")
    if (a.get("state") != "resolved" or a.get("resolution") not in HARNESS_SHIPPED_KEY_RESOLUTIONS
            or a.get("secret_type") != "google_api_key" or path not in HARNESS_SHIPPED_KEY_PATHS
            or not isinstance(secret, str)
            or hashlib.sha256(secret.encode("utf-8", "replace")).hexdigest() not in HARNESS_SHIPPED_KEY_SHA256):
        return None
    return path


def harness_shipped_note(excused: list[tuple]) -> str:
    """One notice for the excused alerts: [(number, path, resolution, who)]."""
    nums = ", ".join(f"#{n}" for n, *_ in excused[:20]) + (f" (+{len(excused) - 20} more)" if len(excused) > 20 else "")
    paths = ", ".join(sorted({p for _, p, _, _ in excused}))
    how = ", ".join(sorted({f"{r} by {w}" for _, _, r, w in excused}))
    return (f"{HARNESS_SHIPPED_NOTE} secret scanning {nums} (google_api_key on {paths}; closed as {how}) not counted: "
            "upstream Gitleaks test values that harness 4.0.0-beta.5 wrote there, not secrets")


def recent_closed(gh_get, gh_pages, path: str, states: tuple, at_keys: tuple, cutoff: datetime) -> tuple[int, list | None]:
    """(status, alerts in one of states closed at or after cutoff). path asks for sort=updated,
    newest first; paging stops at the first page that holds nothing updated since cutoff. Each item
    is checked on its own state and date, never trusted to the query string."""
    items: list = []
    if gh_pages is None:
        code, body = gh_get(path)
        if code != 200 or not isinstance(body, list):
            return code, None
        items = body
    else:
        nxt = path
        while nxt and len(items) < MAX_ALERTS:
            code, body, nxt = gh_pages(nxt)
            if code != 200 or not isinstance(body, list):
                return code, None
            items += body
            if not any(_closed_at(a, ("updated_at",) + at_keys) >= cutoff for a in body if isinstance(a, dict)):
                break
    out = []
    for a in items:
        if isinstance(a, dict) and a.get("state") in states and _closed_at(a, at_keys) >= cutoff:
            out.append(a)
    return 200, out


_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _closed_at(a: dict, keys: tuple) -> datetime:
    for k in keys:
        v = a.get(k)
        if v:
            try:
                return _parse_ts(str(v))
            except ValueError:
                continue
    return _EPOCH


def _lookback(cfg: dict) -> int:
    v = cfg.get("closed_lookback_days", CLOSED_LOOKBACK_DAYS)
    return _days(v, "closed_lookback_days")


# A suppression's severity sets its longest life (policy.MAX_LIFE_DAYS), so an entry may not claim
# less than the alert's own (3.3.1, F-NEW-4): `severity: low` on a critical alert would buy 180 days
# instead of 7. A KEV alert counts as critical. Secret scanning alerts have no severity: not compared.
_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def suppression_claims(active) -> dict[str, tuple[str, str]]:
    """finding -> (severity, suppression id) of the active suppressions, for github_alerts. Two
    entries for one finding: the higher severity is kept."""
    out: dict[str, tuple[str, str]] = {}
    for s in active:
        key, claim = str(s.finding).strip(), (norm_severity(s.severity), str(s.id))
        if key not in out or _RANK.get(claim[0], -1) > _RANK.get(out[key][0], -1):
            out[key] = claim
    return out


def covers(suppressed, key: str, actual: str | None, notes: list[str] | None = None) -> bool:
    """True when an active suppression covers this alert. suppressed is a set of findings (no
    severity known) or suppression_claims(); an entry whose severity is lower than the alert's own
    (actual) is not applied, and a note names it."""
    if key not in suppressed:
        return False
    claim = suppressed.get(key) if isinstance(suppressed, dict) else None
    if claim and actual in _RANK and claim[0] in _RANK and _RANK[claim[0]] < _RANK[actual]:
        if notes is not None:
            notes.append(f"suppression {claim[1]} says severity {claim[0]} but {key} is {actual}: not applied")
        return False
    return True


def dependabot_alert_rows(alerts: list[dict], now: datetime, days: dict, kev_due: dict | None,
                          failed: dict[int, dict] | None, suppressed, repo_root: Path | None = None,
                          notes: list[str] | None = None) -> list[dict]:
    """One structured row per open Dependabot alert: ids, package, severity, KEV, first detection,
    due date, overdue, Dependabot's update error. Built from structured fields only (no advisory text).
    When the security update failed and Dependabot's error names no parent, the parent comes from the
    alert's lock file under repo_root (lock_parents), marked update_parent_from "lock file"."""
    rows = []
    lock_cache: dict = {}
    today = now.date()
    for a in alerts:
        adv = a.get("security_advisory") or {}
        dep = a.get("dependency") or {}
        pkg = dep.get("package") or {}
        sev = norm_severity(adv.get("severity") or (a.get("security_vulnerability") or {}).get("severity"))
        cves = _alert_cves(a)
        kev_hits = [c for c in cves if kev_due is not None and c in kev_due]
        first = _parse_ts(a["created_at"])
        cls = "kev" if kev_hits else sev
        due = None
        if cls in days:
            due = (first + timedelta(days=days[cls])).date()
            kdues = [kev_due[c] for c in kev_hits if kev_due.get(c)]
            if kdues:
                due = min([due] + kdues)
        ghsa = str(adv.get("ghsa_id") or "")
        num = a.get("number")
        patched = ((a.get("security_vulnerability") or {}).get("first_patched_version") or {}).get("identifier")
        rows.append({
            "number": num, "ghsa": ghsa, "cves": cves, "package": str(pkg.get("name") or "?"),
            "ecosystem": str(pkg.get("ecosystem") or ""), "manifest": str(dep.get("manifest_path") or ""),
            "scope": str(dep.get("scope") or ""), "severity": sev, "kev": bool(kev_hits), "class": cls,
            "first_detected": first.strftime("%Y-%m-%dT%H:%M:%SZ"), "due": due.isoformat() if due else None,
            "days_left": (due - today).days if due else None, "overdue": bool(due and today > due),
            "fixed_version": patched,
            "suppressed": covers(suppressed, ghsa, "critical" if kev_hits else sev, notes), "url": a.get("html_url") or None,
        })
        f = (failed or {}).get(int(num)) if isinstance(num, int) else None
        rows[-1].update(update_error=(f or {}).get("error_type"), update_parent=(f or {}).get("parent"),
                        pr_number=(f or {}).get("pr_number"), update_parent_from="error" if (f or {}).get("parent") else None)
        if rows[-1]["update_error"] and not rows[-1]["update_parent"] and repo_root is not None:
            vuln = a.get("security_vulnerability") or {}
            parent = lock_parents(repo_root, rows[-1]["manifest"], rows[-1]["package"], vuln.get("vulnerable_version_range"),
                                  patched, lock_cache)
            if parent:
                rows[-1].update(update_parent=parent, update_parent_from="lock file")
        rows[-1]["fix"] = fix_hint(rows[-1]) if rows[-1]["update_error"] else None
    return rows


def github_alerts(gh_get, repo: str, tiers: dict, now: datetime, cfg: dict, suppressed,
                  gh_graphql=None, kev_json=None, report: dict | None = None, gh_pages=None,
                  kev_min_entries: int = 1000, repo_root: Path | None = None, scan_windows=None,
                  today=None) -> Outcome:
    """gh_get(path) -> (status_code, parsed JSON). Open Dependabot alerts, plus code and secret
    scanning alerts when those tiers are on.

    Dependabot alerts have a due date by class (deadlines()): FAIL when one is past it. Open
    critical, high and KEV alerts that are not yet due are listed in the detail at once ("not yet
    due"), so a person sees them the first night without the check blocking. A failed Dependabot
    security update (GraphQL dependabotUpdate.error with no pull request) FAILs too: nothing will
    fix that alert on its own; the parent package that holds it back is named (from Dependabot's
    error, or the lock file in repo_root, default the checked-out repo). gh_graphql(query,
    variables) -> (status, JSON); kev_json: the CISA catalogue, to class alerts whose CVE is in KEV.
    A missing GraphQL answer only adds a note. A KEV catalogue that could not be read, or has fewer
    than kev_min_entries entries, is ERROR kev_join_unavailable while any Dependabot alert is open
    (3.3.0 review M32), never a quiet pass.

    Closed alerts (3.3.1, R2-331-2): a Dependabot alert dismissed (by a person or an auto-triage
    rule), a code scanning alert dismissed, or a secret scanning alert resolved other than as
    revoked, in the last closed_lookback_days (default 30), FAILs (alert_dismissed_without_suppression)
    unless a live suppression covers it: the GHSA id for Dependabot, code-scanning:<number> or
    secret-scanning:<number> for the others. Dependabot low and code scanning below high are not
    counted, as for open alerts. Who closed it and the reason code are named, never the comment.
    A resolved alert on an upstream Gitleaks test value a harness release wrote (harness_shipped_key,
    4.0.0-beta.6) is not counted; a notice names it.
    suppressed: the active suppressions' findings, or suppression_claims() (finding -> severity, id):
    then an entry whose severity is lower than the alert's own (a KEV alert counts as critical) is
    not applied and the detail names it (3.3.1, F-NEW-4).
    report: filled with the per-alert rows and the summary (the JSON findings file).
    scan_windows (4.0.0 beta.4, D14): the agentadded.AgentAdded registry. An open code scanning alert of a
    job a self-improvement task added (matched on its most recent instance) that would be overdue is held
    until the registry's date and listed in the notes; from that date the normal deadlines apply, as for
    every other scan. From 14 days before the date the notes warn how many held alerts will then fail.
    today: the run's local date (default: now's UTC date)."""
    problems, infra, notes, checked, no_analysis = [], [], [], 0, False
    today = today or now.date()
    held: dict = {}
    try:
        days, cfg_notes = deadlines(cfg)
        lookback = _lookback(cfg)
    except DeadlineError as exc:  # a bad deadline is a configuration error, never a pass
        return Outcome("ERROR", "configuration_error", detail=str(exc)[:300])
    root = repo_root if repo_root is not None else paths.repo()
    cutoff = now - timedelta(days=lookback)
    notes += cfg_notes
    vulns = (kev_json or {}).get("vulnerabilities") if isinstance(kev_json, dict) else None
    kev_ok = isinstance(vulns, list) and len(vulns) >= int(kev_min_entries)
    kev_due = kev_due_dates(kev_json) if kev_ok else None
    if kev_due is None:
        notes.append("KEV join unavailable this run (catalogue unreadable or too small; alerts classed by severity only)")
    rows: list[dict] = []
    failed_rows: list[dict] = []
    closed: list[str] = []
    closed_rows: list[dict] = []
    summary: dict = {}

    def closed_problem(kind: str, num, what: str, when: datetime, who: str, why: str) -> None:
        closed.append(f"{kind} #{num} {what} {'auto-dismissed' if who == 'auto-triage rule' else 'closed'} "
                      f"{when:%Y-%m-%d} by {who} ({why}) with no suppression")
        closed_rows.append({"source": kind, "number": num, "what": what, "closed_at": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "closed_by": who, "reason": why})

    # Oldest first, every page: the oldest alerts are the ones most likely overdue.
    code, body, truncated = all_alerts(gh_get, gh_pages, f"/repos/{repo}/dependabot/alerts?state=open&sort=created&direction=asc&per_page=100")
    if truncated:
        notes.append(f"truncated: only the oldest {MAX_ALERTS} open Dependabot alerts were read")
    checked += 1
    if code != 200 or not isinstance(body, list):
        infra.append(f"dependabot alerts: HTTP {code}")
    else:
        failed, why = failed_updates(gh_graphql, repo) if body else ({}, "")
        if failed is None:
            notes.append(f"failed Dependabot security updates could not be read ({why})")
        rows = dependabot_alert_rows(body, now, days, kev_due, failed, suppressed, repo_root=root, notes=notes)
        live = [r for r in rows if not r["suppressed"]]
        for r in sorted((r for r in live if r["overdue"]), key=lambda r: r["due"]):
            problems.append(f"Dependabot #{r['number']} {r['class']} {r['package']} {r['ghsa']} overdue since {r['due']}")
        failed_rows = [r for r in live if r["update_error"]]
        for r in failed_rows:
            problems.append(f"Dependabot could not fix {r['ghsa']} in {r['package']} (#{r['number']}"
                            + (f", {r['manifest']}" if r["manifest"] else "") + f"): {r['update_error']}"
                            + (f", held back by {r['update_parent']}" if r["update_parent"] else ""))
        waiting = sorted((r for r in live if not r["overdue"] and r["class"] in ("kev", "critical", "high") and r["due"]),
                         key=lambda r: r["due"])
        counts = {s: sum(1 for r in live if r["class"] == s) for s in SEVERITY_ORDER}
        dated = [r["due"] for r in live if r["due"] and not r["overdue"]]
        held: dict[str, int] = {}
        for r in failed_rows:
            for p in (r["update_parent"] or "").split(", "):
                if p and not p.startswith("(+"):
                    held[p] = held.get(p, 0) + 1
        summary = {"open": len(live), "suppressed": len(rows) - len(live), "by_class": counts,
                   "overdue": sum(1 for r in live if r["overdue"]),
                   "failed_updates": sum(1 for r in live if r["update_error"]),
                   "not_yet_due_critical_high": len(waiting), "nearest_due": min(dated) if dated else None,
                   "deadline_days": days, "kev_joined": kev_due is not None, "update_errors_read": failed is not None,
                   "held_back_by": dict(sorted(held.items(), key=lambda kv: (-kv[1], kv[0])))}
        if waiting:
            notes.insert(0, "not yet due: " + "; ".join(f"#{r['number']} {r['class']} {r['package']} {r['ghsa']} due {r['due']}"
                                                         for r in waiting[:5]) + (f" (+{len(waiting) - 5} more)" if len(waiting) > 5 else ""))
        code, gone = recent_closed(gh_get, gh_pages, f"/repos/{repo}/dependabot/alerts?state=dismissed,auto_dismissed"
                                   "&sort=updated&direction=desc&per_page=100", ("dismissed", "auto_dismissed"),
                                   ("dismissed_at", "auto_dismissed_at"), cutoff)
        if gone is None:
            infra.append(f"dismissed dependabot alerts: HTTP {code}")
        else:
            for r, a in zip(dependabot_alert_rows(gone, now, days, kev_due, {}, suppressed, notes=notes), gone):
                if r["suppressed"] or r["class"] not in days:
                    continue
                auto = a.get("state") == "auto_dismissed"
                closed_problem("Dependabot", r["number"], f"{r['class']} {r['package']} {r['ghsa']}",
                               _closed_at(a, ("auto_dismissed_at", "dismissed_at") if auto else ("dismissed_at",)),
                               "auto-triage rule" if auto else _login(a.get("dismissed_by")),
                               "auto-dismissed" if auto else _enum(a.get("dismissed_reason")))
    if tiers.get("code_security"):
        checked += 1
        for e, reason in getattr(scan_windows, "suspended", None) or []:
            # SEC9-3: a registered hold that does not apply says why (a NOTICE on every run, like the hold).
            notes.append(f"agent-added code scanning job: {e.workflow} ({', '.join(e.languages)}) not held: {reason}; "
                         f"its open alerts count like any scan's (registry date {e.backlog_blocks_from})")
        # Every page, oldest first (3.3.1, R2-331-3): an overdue alert is never on an unread page.
        code, body, truncated = all_alerts(gh_get, gh_pages, f"/repos/{repo}/code-scanning/alerts?state=open&sort=created"
                                                             "&direction=asc&per_page=100")
        if code == 404:
            # GitHub answers 404 ("no analysis found") until CodeQL has analysed the default branch once.
            no_analysis = True
            infra.append(NO_CODEQL_ANALYSIS)
        elif code != 200 or not isinstance(body, list):
            infra.append(f"code scanning alerts: HTTP {code}")
        else:
            if truncated:
                notes.append(f"truncated: only the oldest {MAX_ALERTS} open code scanning alerts were read")
            for a in body:
                sev = norm_severity((a.get("rule") or {}).get("security_severity_level"))
                if sev not in ("high", "critical"):
                    continue
                inst = a.get("most_recent_instance") or {}
                # r13 I2: a core hold (scanholds.Windows) also reads the alert's own creation date.
                if hasattr(scan_windows, "alert_until"):
                    until = scan_windows.alert_until(a, today)
                else:
                    until = scan_windows.scan_until(inst.get("analysis_key"), inst.get("category"), today) if scan_windows else None
                if until:
                    held.setdefault(until, []).append(f"#{a.get('number')}"
                                                      + (" overdue" if (now - _parse_ts(a["created_at"])).days > days[sev] else ""))
                    continue
                if (now - _parse_ts(a["created_at"])).days > days[sev]:
                    problems.append(f"code scanning #{a.get('number')} {sev} {(a.get('rule') or {}).get('id')}")
            for until, nums in sorted(held.items()):
                left, n = (until - today).days, len(nums)
                # SI-off PR-4: a core hold (scanholds.Windows) names itself; the agent-added registry has no why().
                label = scan_windows.why(until) if hasattr(scan_windows, "why") else "agent-added code scanning job, D14"
                if left <= 14:
                    notes.insert(0, f"{label.split(',')[0]}: in {left} day{'s' if left != 1 else ''} ({until}) its {n} open "
                                    f"high or critical alert{'s' if n != 1 else ''} start to count for EST-07 (deadlines as for any scan)")
                notes.append(f"held until {until} ({label}): {n} alert{'s' if n != 1 else ''} "
                             f"({', '.join(nums[:10])}{' and more' if n > 10 else ''})")
            code, gone = recent_closed(gh_get, gh_pages, f"/repos/{repo}/code-scanning/alerts?state=dismissed&sort=updated"
                                       "&direction=desc&per_page=100", ("dismissed",), ("dismissed_at",), cutoff)
            if gone is None:
                infra.append(f"dismissed code scanning alerts: HTTP {code}")
            else:
                for a in gone:
                    sev = norm_severity((a.get("rule") or {}).get("security_severity_level"))
                    if sev not in ("high", "critical") or covers(suppressed, f"code-scanning:{a.get('number')}", sev, notes):
                        continue
                    rule = re.sub(r"[^A-Za-z0-9_./-]", "", str((a.get("rule") or {}).get("id") or "?"))[:80]
                    closed_problem("code scanning", a.get("number"), f"{sev} {rule}", _closed_at(a, ("dismissed_at",)),
                                   _login(a.get("dismissed_by")), _enum(a.get("dismissed_reason")))
    if tiers.get("secret_protection"):
        checked += 1
        code, body, truncated = all_alerts(gh_get, gh_pages, f"/repos/{repo}/secret-scanning/alerts?state=open&per_page=100")
        if code != 200 or not isinstance(body, list):
            infra.append(f"secret scanning alerts: HTTP {code}")
        else:
            for a in body:
                problems.append(f"secret scanning #{a.get('number')} {a.get('secret_type_display_name', a.get('secret_type'))}"
                                + (" (push protection bypassed)" if a.get("push_protection_bypassed") else ""))
            code, gone = recent_closed(gh_get, gh_pages, f"/repos/{repo}/secret-scanning/alerts?state=resolved&sort=updated"
                                       "&direction=desc&per_page=100", ("resolved",), ("resolved_at",), cutoff)
            if gone is None:
                infra.append(f"resolved secret scanning alerts: HTTP {code}")
            else:
                excused: list[tuple] = []
                for a in gone:
                    # Revoked is the fix the harness asks for (rotate the secret); every other resolution
                    # (false positive, used in tests, won't fix, pattern edited) needs a suppression.
                    if a.get("resolution") == "revoked" or covers(suppressed, f"secret-scanning:{a.get('number')}", None):
                        continue
                    shipped = harness_shipped_key(a)
                    if shipped:
                        excused.append((a.get("number"), shipped, _enum(a.get("resolution")), _login(a.get("resolved_by"))))
                        continue
                    kind = re.sub(r"[^A-Za-z0-9 _.-]", "", str(a.get("secret_type") or "?"))[:60]
                    closed_problem("secret scanning", a.get("number"), kind, _closed_at(a, ("resolved_at",)),
                                   _login(a.get("resolved_by")), _enum(a.get("resolution")))
                if excused:
                    notes.append(harness_shipped_note(excused))
    if summary:
        summary["closed_without_suppression"] = len(closed)
        summary["closed_lookback_days"] = lookback
    if report is not None:
        report.update({"generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "repository": repo, "summary": summary,
                       "dependabot_alerts": rows, "closed_alerts": closed_rows, "notes": notes})
    head = ""
    if summary:
        c = summary["by_class"]
        head = (f"{summary['open']} open Dependabot alerts (KEV {c['kev']}, critical {c['critical']}, high {c['high']}, "
                f"medium {c['medium']}, low {c['low']}); overdue {summary['overdue']}; failed updates {summary['failed_updates']}; "
                f"nearest due {summary['nearest_due'] or '-'}")
        if summary["held_back_by"]:
            # The fix a person makes first: the parent that holds most alerts back (3.3.1 item 20).
            head += "; upgrade first: " + ", ".join(f"{p} (holds {n})" for p, n in list(summary["held_back_by"].items())[:3])
    tail = "; ".join(notes)
    # FIX7-1: the agent-added hold and its 14-day warning are notices too, shown on every run (also on PASS).
    held_notice = [n for n in notes if n.startswith(("agent-added code scanning job:", "new code scanning language:",
                                                       "held until ", HARNESS_SHIPPED_NOTE))]
    if problems or closed:
        reasons = []
        if any(not p.startswith("Dependabot could not fix") for p in problems):
            reasons.append("open_security_alerts")
        if any(p.startswith("Dependabot could not fix") for p in problems):
            reasons.append("security_update_failed")
        if closed:
            reasons.append("alert_dismissed_without_suppression")
        # The summary first: the result file keeps 400 characters of the detail. A closed alert
        # comes before the open ones: it is the one nothing else reports.
        everything = closed + problems
        detail = (f"{head}. " if head else "") + "; ".join(everything[:8]) + (f". {tail}" if tail else "") \
            + (f" (also ERROR: {'; '.join(infra)})" if infra else "")
        return Outcome("FAIL", "+".join(reasons), checked - 1, checked, new_findings=len(everything), detail=detail,
                       notice=held_notice, findings=[{"file": None, "line": None, "message": p} for p in closed]
                       + [{"file": None, "line": None, "message": p} for p in problems
                          if not p.startswith("Dependabot could not fix")]
                       + [{"file": r["manifest"] or None, "line": None, "package": r["package"], "advisory": r["ghsa"],
                           "severity": r["severity"], "via": r["update_parent"] or None,
                           "message": f"Dependabot could not fix {r['ghsa']} in {r['package']}: {r['update_error']}. Fix: {r['fix']}"}
                          for r in failed_rows])
    if infra:
        reason = "no_codeql_analysis_on_default_branch" if no_analysis and len(infra) == 1 else "github_api_error"
        return Outcome("ERROR", reason, detail="; ".join(infra) + (f". {head}" if head else ""))
    if kev_due is None and summary.get("open"):
        return Outcome("ERROR", "kev_join_unavailable",
                       detail=f"the CISA KEV catalogue could not be read (or was too small), so open alerts could not be "
                              f"checked against KEV (2-day deadline). {head}".strip())
    return Outcome("PASS", "ok", checked, checked, detail=". ".join(x for x in (head, tail) if x), notice=held_notice)


NO_CODEQL_ANALYSIS = ("code scanning alerts: no CodeQL analysis on the default branch yet (HTTP 404). It clears by "
                      "itself after the codeql workflow has run once on the default branch (the first push or merge "
                      "there, or run it by hand); until then code scanning alerts cannot be read")


# --------------------------------------------------------------------------- AW-HEARTBEAT


def watch_heartbeat(gh_get, repo: str, now: datetime, cfg: dict, estate: bool = False) -> Outcome:
    """AW-HEARTBEAT (the repo watch, repo-watch.yml) or, with estate=True, AW-HEARTBEAT-ESTATE (the
    estate watch, estate-watch.yml, every 4 hours in the harness repo: no once-a-day allowance)."""
    wf = cfg.get("workflow_file", "estate-watch.yml" if estate else "repo-watch.yml")
    limit = float(cfg.get("max_hours_since_success", 10))
    if paths.is_central() and not estate:
        # The harness repo runs its own watch once a day (3.2.0); product repos every 4 hours.
        limit = max(limit, CENTRAL_WATCH_MAX_HOURS)
    # Only a scheduled or hand-started run on the default branch counts (3.3.1, R2-331-7): a success
    # on another branch runs other code and says nothing about the watch on the default branch.
    code, meta = gh_get(f"/repos/{repo}")
    branch = meta.get("default_branch") if code == 200 and isinstance(meta, dict) else None
    if not isinstance(branch, str) or not branch:
        return Outcome("ERROR", "github_api_error", detail=f"default branch not readable (HTTP {code})")
    code, body = gh_get(f"/repos/{repo}/actions/workflows/{wf}/runs?branch={urllib.parse.quote(branch, safe='')}"
                        f"&status=success&per_page=50")
    if code == 404:
        return Outcome("FAIL", "watch_workflow_missing", 0, 1, new_findings=1, detail=f"{wf} not found")
    if code != 200 or not isinstance(body, dict):
        return Outcome("ERROR", "github_api_error", detail=f"HTTP {code}")
    runs = [r for r in body.get("workflow_runs") or [] if isinstance(r, dict) and r.get("head_branch") == branch
            and r.get("event") in HEARTBEAT_EVENTS and r.get("conclusion", "success") == "success"]
    if not runs:
        return Outcome("FAIL", "watch_never_succeeded", 0, 1, new_findings=1,
                       detail=f"no successful scheduled or hand-started {wf} run on {branch} among the newest 50")
    last = max(_parse_ts(r.get("updated_at") or r["created_at"]) for r in runs)
    hours = (now - last).total_seconds() / 3600
    if hours > limit:
        return Outcome("FAIL", "watch_missed_runs", 0, 1, new_findings=1,
                       detail=f"last successful run {last:%Y-%m-%d %H:%M}Z, {hours:.1f} h ago (limit {limit:g} h)")
    return Outcome("PASS", "ok", 1, 1, detail=f"last successful run {hours:.1f} h ago")


# --------------------------------------------------------------------------- EST-05 (optional)


def deployed_runtime(cfg: dict, az, gh_get, repos, creds_present: bool) -> Outcome:
    """az(args) -> parsed JSON (raises on failure). Compares each app's runtime setting with the
    expected one and its package-hash tag with the hash in the newest GitHub deployment record.

    3.4.0 (D21): runs in the harness repo's Azure estate job. Each app names the product repo whose
    deployment records it reads (apps[].repo), and that repo must be listed in estate.yml `repos`."""
    if not cfg.get("enabled"):
        return not_configured("deployed_runtime.enabled is false in the harness repo's .harness/estate.yml")
    apps = cfg.get("apps") or []
    if not creds_present:
        return Outcome("ERROR", "credentials_missing",
                       detail="enabled, but no Azure login: the estate-azure workflow logs in as the estate reader "
                              "(AZURE_ESTATE_CLIENT_ID in the harness-estate environment; setup.sh core-reader)")
    if not apps:
        return Outcome("ERROR", "no_apps_configured", detail="enabled with an empty apps list")
    listed = {str(r).lower() for r in (repos or [])}
    no_repo = [str(a.get("name") or "?") for a in apps if not _REPO.match(str(a.get("repo") or ""))]
    if no_repo:
        return Outcome("ERROR", "app_repo_missing",
                       detail=f"deployed_runtime.apps: no repo (owner/name of the product repo that deploys it) for "
                              f"{', '.join(no_repo)} in .harness/estate.yml")
    unlisted = sorted({str(a["repo"]) for a in apps if str(a["repo"]).lower() not in listed})
    if unlisted:
        return Outcome("ERROR", "app_repo_not_listed",
                       detail=f"deployed_runtime.apps names {', '.join(unlisted)}, which is not in estate.yml repos: "
                              "add it there (ESTATE_DEPLOYMENTS_TOKEN only reads the listed repos)")
    missing = [str(a.get("name") or "?") for a in apps if not str(a.get("expected_runtime") or "").strip()]
    if missing:
        # Without it the runtime half would count as passed unchecked (3.3.0 review M32).
        return Outcome("ERROR", "expected_runtime_missing",
                       detail=f"deployed_runtime.apps: no expected_runtime for {', '.join(missing)} in .harness/estate.yml")
    problems, total = [], 0
    for app in apps:
        name, rg = app.get("name"), app.get("resource_group")
        try:
            conf = az(["webapp", "config", "show", "--name", name, "--resource-group", rg])
            res = az(["resource", "show", "--name", name, "--resource-group", rg, "--resource-type", "Microsoft.Web/sites"])
        except Exception as exc:
            return Outcome("ERROR", "azure_unreadable", detail=f"{name}: {type(exc).__name__}: {exc}"[:300])
        total += 1
        runtime = conf.get("linuxFxVersion") or conf.get("netFrameworkVersion") or ""
        exp = app.get("expected_runtime", "")
        if exp and runtime.upper() != exp.upper():
            problems.append(f"{name} ({app['repo']}): runtime {runtime or '?'} is not {exp}")
        total += 1
        tag = ((res.get("tags") or {}).get(cfg.get("hash_tag", "harness-package-sha256")) or "").lower()
        env_q = urllib.parse.quote(str(app.get("environment", "prod")), safe="")
        code, deps = gh_get(f"/repos/{app['repo']}/deployments?environment={env_q}&per_page=1")
        if code != 200 or not isinstance(deps, list):
            return Outcome("ERROR", "github_api_error", detail=f"{app['repo']} deployments: HTTP {code}")
        recorded = ""
        if deps:
            payload = deps[0].get("payload") or {}
            if isinstance(payload, str):
                try:
                    payload = json.loads(payload)
                except json.JSONDecodeError:
                    payload = {}
            recorded = str(payload.get("package_sha256", "")).lower()
        if not tag:
            problems.append(f"{name} ({app['repo']}): no {cfg.get('hash_tag')} tag")
        elif not recorded:
            problems.append(f"{name} ({app['repo']}): no GitHub deployment record with package_sha256")
        elif tag != recorded:
            problems.append(f"{name} ({app['repo']}): deployed hash {tag[:12]} does not match the recorded {recorded[:12]}")
    if problems:
        return Outcome("FAIL", "deployed_mismatch", total - len(problems), total, new_findings=len(problems), detail="; ".join(problems))
    return Outcome("PASS", "ok", total, total)


# --------------------------------------------------------------------------- EST-04 (optional)

_CFG = re.compile(r"^\s*config\s+(.+?)\s*$")
_END = re.compile(r"^\s*end\s*$")
_VOLATILE = re.compile(r"^\s*(#|set\s+(uuid|passwd|password|private-key|psksecret|ENC)\b)", re.I)


def fortios_sections(text: str) -> dict[str, list[str]]:
    """Top-level `config <path>` blocks, with lines that change between identical backups (the
    header, ENC secrets, uuids) dropped. Secrets are never kept or reported."""
    out: dict[str, list[str]] = {}
    depth, current = 0, None
    for line in text.splitlines():
        m = _CFG.match(line)
        if m:
            depth += 1
            if depth == 1:
                current = m.group(1).strip()
                out.setdefault(current, [])
                continue
        elif _END.match(line):
            depth = max(0, depth - 1)
            if depth == 0:
                current = None
            continue
        if current and not _VOLATILE.match(line) and " ENC " not in line:
            out[current].append(line.strip())
    return out


def _edit_names(lines: list[str]) -> set[str]:
    return {l.split(None, 1)[1].strip('"') for l in lines if l.startswith("edit ") and " " in l}


def fortigate_diff(cfg: dict, source, now: datetime, approved: set[str], creds_present: bool) -> Outcome:
    """source.latest_two() -> [(name, last_modified datetime, text), ...] newest first.
    FAIL on an unapproved change in a watched section. ERROR when a backup is missing, old or
    much smaller: shown red on the first night (EST-04)."""
    if not cfg.get("enabled"):
        return not_configured("fortigate_diff.enabled is false in the harness repo's .harness/estate.yml")
    if not creds_present or not cfg.get("storage_account"):
        return Outcome("ERROR", "credentials_missing",
                       detail="enabled, but no Azure login (the estate reader, AZURE_ESTATE_CLIENT_ID in the harness-estate "
                              "environment) or no storage_account")
    try:
        blobs = source.latest_two()
    except Exception as exc:
        return Outcome("ERROR", "backup_unreadable", detail=f"{type(exc).__name__}: {exc}"[:300])
    if len(blobs) < 2:
        return Outcome("ERROR", "backup_missing", detail=f"{len(blobs)} backup(s) found; two are needed")
    (n_new, t_new, new), (n_old, _t_old, old) = blobs[0], blobs[1]
    if now - t_new > timedelta(hours=float(cfg.get("max_age_hours", 26))):
        return Outcome("ERROR", "backup_stale", detail=f"newest backup {n_new} is from {t_new:%Y-%m-%d %H:%M}Z")
    if len(new) < float(cfg.get("min_size_ratio", 0.5)) * len(old):
        return Outcome("ERROR", "backup_shrunk", detail=f"{n_new} is {len(new)} bytes, previous {len(old)}")
    a, b = fortios_sections(old), fortios_sections(new)
    watched = cfg.get("watched_sections") or []
    changes = []
    # A watched section found in neither backup was compared with nothing (3.3.0 final review
    # R2-I8): a typo, a section FortiOS renamed, or a multi-VDOM backup (config global / config
    # vdom wrap every section). Never counted as unchanged.
    missing = [sec for sec in watched if sec not in a and sec not in b]
    if missing:
        return Outcome("ERROR", "watched_section_missing", detail=f"watched section(s) in neither {n_old} nor {n_new}: "
                       + ", ".join(str(m) for m in missing[:10]) + ". Check watched_sections in estate.yml (multi-VDOM "
                       "backups are not read yet)")
    for sec in watched:
        if a.get(sec, []) != b.get(sec, []):
            added = sorted(_edit_names(b.get(sec, [])) - _edit_names(a.get(sec, [])))
            removed = sorted(_edit_names(a.get(sec, [])) - _edit_names(b.get(sec, [])))
            key = f"{sec}"
            if key in approved:
                continue
            what = ", ".join([f"+{x}" for x in added] + [f"-{x}" for x in removed]) or "settings changed"
            changes.append(f"{sec}: {what}")
    fw_old = next((l for l in old.splitlines() if l.startswith("#config-version=")), "")
    fw_new = next((l for l in new.splitlines() if l.startswith("#config-version=")), "")
    if fw_old.split(":")[0] != fw_new.split(":")[0] and "firmware" not in approved:
        changes.append("firmware version changed")
    total = len(watched) + 1
    # Records refused by approved_change_keys (no owner, owner as approver, longer than 365 days):
    # they approve nothing, and they are named here (3.3.1 item 6).
    refused = list(getattr(approved, "problems", None) or [])
    note = ("; refused approved-change record(s), which approve nothing: " + "; ".join(refused[:5])) if refused else ""
    if changes:
        return Outcome("FAIL", "unapproved_config_change", total - len(changes), total, new_findings=len(changes),
                       detail="; ".join(changes) + note)
    if refused:
        return Outcome("ERROR", "approved_change_invalid", detail=f"{n_old} -> {n_new}, no unapproved change{note}"[:400])
    return Outcome("PASS", "ok", total, total, detail=f"{n_old} -> {n_new}")


class AzBlobSource:
    """Lists and downloads backups with the az CLI (--auth-mode login, after azure/login)."""

    def __init__(self, az, account: str, container: str, prefix: str, workdir: Path):
        self.az, self.account, self.container, self.prefix, self.workdir = az, account, container, prefix, workdir

    def latest_two(self):
        blobs = self.az(["storage", "blob", "list", "--auth-mode", "login", "--account-name", self.account,
                         "--container-name", self.container, "--prefix", self.prefix, "--num-results", "500"])
        blobs = sorted(blobs, key=lambda b: b["properties"]["lastModified"], reverse=True)[:2]
        out = []
        for b in blobs:
            dest = self.workdir / Path(b["name"]).name
            self.az(["storage", "blob", "download", "--auth-mode", "login", "--account-name", self.account,
                     "--container-name", self.container, "--name", b["name"], "--file", str(dest), "--no-progress"])
            out.append((b["name"], _parse_ts(b["properties"]["lastModified"]), dest.read_text(encoding="utf-8", errors="replace")))
        return out


APPROVED_CHANGE_REQUIRED = ("section", "reason", "owner", "approved_by", "created", "expires")
APPROVED_CHANGE_MAX_DAYS = 365


class ApprovedChanges(set):
    """The approved sections, plus `problems`: one line per record that was refused (and so
    approves nothing). fortigate_diff names them, so a refused record is never silent."""

    def __init__(self, keys=(), problems=None):
        super().__init__(keys)
        self.problems: list[str] = list(problems or [])


def _record_day(v, what: str) -> date:
    if isinstance(v, datetime):
        v = v.date()
    if isinstance(v, date):
        return v
    try:
        return date.fromisoformat(str(v))
    except ValueError:
        raise ValueError(f"{what} is not a date (YYYY-MM-DD): {str(v)[:30]!r}") from None


def approved_change_keys(dir_: Path, today: date) -> ApprovedChanges:
    """Approved-change records: YAML files with section, reason, owner, approved_by, created and
    expires, held to the suppression rules (3.3.1 item 6): an approver who is not the owner, created
    not in the future, expires at most 365 days after created. Expired records do not count. A record
    that breaks a rule approves nothing and is listed in .problems."""
    import yaml

    out = ApprovedChanges()
    if not dir_.exists():
        return out
    for p in sorted(dir_.glob("*.y*ml")):
        try:
            d = yaml.safe_load(p.read_text(encoding="utf-8"))
            if not isinstance(d, dict):
                raise ValueError("not a mapping")
            missing = [k for k in APPROVED_CHANGE_REQUIRED if not str(d.get(k) or "").strip()]
            if missing:
                raise ValueError("missing " + ", ".join(missing))
            owner, approver = str(d["owner"]).strip(), str(d["approved_by"]).strip()
            if owner.casefold() == approver.casefold():
                raise ValueError("approved_by must be someone other than the owner")
            created, expires = _record_day(d["created"], "created"), _record_day(d["expires"], "expires")
            if created > today:
                raise ValueError(f"created {created} is in the future")
            if expires < created:
                raise ValueError(f"expires {expires} is before created {created}")
            if (expires - created).days > APPROVED_CHANGE_MAX_DAYS:
                raise ValueError(f"expires {expires} is more than {APPROVED_CHANGE_MAX_DAYS} days after created {created}")
            if expires >= today:
                out.add(str(d["section"]).strip())
        except (OSError, ValueError, yaml.YAMLError) as exc:
            out.problems.append(f"{p.name}: {str(exc)[:120]}")
    return out


# --------------------------------------------------------------------------- estate.yml by scope (3.4.0)

# The sections that moved from a product repo's estate.yml to the harness repo's (Part B, D21):
# EST-04 and EST-05 run in the harness repo's Azure estate job, the only one with an Azure read.
MOVED_TO_HARNESS_REPO = {"fortigate_diff": "EST-04", "deployed_runtime": "EST-05"}


def product_settings_problems(cfg: dict) -> list[str]:
    """A product repo's estate.yml: a moved section that is still switched on is a configuration error
    that names the new place; switched off (the old default template) it loads, so no product repo
    has to edit its settings for 3.4.0."""
    out = []
    for section, check in MOVED_TO_HARNESS_REPO.items():
        body = (cfg or {}).get(section)
        if isinstance(body, dict) and body.get("enabled") is True:
            out.append(f"estate.yml: {section}.enabled is true, but {check} no longer runs in a product repo (3.4.0). "
                       f"Move the {section} section to the harness repo's .harness/estate.yml (the Azure estate job "
                       f"runs it there) and set enabled: false here, or delete the section")
    return out


def estate_repos(cfg: dict) -> tuple[list[str], list[str]]:
    """(repos, problems) from the harness repo's estate.yml `repos:` (owner/name of each product repo)."""
    raw = (cfg or {}).get("repos")
    if raw is None:
        return [], []
    if not isinstance(raw, list):
        return [], ["estate.yml repos must be a list of owner/name"]
    good, bad = [], []
    for r in raw:
        (good if isinstance(r, str) and _REPO.match(r) else bad).append(str(r))
    return good, ([f"estate.yml repos: {', '.join(bad)} is not owner/name"] if bad else [])


# --------------------------------------------------------------------------- EST-08 (3.4.0)

# The W-4b and W-4c real fix (plan 2.9, D7). A log alert reads at most 2 days, so a quiet tenant
# raised the 48 hour "export gone" rules; a nightly job has no such limit. EST-08 reads the two
# diagnostic settings the Azure alerts depend on and counts the rows that arrived.
ENTRA_SETTINGS_URL = "https://management.azure.com/providers/microsoft.aadiam/diagnosticSettings?api-version=2017-04-01"
SUB_SETTINGS_URL = ("https://management.azure.com/subscriptions/{sub}/providers/Microsoft.Insights/diagnosticSettings"
                    "?api-version=2021-05-01-preview")
# The categories the starter alerts read: Entra AuditLogs (N-4, N-5, N-8, W-4b) and the Activity
# Log's Administrative category (W-1 to W-4; group V, 21 Dec 2026).
ENTRA_CATEGORIES = ("AuditLogs",)
ACTIVITY_CATEGORIES = ("Administrative",)
_WORKSPACE_ID = re.compile(r"^/subscriptions/[0-9a-fA-F-]{36}/resourceGroups/[^/]+/providers/"
                           r"Microsoft\.OperationalInsights/workspaces/[^/]+$", re.I)
_GUID = re.compile(r"^[0-9a-fA-F-]{36}$")
# Group V (21 Dec 2026, binding): reading microsoft.aadiam/diagnosticSettings needs an Azure role at
# the scope /providers/Microsoft.aadiam (Reader, or a custom role with
# microsoft.aadiam/diagnosticSettings/read), granted once by a Global Administrator after elevating
# access. Until granted, a 403 there makes the Entra half NOT_CONFIGURED with this hint, never FAIL.
ENTRA_READ_HINT = ("the estate reader identity may not read the Entra diagnostic settings yet: a Global Administrator "
                   "elevates access once and grants it Reader (or a custom role with "
                   "microsoft.aadiam/diagnosticSettings/read) at the scope /providers/Microsoft.aadiam "
                   "(az role assignment create --assignee <estate reader> --role Reader --scope /providers/Microsoft.aadiam)")


def _setting_list(body) -> list[dict]:
    if isinstance(body, dict):
        body = body.get("value")
    return [s for s in body or [] if isinstance(s, dict)]


def _enabled_categories(setting: dict) -> set[str]:
    props = setting.get("properties") if isinstance(setting.get("properties"), dict) else setting
    out = set()
    for log in props.get("logs") or []:
        if not isinstance(log, dict) or log.get("enabled") is not True:
            continue
        if log.get("category"):
            out.add(str(log["category"]).lower())
        if str(log.get("categoryGroup") or "").lower() in ("alllogs", "audit"):
            out.add("*" + str(log["categoryGroup"]).lower())
    return out


def _workspace_of(setting: dict) -> str:
    props = setting.get("properties") if isinstance(setting.get("properties"), dict) else setting
    return str(props.get("workspaceId") or "")


def _export_problems(kind: str, settings: list[dict], workspace: str, needed: tuple[str, ...]) -> tuple[str, list[str], str]:
    """(reason or '', problems, the setting used). The export counts when one setting sends every needed
    category to the workspace."""
    if not settings:
        return "export_missing", [f"{kind}: no diagnostic setting exists, so nothing is exported to the workspace"], ""
    to_ws = [s for s in settings if _workspace_of(s).lower() == workspace.lower()]
    if not to_ws:
        names = ", ".join(f"{s.get('name', '?')} -> {_workspace_of(s).rsplit('/', 1)[-1] or 'no workspace'}" for s in settings[:5])
        return "export_wrong_workspace", [f"{kind}: no diagnostic setting sends to {workspace.rsplit('/', 1)[-1]} ({names})"], ""
    for s in to_ws:
        cats = _enabled_categories(s)
        if "*alllogs" in cats or all(c.lower() in cats for c in needed) or ("*audit" in cats and needed == ENTRA_CATEGORIES):
            return "", [], str(s.get("name") or "?")
    s = to_ws[0]
    cats = _enabled_categories(s)
    off = [c for c in needed if c.lower() not in cats]
    return "export_category_off", [f"{kind}: diagnostic setting {s.get('name', '?')} sends to the workspace but "
                                   f"{', '.join(off)} is switched off"], str(s.get("name") or "?")


def _rows_since(az, customer_id: str, table: str, days: int) -> int:
    """Rows in `table` in the last `days` days. A table that does not exist yet counts 0 (isfuzzy)."""
    q = f"union isfuzzy=true ({table} | where TimeGenerated > ago({days}d) | count) | summarize rows = sum(Count)"
    out = az(["monitor", "log-analytics", "query", "--workspace", customer_id, "--analytics-query", q,
              "--timespan", f"P{days + 1}D"])
    rows = out if isinstance(out, list) else (out or {}).get("tables") or []
    if not rows:
        return 0
    first = rows[0] if isinstance(rows[0], dict) else {}
    try:
        return int(float(first.get("rows") or 0))
    except (TypeError, ValueError):
        raise RuntimeError(f"{table}: unreadable row count {first!r}"[:200]) from None


_REASON_ORDER = ("export_missing", "export_wrong_workspace", "export_category_off", "logs_silent")


def log_exports(cfg: dict, az, subscription: str, creds_present: bool) -> Outcome:
    """EST-08: the Entra export (AuditLogs) and the subscription's Activity Log export (Administrative,
    Security) exist, send to the harness workspace, and rows arrived in the last entra_max_silent_days
    (7) and activity_max_silent_days (3). FAIL names each problem. A read that is refused or fails is
    ERROR, never PASS: an export nobody can see is not known to be in place.

    az(args) -> parsed JSON (raises on failure); `az rest` for the two settings lists, `az resource
    show` for the workspace's customer id, `az monitor log-analytics query` for the row counts."""
    cfg = cfg or {}
    ws = str(cfg.get("workspace") or "").strip()
    if not ws:
        return Outcome("ERROR", "log_exports_not_set",
                       detail="log_exports.workspace is empty in the harness repo's .harness/estate.yml: set it to the "
                              "Log Analytics workspace resource id the Azure alerts read (setup.sh prints it)")
    if not _WORKSPACE_ID.match(ws):
        return Outcome("ERROR", "log_exports_not_set",
                       detail=f"log_exports.workspace is not a workspace resource id (/subscriptions/<id>/resourceGroups/<rg>/"
                              f"providers/Microsoft.OperationalInsights/workspaces/<name>): {ws[:120]!r}")
    if not creds_present or not _GUID.match(subscription or ""):
        return Outcome("ERROR", "credentials_missing",
                       detail="no Azure login: the estate-azure workflow logs in as the estate reader (AZURE_ESTATE_CLIENT_ID, "
                              "HARNESS_AZURE_TENANT_ID and HARNESS_AZURE_SUBSCRIPTION_ID in the harness-estate environment; setup.sh core-reader)")
    try:
        entra_days = int(cfg.get("entra_max_silent_days", 7))
        act_days = int(cfg.get("activity_max_silent_days", 3))
    except (TypeError, ValueError):
        return Outcome("ERROR", "log_exports_not_set", detail="log_exports: entra_max_silent_days and activity_max_silent_days are whole days")
    if not (1 <= entra_days <= 30 and 1 <= act_days <= 30):
        return Outcome("ERROR", "log_exports_not_set", detail="log_exports: the silent days must be between 1 and 30")
    entra_on = cfg.get("entra_export", True) is not False

    found: dict[str, list[str]] = {}
    unreadable: list[str] = []
    entra_refused = ""
    passed: list[str] = []
    total = 0

    def add(reason: str, lines: list[str]) -> None:
        found.setdefault(reason, []).extend(lines)

    parts = [("Activity Log export (subscription)", SUB_SETTINGS_URL.format(sub=subscription), ACTIVITY_CATEGORIES)]
    if entra_on:
        parts.append(("Entra export (tenant)", ENTRA_SETTINGS_URL, ENTRA_CATEGORIES))
    for kind, url, needed in parts:
        total += 1
        try:
            body = az(["rest", "--method", "get", "--url", url])
        except Exception as exc:  # noqa: BLE001 - a refused read is ERROR, never PASS
            msg = f"{type(exc).__name__}: {exc}"[:200]
            if kind.startswith("Entra") and re.search(r"403|Forbidden|Authorization", msg, re.I):
                entra_refused = f"{kind}: not checked, {ENTRA_READ_HINT}"
                continue
            unreadable.append(f"{kind}: {msg}")
            continue
        reason, lines, used = _export_problems(kind, _setting_list(body), ws, needed)
        if reason:
            add(reason, lines)
        else:
            passed.append(f"{kind}: {used}")

    try:
        res = az(["resource", "show", "--ids", ws])
        customer = str(((res or {}).get("properties") or {}).get("customerId") or "")
        if not _GUID.match(customer):
            raise RuntimeError("the workspace has no customerId")
    except Exception as exc:  # noqa: BLE001
        customer = ""
        unreadable.append(f"workspace {ws.rsplit('/', 1)[-1]}: {type(exc).__name__}: {exc}"[:200])
    tables = [("AzureActivity", act_days, "Activity Log")]
    if entra_on:
        tables.append(("AuditLogs", entra_days, "Entra"))
    for table, days, kind in tables:
        total += 1
        if not customer:
            unreadable.append(f"{table} rows not counted (workspace unreadable)")
            continue
        try:
            n = _rows_since(az, customer, table, days)
        except Exception as exc:  # noqa: BLE001
            unreadable.append(f"{table}: {type(exc).__name__}: {exc}"[:200])
            continue
        if n <= 0:
            add("logs_silent", [f"{kind}: no {table} row in the last {days} days, so the export has stopped or is not "
                                f"reaching the workspace"])
        else:
            passed.append(f"{table}: {n} rows in {days} days")
    note = "" if entra_on else "; the Entra half is off (log_exports.entra_export: false)"
    if found:
        reason = next(r for r in _REASON_ORDER if r in found)
        lines = [ln for r in _REASON_ORDER for ln in found.get(r, [])]
        if unreadable:
            lines.append("also not read: " + "; ".join(unreadable))
        if entra_refused:
            lines.append(entra_refused)
        n = sum(len(v) for v in found.values())
        return Outcome("FAIL", reason, max(total - n, 0), total, new_findings=n, detail=("; ".join(lines) + note)[:900])
    if unreadable:
        return Outcome("ERROR", "azure_unreadable", detail=("; ".join([*unreadable, entra_refused] if entra_refused else unreadable)
                                                            + note)[:900])
    if entra_refused:
        # Everything else checked out; the Entra setting itself is not proven, so not a PASS (group V).
        return Outcome("NOT_RUN", "entra_settings_not_readable",
                       detail=(entra_refused + "; checked: " + "; ".join(passed))[:900])
    return Outcome("PASS", "ok", total, total, detail=("; ".join(passed) + note)[:900])


# --------------------------------------------------------------------------- EST-09 (3.4.0)


def _manifest_components(text: str) -> list[tuple[str, str]]:
    """(id, scope) per component of a stack-manifest.yml text. Raises ValueError when unreadable."""
    import yaml

    try:
        from .weaken import strict_load     # SEC11-1: a key written twice is refused, never the last copy
        data = strict_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(f"not YAML ({str(exc)[:80]})") from None
    comps = (data or {}).get("components") if isinstance(data, dict) else None
    if not isinstance(comps, list):
        raise ValueError("no components list")
    out = []
    for c in comps:
        if isinstance(c, dict) and c.get("id"):
            out.append((str(c["id"]), str(c.get("scope") or "repo")))
    return out


def manifest_coverage(own_manifest_text: str, repos: list[str], gh_get, manifest_path: str = ".harness/stack-manifest.yml") -> Outcome:
    """EST-09: every scope: estate component a listed product repo names is in the harness repo's
    manifest with scope: estate, so the estate watch covers it. A product repo's watch skips its
    estate components (3.4.0), so one the harness repo lacks would be watched by nobody.

    gh_get(path) -> (HTTP status, JSON body); the contents API, base64."""
    import base64

    if not repos:
        return Outcome("ERROR", "repos_not_listed",
                       detail="estate.yml repos is empty in the harness repo: list every product repo (owner/name) so "
                              "the estate jobs know the estate")
    try:
        own = _manifest_components(own_manifest_text)
    except ValueError as exc:
        return Outcome("ERROR", "manifest_unreadable", detail=f"the harness repo's stack manifest: {exc}")
    watched = {cid.lower() for cid, scope in own if scope == "estate"}
    own_repo_scope = {cid.lower() for cid, scope in own if scope != "estate"}
    gaps, unreadable, total = [], [], 0
    read = 0   # manifests read: a PASS counts them, so an estate with no estate component is not 0 of 0
    for repo in repos:
        code, body = gh_get(f"/repos/{repo}/contents/{manifest_path}")
        if code == 404:
            unreadable.append(f"{repo}: no {manifest_path} (its own nightly reports it)")
            continue
        if code != 200 or not isinstance(body, dict) or body.get("encoding") != "base64":
            unreadable.append(f"{repo}: {manifest_path} not readable (HTTP {code}; ESTATE_GITHUB_TOKEN needs Contents: read)")
            continue
        try:
            comps = _manifest_components(base64.b64decode(str(body.get("content") or "")).decode("utf-8", "replace"))
        except (ValueError, TypeError) as exc:
            unreadable.append(f"{repo}: {manifest_path}: {exc}")
            continue
        read += 1
        for cid, scope in comps:
            if scope != "estate":
                continue
            total += 1
            if cid.lower() not in watched:
                why = "listed as scope: repo there" if cid.lower() in own_repo_scope else "missing there"
                gaps.append(f"{repo} lists estate component {cid}, but the harness repo's manifest does not watch it ({why})")
    if gaps:
        detail = "; ".join(gaps[:10]) + (f" (+{len(gaps) - 10} more)" if len(gaps) > 10 else "")
        if unreadable:
            detail += "; also not read: " + "; ".join(unreadable[:5])
        return Outcome("FAIL", "estate_component_unwatched", read + total - len(gaps), read + total, new_findings=len(gaps),
                       detail=detail + ". Add it to the harness repo's .harness/stack-manifest.yml with scope: estate")
    if unreadable:
        return Outcome("ERROR", "manifest_unreadable", detail="; ".join(unreadable[:10]))
    return Outcome("PASS", "ok", read + total, read + total,
                   detail=f"{total} estate component(s) in {len(repos)} product repo(s), all watched by the estate watch")


# --------------------------------------------------------------------------- HX-RELEASE (3.4.0)

def _vtuple(v: str):
    """A release tag (vX.Y.Z or, 4.0.0, vX.Y.Z-beta.N) in release order (a beta before its final);
    None for any other tag."""
    from .versions import parse_harness_version
    v = str(v or "")
    return parse_harness_version(v) if v.startswith("v") else None


def release_tags(tags: list[str], verify_tag, cfg: dict) -> Outcome:
    """HX-RELEASE: every vX.Y.Z and vX.Y.Z-beta.N tag at or after min_version (estate.yml hx_release; tags made before
    the attested release flow cannot pass and are not checked) is a reviewed main commit and an
    attested image. verify_tag(tag) -> list of releasecheck Rows (check, outcome, detail)."""
    floor = _vtuple("v" + str((cfg or {}).get("min_version") or "3.4.0").removeprefix("v"))
    if floor is None:
        return Outcome("ERROR", "configuration_error", detail="hx_release.min_version is not X.Y.Z")
    picked = sorted((t for t in tags if _vtuple(t) and _vtuple(t) >= floor), key=_vtuple)
    skipped = sum(1 for t in tags if _vtuple(t) and _vtuple(t) < floor)
    if not picked:
        return Outcome("PASS", "ok", 1, 1, detail=f"no release tag at or after v{floor} yet"
                                                  + (f" ({skipped} older tag(s) not checked)" if skipped else ""))
    bad, errors = [], []
    for tag in picked:
        try:
            rows = verify_tag(tag)
        except Exception as exc:  # noqa: BLE001 - a tag that cannot be checked is ERROR, never PASS
            errors.append(f"{tag}: {type(exc).__name__}: {exc}"[:200])
            continue
        failed = [r for r in rows if r.outcome == "FAIL"]
        unknown = [r for r in rows if r.outcome in ("ERROR",) or (r.outcome == "NOT_CONFIGURED" and r.check != "attested")]
        if failed:
            bad.append(f"{tag}: " + "; ".join(f"{r.check} {r.detail}" for r in failed)[:300])
        elif unknown or not rows:
            errors.append(f"{tag}: " + ("; ".join(f"{r.check} {r.detail}" for r in unknown) or "no rows")[:300])
    old = f"; {skipped} tag(s) before the floor not checked" if skipped else ""
    if bad:
        return Outcome("FAIL", "release_not_genuine", len(picked) - len(bad), len(picked), new_findings=len(bad),
                       detail=("; ".join(bad) + ("; also not checked: " + "; ".join(errors) if errors else "") + old)[:900])
    if errors:
        return Outcome("ERROR", "release_unverifiable", detail=("; ".join(errors) + old)[:900])
    return Outcome("PASS", "ok", len(picked), len(picked), detail=f"{len(picked)} release tag(s) verified{old}")


def now_utc() -> datetime:
    return datetime.now(timezone.utc)
