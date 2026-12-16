"""Nightly estate checks that stay in GitHub Actions.

EST-01 KEV full sweep, EST-02 .NET currency (dotnet_currency.py), EST-04 FortiGate diff
(optional), EST-05 deployed runtime and package hash (optional), EST-06 dependency rescan
(scanners.parse_dotnet_log), EST-07 GitHub alerts summary, AW-HEARTBEAT, and GH-BASELINE
(the vendored repo-baseline tool writes its own result file).

Every external call goes through an injected function, so the logic is unit tested offline.
"""
from __future__ import annotations

import json
import re
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from . import paths
from .scanners import Outcome

# AW-HEARTBEAT limit in the harness repo itself, whose own watch runs once a day (3.2.0).
CENTRAL_WATCH_MAX_HOURS = 30.0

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


def kev_sweep(kev_json: dict, manifest_path: Path, aw_state: dict | None, now: datetime, cfg: dict) -> Outcome:
    """FAIL: a high-confidence manifest match in KEV that the advisory watch never alerted (not in
    its state's "seen"; a match a baseline run absorbed is kev_match_absorbed_by_baseline).
    ERROR: format changed, too few entries, catalogue too old, or no (or an older schema of the)
    advisory-watch state."""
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

    try:
        comps = load_manifest(manifest_path)
    except ConfigError as exc:
        return Outcome("ERROR", "manifest_unreadable", detail=str(exc)[:300])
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
                       detail="the nightly compares with the advisory watch's state; restore it from the cache")
    if aw_state.get("schema_version") != STATE_SCHEMA_VERSION:
        # Before schema 2 "seen" also held matches a baseline absorbed without an alert (3.3.0 review I5).
        return Outcome("ERROR", "advisory_watch_state_missing",
                       detail=f"the advisory watch's state has schema {aw_state.get('schema_version')!r}, not "
                              f"{STATE_SCHEMA_VERSION}; the next advisory watch run re-seeds it")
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
                       detail="no component of the stack manifest has a kev_canary, so a manifest that matches nothing in KEV "
                              "cannot be told apart from a clean one. Copy kev_canary and match.kev_product_patterns from "
                              "harness/templates/settings/stack-manifest.yml for each component")
    matched_cves = {(a, c) for a, c in pairs}
    canary_missing = sorted(f"{cv} {c.id}" for c in comps for cv in c.kev_canary if (cv, c.id) not in matched_cves)
    if canary_missing:
        return Outcome("ERROR", "kev_canary_not_matched",
                       detail="KEV canary entries the manifest must match did not match (spelling or manifest changed): "
                              + "; ".join(canary_missing[:10]))
    if not pairs:
        return Outcome("ERROR", "kev_no_matches",
                       detail="no KEV entry matches any manifest component, so nothing could be compared; a mis-spelt "
                              "manifest looks the same. Add kev_canary (a historic KEV CVE) to a component")
    missed, by_baseline = set(), set()
    for adv_id, cid in pairs:
        key = f"advisory-watch:cisa_kev:{adv_id}:{cid}"
        if key in seen:
            continue
        (by_baseline if key in absorbed else missed).add(f"{adv_id} {cid}")
    total = len(pairs)
    if missed or by_baseline:
        bad = sorted(by_baseline) + sorted(missed)
        reason = "kev_match_absorbed_by_baseline" if by_baseline else "kev_match_not_recorded_by_watch"
        detail = "; ".join(bad[:10]) + (f" (+{len(bad) - 10} more)" if len(bad) > 10 else "")
        if by_baseline:
            detail = (f"{len(by_baseline)} KEV match(es) absorbed by a baseline run without an alert"
                      + (f", {len(missed)} never recorded" if missed else "") + f": {detail}")
        return Outcome("FAIL", reason, total - len(bad), total, new_findings=len(bad), detail=detail)
    return Outcome("PASS", "ok", total, total, detail=f"{total} KEV matches, all alerted by the watch")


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
        who = f"the parent package {parent}" if parent else "the parent package that pins it (yarn why / npm ls)"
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


def dependabot_alert_rows(alerts: list[dict], now: datetime, days: dict, kev_due: dict | None,
                          failed: dict[int, dict] | None, suppressed: set[str]) -> list[dict]:
    """One structured row per open Dependabot alert: ids, package, severity, KEV, first detection,
    due date, overdue, Dependabot's update error. Built from structured fields only (no advisory text)."""
    rows = []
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
            "suppressed": ghsa in suppressed, "url": a.get("html_url") or None,
        })
        f = (failed or {}).get(int(num)) if isinstance(num, int) else None
        rows[-1].update(update_error=(f or {}).get("error_type"), update_parent=(f or {}).get("parent"),
                        pr_number=(f or {}).get("pr_number"))
        rows[-1]["fix"] = fix_hint(rows[-1]) if rows[-1]["update_error"] else None
    return rows


def github_alerts(gh_get, repo: str, tiers: dict, now: datetime, cfg: dict, suppressed: set[str],
                  gh_graphql=None, kev_json=None, report: dict | None = None, gh_pages=None,
                  kev_min_entries: int = 1000) -> Outcome:
    """gh_get(path) -> (status_code, parsed JSON). Open Dependabot alerts, plus code and secret
    scanning alerts when those tiers are on.

    Dependabot alerts have a due date by class (deadlines()): FAIL when one is past it. Open
    critical, high and KEV alerts that are not yet due are listed in the detail at once ("not yet
    due"), so a person sees them the first night without the check blocking. A failed Dependabot
    security update (GraphQL dependabotUpdate.error with no pull request) FAILs too: nothing will
    fix that alert on its own. gh_graphql(query, variables) -> (status, JSON); kev_json: the CISA
    catalogue, to class alerts whose CVE is in KEV. A missing GraphQL answer only adds a note. A KEV
    catalogue that could not be read, or has fewer than kev_min_entries entries, is ERROR
    kev_join_unavailable while any Dependabot alert is open (an alert in KEV would get a severity
    deadline instead of 2 days; 3.3.0 review M32), never a quiet pass.
    report: filled with the per-alert rows and the summary (the JSON findings file)."""
    problems, infra, notes, checked, no_analysis = [], [], [], 0, False
    try:
        days, cfg_notes = deadlines(cfg)
    except DeadlineError as exc:  # a bad deadline is a configuration error, never a pass
        return Outcome("ERROR", "configuration_error", detail=str(exc)[:300])
    notes += cfg_notes
    vulns = (kev_json or {}).get("vulnerabilities") if isinstance(kev_json, dict) else None
    kev_ok = isinstance(vulns, list) and len(vulns) >= int(kev_min_entries)
    kev_due = kev_due_dates(kev_json) if kev_ok else None
    if kev_due is None:
        notes.append("KEV join unavailable this run (catalogue unreadable or too small; alerts classed by severity only)")
    rows: list[dict] = []
    failed_rows: list[dict] = []
    summary: dict = {}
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
        rows = dependabot_alert_rows(body, now, days, kev_due, failed, suppressed)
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
        summary = {"open": len(live), "suppressed": len(rows) - len(live), "by_class": counts,
                   "overdue": sum(1 for r in live if r["overdue"]),
                   "failed_updates": sum(1 for r in live if r["update_error"]),
                   "not_yet_due_critical_high": len(waiting), "nearest_due": min(dated) if dated else None,
                   "deadline_days": days, "kev_joined": kev_due is not None, "update_errors_read": failed is not None}
        if waiting:
            notes.insert(0, "not yet due: " + "; ".join(f"#{r['number']} {r['class']} {r['package']} {r['ghsa']} due {r['due']}"
                                                         for r in waiting[:5]) + (f" (+{len(waiting) - 5} more)" if len(waiting) > 5 else ""))
    if tiers.get("code_security"):
        checked += 1
        code, body = gh_get(f"/repos/{repo}/code-scanning/alerts?state=open&per_page=100")
        if code == 404:
            # GitHub answers 404 ("no analysis found") until CodeQL has analysed the default branch once.
            no_analysis = True
            infra.append(NO_CODEQL_ANALYSIS)
        elif code != 200 or not isinstance(body, list):
            infra.append(f"code scanning alerts: HTTP {code}")
        else:
            for a in body:
                sev = norm_severity((a.get("rule") or {}).get("security_severity_level"))
                if sev in ("high", "critical") and (now - _parse_ts(a["created_at"])).days > days[sev]:
                    problems.append(f"code scanning #{a.get('number')} {sev} {(a.get('rule') or {}).get('id')}")
    if tiers.get("secret_protection"):
        checked += 1
        code, body = gh_get(f"/repos/{repo}/secret-scanning/alerts?state=open&per_page=100")
        if code != 200 or not isinstance(body, list):
            infra.append(f"secret scanning alerts: HTTP {code}")
        else:
            for a in body:
                problems.append(f"secret scanning #{a.get('number')} {a.get('secret_type_display_name', a.get('secret_type'))}"
                                + (" (push protection bypassed)" if a.get("push_protection_bypassed") else ""))
    if report is not None:
        report.update({"generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "repository": repo, "summary": summary,
                       "dependabot_alerts": rows, "notes": notes})
    head = ""
    if summary:
        c = summary["by_class"]
        head = (f"{summary['open']} open Dependabot alerts (KEV {c['kev']}, critical {c['critical']}, high {c['high']}, "
                f"medium {c['medium']}, low {c['low']}); overdue {summary['overdue']}; failed updates {summary['failed_updates']}; "
                f"nearest due {summary['nearest_due'] or '-'}")
    tail = "; ".join(notes)
    if problems:
        reasons = []
        if any(not p.startswith("Dependabot could not fix") for p in problems):
            reasons.append("open_security_alerts")
        if any(p.startswith("Dependabot could not fix") for p in problems):
            reasons.append("security_update_failed")
        # The summary first: the result file keeps 400 characters of the detail.
        detail = (f"{head}. " if head else "") + "; ".join(problems[:8]) + (f". {tail}" if tail else "") \
            + (f" (also ERROR: {'; '.join(infra)})" if infra else "")
        return Outcome("FAIL", "+".join(reasons), checked - 1, checked, new_findings=len(problems), detail=detail,
                       findings=[{"file": None, "line": None, "message": p} for p in problems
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
    return Outcome("PASS", "ok", checked, checked, detail=". ".join(x for x in (head, tail) if x))


NO_CODEQL_ANALYSIS = ("code scanning alerts: no CodeQL analysis on the default branch yet (HTTP 404). It clears by "
                      "itself after the codeql workflow has run once on the default branch (the first push or merge "
                      "there, or run it by hand); until then code scanning alerts cannot be read")


# --------------------------------------------------------------------------- AW-HEARTBEAT


def watch_heartbeat(gh_get, repo: str, now: datetime, cfg: dict) -> Outcome:
    wf = cfg.get("workflow_file", "advisory-watch.yml")
    limit = float(cfg.get("max_hours_since_success", 10))
    if paths.is_central():
        # The harness repo runs its own watch once a day (3.2.0); product repos every 4 hours.
        limit = max(limit, CENTRAL_WATCH_MAX_HOURS)
    code, body = gh_get(f"/repos/{repo}/actions/workflows/{wf}/runs?status=success&per_page=1")
    if code == 404:
        return Outcome("FAIL", "watch_workflow_missing", 0, 1, new_findings=1, detail=f"{wf} not found")
    if code != 200 or not isinstance(body, dict):
        return Outcome("ERROR", "github_api_error", detail=f"HTTP {code}")
    runs = body.get("workflow_runs") or []
    if not runs:
        return Outcome("FAIL", "watch_never_succeeded", 0, 1, new_findings=1, detail=f"no successful {wf} run")
    last = _parse_ts(runs[0].get("updated_at") or runs[0]["created_at"])
    hours = (now - last).total_seconds() / 3600
    if hours > limit:
        return Outcome("FAIL", "watch_missed_runs", 0, 1, new_findings=1,
                       detail=f"last successful run {last:%Y-%m-%d %H:%M}Z, {hours:.1f} h ago (limit {limit:g} h)")
    return Outcome("PASS", "ok", 1, 1, detail=f"last successful run {hours:.1f} h ago")


# --------------------------------------------------------------------------- EST-05 (optional)


def deployed_runtime(cfg: dict, az, gh_get, repo: str, creds_present: bool) -> Outcome:
    """az(args) -> parsed JSON (raises on failure). Compares each app's runtime setting with the
    expected one and its package-hash tag with the hash in the newest GitHub deployment record."""
    if not cfg.get("enabled"):
        return not_configured("deployed_runtime.enabled is false in .harness/estate.yml (harness/config/estate.yml in the harness repo)")
    apps = cfg.get("apps") or []
    if not creds_present:
        return Outcome("ERROR", "credentials_missing", detail="enabled, but no Azure login (AZURE_CLIENT_ID/TENANT/SUBSCRIPTION vars)")
    if not apps:
        return Outcome("ERROR", "no_apps_configured", detail="enabled with an empty apps list")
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
            problems.append(f"{name}: runtime {runtime or '?'} is not {exp}")
        total += 1
        tag = ((res.get("tags") or {}).get(cfg.get("hash_tag", "harness-package-sha256")) or "").lower()
        code, deps = gh_get(f"/repos/{repo}/deployments?environment={app.get('environment', 'prod')}&per_page=1")
        if code != 200 or not isinstance(deps, list):
            return Outcome("ERROR", "github_api_error", detail=f"deployments: HTTP {code}")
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
            problems.append(f"{name}: no {cfg.get('hash_tag')} tag")
        elif not recorded:
            problems.append(f"{name}: no GitHub deployment record with package_sha256")
        elif tag != recorded:
            problems.append(f"{name}: deployed hash {tag[:12]} does not match the recorded {recorded[:12]}")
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
        return not_configured("fortigate_diff.enabled is false in .harness/estate.yml (harness/config/estate.yml in the harness repo)")
    if not creds_present or not cfg.get("storage_account"):
        return Outcome("ERROR", "credentials_missing", detail="enabled, but no Azure login or storage_account")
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
    if changes:
        return Outcome("FAIL", "unapproved_config_change", total - len(changes), total, new_findings=len(changes),
                       detail="; ".join(changes))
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


def approved_change_keys(dir_: Path, today: date) -> set[str]:
    """Approved-change records: YAML files with `section` and `expires`. Expired ones do not count."""
    import yaml

    keys = set()
    if not dir_.exists():
        return keys
    for p in sorted(dir_.glob("*.y*ml")):
        try:
            d = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
            if date.fromisoformat(str(d["expires"])) >= today:
                keys.add(str(d["section"]))
        except (OSError, KeyError, ValueError, yaml.YAMLError):
            continue
    return keys


def now_utc() -> datetime:
    return datetime.now(timezone.utc)
