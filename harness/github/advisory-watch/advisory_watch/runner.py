"""One advisory-watch run: fetch every feed, match, dedup, route, persist state.

A baseline run (--baseline, a lost or unreadable state with --baseline-if-missing, or a feed's
first good run) holds back the flood but never the knowledge (3.3.0 review I5):

- a KEV match or a match that pages is never absorbed: it alerts as on any run;
- every other new match is absorbed into the state's seen_baseline (never "seen", which holds
  alerted matches only, so EST-01 does not count it as recorded) and named in one Teams post;
- the run is never a pass. A lost or unreadable state (state_reset) and a manual baseline
  (baseline_run) are ERROR, with one Teams post naming what was absorbed. A new feed's first good run
  (baseline_absorbed) is BASELINE (3.3.0, review A1): quiet, the absorbed list goes to the run
  archive and the dashboard, not to Teams. Any new alert (FAIL) or ERROR of the same run wins over
  BASELINE.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import payload as P
from .feeds import REGISTRY as FEEDS
from .feeds.base import FetchContext
from .manifest import ConfigError
from .matching import match_all
from .models import Component, Match, severity_rank
from .rules import Rules, notify_rule, should_page
from .tracking import ITEMS_SCHEMA, load_tracked, save_tracked
from .sinks import Sink, SinkError
from .sinks.base import SinkDeferred
from .state import State, StateUnavailable, utcnow_iso

EXIT_OK, EXIT_FAIL, EXIT_ERROR, EXIT_CONFIG = 0, 1, 2, 3
# An alerted match is re-sent when its level rises. "info": a vendor-managed component's advisory
# with no customer action (3.3.1, K2), re-sent as a finding if the vendor later asks for action.
LEVEL_RANK = {"info": -1, "low": 0, "high": 1, "page": 2}
CVE_INDEX_MAX = 5000                            # CVEs remembered per component for the KEV join
NAMED_MAX, NAMED_CHARS = 25, 1200   # absorbed matches named in the Teams post; the summary JSON lists all


@dataclass
class RunOptions:
    check_id: str = "repo-watch"   # 4.0.0: was advisory-watch
    baseline: bool = False
    baseline_if_missing: bool = False
    feeds: dict = field(default_factory=dict)  # feed_id -> {enabled, options...}
    only_feeds: list[str] | None = None
    result_file: Path | None = None
    # I13: (advisory_id, component_id) -> decision, from advisory-decisions.yml (tracking.load_decisions)
    decisions: dict = field(default_factory=dict)
    open_items_file: Path | None = None   # where the tracked items go for the notify step
    # 3.3.1 (W2): the tracked items live in their own file, saved after every run, so an item's due
    # never moves when the dedup state is not saved (a delivery failed). Default: tracked.json next
    # to the state file; the workflow keeps it in its own cache entry.
    tracked_file: Path | None = None
    # 3.4.0: which manifest components this run watches (cli --scope). "repo": scope: repo only (each
    # repo's repo-watch.yml); "estate": scope: estate only (the harness repo's estate-watch.yml,
    # once for the estate); "all": every component (local runs). An out-of-scope component is never
    # matched, KEV included, and its tracked items are resolved once and dropped.
    scope: str = "all"


def _log(msg: str) -> None:
    print(f"advisory-watch: {msg}", file=sys.stderr)


def write_result_file(path: Path | None, **kv) -> None:
    """Result-file contract (harness/lib/harnesslib/result.py). ERROR is written before any work."""
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"{k.upper()}={v}" for k, v in kv.items()]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def is_informational(m: Match) -> bool:
    """A vendor-managed component (managed_by: vendor) and an advisory that is not in KEV and does
    not say customer action is required: the vendor fixes it, the team has nothing to patch. It is
    listed (severity info, summary route), never tracked, never a finding (3.3.1, K2)."""
    return m.component.managed_by == "vendor" and not m.advisory.kev and m.advisory.customer_action is not True


def _match_payload(m: Match, check_id: str, page: bool, rule: str | None, run_url: str | None,
                   notify: dict | None = None, informational: bool = False) -> dict:
    adv, comp = m.advisory, m.component
    summary = adv.summary.strip()
    extra = f"Match: {m.basis}; confidence {m.confidence}. Owner: {comp.owner}."
    if informational:
        said = "the vendor says no customer action is required" if adv.customer_action is False \
            else "the advisory does not say customer action is required"
        summary = (f"Informational: {comp.id} is run and patched by the vendor (managed_by: vendor) and {said}. "
                   f"Vendor severity {m.severity}. Not tracked, no due date. " + summary)
    if adv.kev:
        extra += " Listed in CISA KEV (exploited in the wild)."
    elif adv.exploited:
        extra += " Vendor reports exploitation."
    if page:
        extra += f" Pages under rule '{rule}'."
    elif notify and notify.get("escalate_if_open_hours"):
        extra += (f" Escalates (with Azure) if still open after {notify['escalate_if_open_hours']} h (rule '{notify.get('name', 'unnamed rule')}'):"
                  " record a decision (affected or not_affected) in advisory-decisions.yml to close it.")
    if adv.severity is None:
        extra += " The feed gives no severity; medium assumed."
    return P.make(
        check_id=check_id,
        source=adv.feed,
        severity="info" if informational else m.severity,
        status="FAIL",
        confidence=m.confidence,
        title=f"{comp.id}: {adv.title}"[:250],
        summary=f"{summary} {extra}".strip()[:1500],
        component_id=comp.id,
        advisory_id=adv.advisory_id,
        url=adv.url or None,
        run_url=run_url,
        dedup_key=f"{check_id}:{adv.feed}:{adv.advisory_id}:{comp.id}",
        page=page,
        timestamp=utcnow_iso(),
    )


def _status_payload(check_id, feed_id, status, severity, title, summary, run_url, dedup_suffix="status") -> dict:
    """dedup_suffix "status": a per-feed status record (a result row in notify). "notice:<kind>": a
    one-off notice (error streak, state reset, baseline) that goes to Teams but never opens an
    alert, since nothing could resolve it (3.3.0 final review R3-13)."""
    return P.make(
        check_id=check_id,
        source=feed_id,
        severity=severity,
        status=status,
        confidence="high",
        title=title,
        summary=summary,
        component_id=None,
        advisory_id=None,
        url=None,
        run_url=run_url,
        dedup_key=f"{check_id}:{feed_id}:{dedup_suffix}:{os.environ.get('GITHUB_RUN_ID') or utcnow_iso()}",
        page=False,
        timestamp=utcnow_iso(),
    )


def _escalation_span(t: dict) -> timedelta:
    """escalate_if_open_hours of a tracked item, from its own first_seen and due (24 hours if unreadable)."""
    try:
        span = datetime.fromisoformat(t["due"].replace("Z", "+00:00")) - datetime.fromisoformat(t["first_seen"].replace("Z", "+00:00"))
    except (KeyError, TypeError, ValueError):
        span = timedelta(0)
    return span if span > timedelta(0) else timedelta(hours=24)


ESTATE_WATCH = "the harness repo's estate watch (estate-watch.yml)"
REPO_WATCH = "each repo's own advisory watch (--scope repo)"


def in_scope(comp: Component, scope: str) -> bool:
    return scope == "all" or comp.scope == scope


def _retire_reason(t: dict, comp: Component | None, scope: str) -> str | None:
    """Why a tracked item is no longer this watch's to track (3.3.1 K2, 3.4.0 scope), or None.
    An out-of-scope component's item is retired even when KEV: the other watch alerts it once."""
    if comp is None:
        return f"component {t.get('component_id')} is no longer in the stack manifest"
    if not in_scope(comp, scope):
        if comp.scope == "estate":
            return f"{comp.id} is an estate component, tracked once for the estate by {ESTATE_WATCH}"
        return f"{comp.id} is a repo component, tracked by {REPO_WATCH}"
    if t.get("kev"):
        return None
    # Only a vendor "No" retires an item (4.0.0-beta.5, SI-off D3). An unknown answer (an item from
    # before 3.3.1 that no run has read since, because MSRC could not be read or the document left the
    # lookback, or an advisory with no Customer Action Required note) keeps it open: see
    # _unknown_action_note.
    if comp.managed_by == "vendor" and t.get("customer_action") is False:
        return f"{comp.id} is run and patched by the vendor (managed_by: vendor) and the advisory asks no customer action"
    return None


def _unknown_action_note(t: dict, comp: Component | None, feeds: dict) -> str:
    """Why a vendor-managed item is still open: its customer action is not known (SI-off D3)."""
    if comp is None or comp.managed_by != "vendor" or t.get("kev") or isinstance(t.get("customer_action"), bool):
        return ""
    feed = t.get("feed") or "the vendor"
    if (feeds.get(feed) or {}).get("status") == "ERROR":
        why = f"the {feed} feed could not be read in this run (ERROR), so"
    elif "customer_action" in t:
        why = "the advisory does not say whether customer action is required, so"
    else:
        why = "no run has read the advisory's Customer Action Required answer yet, so"
    return (f" {comp.id} is vendor-managed, but {why} the item stays open rather than being closed as "
            "\"no customer action\"; it closes when the vendor says No, or with a decision in advisory-decisions.yml.")


def _scope_note(scope: str, skipped: list[str]) -> None:
    """One line naming the components this scope leaves to the other watch: stderr and, in a workflow
    run, the job summary (plan 8.3: nothing has to be edited in a product repo's manifest)."""
    other = ESTATE_WATCH if scope == "repo" else REPO_WATCH
    kind = "estate" if scope == "repo" else "repo"
    line = (f"Advisory watch --scope {scope}: {len(skipped)} {kind} component(s) not watched here "
            f"({', '.join(skipped)}); {other} tracks them.")
    _log(line)
    path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if path:
        try:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError as exc:
            _log(f"job summary not written: {exc}")


def _deliver(sinks: list[Sink], p: dict, route: str) -> str:
    """"ok" when every sink on this route accepted the payload, "deferred" when a
    sink only hit its per-run cap, "failed" when a sink could not deliver."""
    result = "ok"
    for s in sinks:
        if not s.accepts(route):
            continue
        try:
            s.emit(p, route)
        except SinkDeferred as exc:
            _log(f"sink {s.name} deferred {p['dedup_key']}: {exc}")
            if result == "ok":
                result = "deferred"
        except SinkError as exc:
            _log(f"sink {s.name} failed for {p['dedup_key']}: {exc}")
            result = "failed"
    return result


def run(
    components: list[Component],
    rules: Rules,
    state_path: Path,
    sinks: list[Sink],
    http,
    opts: RunOptions,
    now: datetime | None = None,
) -> tuple[int, dict]:
    write_result_file(opts.result_file, check_id=opts.check_id, status="ERROR", reason="check_started", passed=0, total=0, new_findings=0)
    now = now or datetime.now(timezone.utc)
    # 3.4.0: the full manifest stays for retiring tracked items; only in-scope components are matched.
    all_components = components
    components = [c for c in all_components if in_scope(c, opts.scope)]
    out_of_scope = [c.id for c in all_components if not in_scope(c, opts.scope)]
    if out_of_scope:
        _scope_note(opts.scope, out_of_scope)
    run_url = P.run_url_from_env()
    check = opts.check_id

    # State
    state_reset_reason = None
    try:
        state = State.load(state_path)
    except StateUnavailable as exc:
        if state_path.exists():
            backup = state_path.with_name(state_path.name + f".corrupt-{now.strftime('%Y%m%dT%H%M%SZ')}")
            state_path.rename(backup)
            _log(f"{exc}; moved aside to {backup.name}")
        state = State.empty(state_path)
        if not opts.baseline and opts.baseline_if_missing:
            state_reset_reason = str(exc)
    auto_baseline_all = state_reset_reason is not None

    alerts: list[tuple[dict, str, str]] = []  # (payload, route, feed_id)
    statuses: list[dict] = []
    summary: dict = {"check_id": check, "baseline": opts.baseline or auto_baseline_all, "feeds": {}, "alerts": 0, "pages": 0,
                     "scope": opts.scope, "out_of_scope": out_of_scope}
    any_error = False

    absorbed: list[str] = []   # "<feed> <advisory> <component>" absorbed by a baseline, no alert
    informational: list[str] = []   # "<feed> <advisory> <component>" listed as informational (K2)
    alert_meta: dict[int, tuple[str, str]] = {}   # id(payload) -> (seen key, level)
    cve_index = state.data.setdefault("cve_index", {})   # component id -> {CVE: "<feed> <advisory>"}
    kev_run = None   # (advisories, baseline) from this run's cisa_kev fetch, for the CVE join
    # I13: seen key -> open item that must escalate. Its own file (W2), never the dedup state: that is
    # saved only when everything was delivered, and a restored older state used to restart the clock.
    tracked_path = opts.tracked_file or state_path.with_name("tracked.json")
    tracked, tracked_note = load_tracked(tracked_path)
    if tracked_note:
        _log(tracked_note)
    state.data.pop("tracked", None)   # 3.3.0 kept it in the state file
    # managed_by, scope and this run's --scope are in the hash (3.3.1 K4; 3.4.0 replaced the estate owner
    # flag with --scope): a change in what this watch tracks reads the long history once, like a new component.
    manifest_hash = hashlib.sha256(json.dumps(
        {"run_scope": opts.scope, "components": [
            {"id": c.id, "version": c.version, "vendors": c.vendors, "products": c.products, "patterns": c.product_patterns,
             "kev": c.kev_product_patterns, "cpe": c.cpe, "packages": c.packages, "repos": c.github_repos,
             "channel": c.dotnet_channel, "keywords": c.keywords, "managed_by": c.managed_by, "scope": c.scope}
            for c in components]},
        sort_keys=True, default=str).encode("utf-8")).hexdigest()[:16]

    def consider(feed_id: str, m: Match, feed_baseline: bool) -> str | None:
        """One match: "new" (alert queued), "seeded" (absorbed by a baseline) or None (nothing to do).
        A match alerted before is sent again only when its level rose (low -> high -> page: 3.3.0
        review I10); KEV and paging matches are never absorbed (I5)."""
        key = f"{check}:{feed_id}:{m.advisory.advisory_id}:{m.component.id}"
        page, rule = should_page(m, rules)
        info = not page and is_informational(m)
        level = "page" if page else "info" if info else ("high" if m.confidence == "high" else "low")
        levels = state.feed(feed_id).setdefault("levels", {})
        prev = levels.get(key, "page")   # a key without a level is never re-sent
        nrule = None if page or info else notify_rule(m, rules)
        hours = int((nrule or {}).get("escalate_if_open_hours") or 0)
        if hours and (m.advisory.advisory_id, m.component.id) not in opts.decisions and key not in tracked:
            # Tracked from the first run that sees it, alerted before or not (I13). due is fixed here.
            due = (now + timedelta(hours=hours)).replace(microsecond=0)
            tracked[key] = {"check_id": check, "feed": feed_id, "advisory_id": m.advisory.advisory_id,
                            "component_id": m.component.id, "severity": m.severity, "title": m.advisory.title[:200],
                            "kev": bool(m.advisory.kev), "url": m.advisory.url or None, "rule": (nrule or {}).get("name", "unnamed rule"),
                            "customer_action": m.advisory.customer_action,
                            "first_seen": now.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
                            "due": due.isoformat().replace("+00:00", "Z")}
        if key in tracked and tracked[key].get("customer_action") is None:
            # Items from before 3.3.1 (K2) have no answer; one stored as None (not stated) takes the
            # vendor's answer once it gives one, so the item can close on a later "No" (SI-off D3).
            tracked[key]["customer_action"] = m.advisory.customer_action
        upgrade = False
        if state.is_seen(feed_id, key):
            if LEVEL_RANK[level] <= LEVEL_RANK[prev]:
                return None
            upgrade = True
        undecided = bool(hours) and (m.advisory.advisory_id, m.component.id) not in opts.decisions
        must_alert = bool(m.advisory.kev) or page or undecided   # an undecided escalating match is never absorbed
        if not upgrade and not must_alert and state.is_baseline_seen(feed_id, key):
            if feed_baseline or LEVEL_RANK[level] <= LEVEL_RANK[prev]:
                return None
            upgrade = True
        if feed_baseline and not must_alert and not upgrade:
            state.mark_baseline(feed_id, key)
            levels[key] = level
            absorbed.append(f"{feed_id} {m.advisory.advisory_id} {m.component.id}")
            return "seeded"
        p = _match_payload(m, check, page, rule, run_url, nrule, informational=info)
        if upgrade:
            p["dedup_key"] = f"{key}:{level}"   # a new key, so notify does not fold it into the open alert
            p["summary"] = (f"Now {level} (was {prev}). " + p["summary"])[:1500]
        alert_meta[id(p)] = (key, level)
        if info:
            # Listed (file sink, the run archive and HarnessResults_CL through notify, which routes
            # severity info to summary): no Teams post, no finding-opened alert, no due.
            informational.append(f"{feed_id} {m.advisory.advisory_id} {m.component.id}")
            alerts.append((p, "status", feed_id))
            return "info"
        alerts.append((p, "page" if page else "teams", feed_id))
        return "new"

    for feed_id, cfg in (opts.feeds.items() if components else ()):
        if opts.only_feeds and feed_id not in opts.only_feeds:
            continue
        if not cfg.get("enabled", False):
            # Listed, never silently left out: a feed that is off reads as not configured, with how
            # to turn it on (config.yml feeds.<id>.turn_on). Not counted in passed/total.
            turn_on = str(cfg.get("turn_on") or f"set feeds.{feed_id}.enabled: true in the advisory watch config.yml")
            summary["feeds"][feed_id] = {"status": "NOT_CONFIGURED", "turn_on": turn_on}
            _log(f"feed {feed_id}: not configured (off). To turn it on: {turn_on}")
            continue
        cls = FEEDS.get(feed_id)
        if cls is None:
            raise ConfigError(f"unknown feed {feed_id!r}; known: {sorted(FEEDS)}")
        adapter = cls()
        if (adapter.match_field and opts.scope == "estate"
                and not any(getattr(c, adapter.match_field, None) for c in components)):
            # 3.4.2: .NET runtime channels are scope: repo components, watched by each repo's
            # repo-watch. An estate run with no component carrying the field has nothing to match.
            why = (f"no scope: estate component has match.{adapter.match_field}; {REPO_WATCH} "
                   f"reads this feed for its own components")
            summary["feeds"][feed_id] = {"status": "NOT_CONFIGURED", "turn_on": why}
            _log(f"feed {feed_id}: not read in this estate run ({why})")
            continue
        fs = state.feed(feed_id)
        # A feed counts as unseeded until it has had one successful run. A feed
        # that was ERROR during a baseline must not flood on its first good run.
        is_new_feed = not fs.get("last_success")
        feed_baseline = opts.baseline or auto_baseline_all or (opts.baseline_if_missing and is_new_feed)

        if adapter.min_interval_minutes and fs.get("last_attempt"):
            last = datetime.fromisoformat(fs["last_attempt"].replace("Z", "+00:00"))
            if now - last < timedelta(minutes=adapter.min_interval_minutes):
                summary["feeds"][feed_id] = {"status": "SKIPPED_CADENCE", "next_after_minutes": adapter.min_interval_minutes}
                continue
        fs["last_attempt"] = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")

        cache = copy.deepcopy(fs.get("cache") or {})
        # A baseline run reads the long history too (3.3.0 final review F4-6): it stores the new
        # manifest hash, so skipping the read here would skip it for good. It still alerts every
        # must-alert match and absorbs the rest by name.
        full_history = bool(fs.get("manifest_hash")) and fs.get("manifest_hash") != manifest_hash
        ctx = FetchContext(http=http, components=components, cache=cache, baseline=feed_baseline, options=cfg.get("options") or {},
                           now=now, full_history=full_history)
        try:
            result = adapter.fetch(ctx)
        except Exception as exc:  # fail closed: any error is ERROR for this feed only
            any_error = True
            n = state.record_error(feed_id)
            reason = f"{type(exc).__name__}: {exc}"[:500]
            summary["feeds"][feed_id] = {"status": "ERROR", "reason": reason, "consecutive_errors": n}
            statuses.append(_status_payload(check, feed_id, "ERROR", "medium", f"{feed_id} feed could not be read", reason, run_url))
            if n == rules.error_escalate_after:
                alerts.append(
                    (
                        _status_payload(
                            check, feed_id, "ERROR", rules.error_escalation_severity,
                            f"{feed_id} feed has been ERROR for {n} runs in a row",
                            f"Latest reason: {reason}. New advisories from this feed are not being seen.",
                            run_url, f"notice:error-streak-{fs.get('last_success', 'never')}",
                        ),
                        "teams",
                        feed_id,
                    )
                )
            continue

        matches = match_all(result.advisories, components, rules.unknown_version_confidence)
        new = 0
        seeded = 0
        listed = 0
        for m in matches:
            got = consider(feed_id, m, feed_baseline)
            new += got == "new"
            seeded += got == "seeded"
            listed += got == "info"
            if m.confidence == "high" and not m.advisory.kev:
                idx = cve_index.setdefault(m.component.id, {})
                for cve in m.advisory.cves:
                    idx.setdefault(str(cve).upper(), f"{feed_id} {m.advisory.advisory_id}")
        if feed_id == "cisa_kev":
            kev_run = (result.advisories, feed_baseline, {(m.advisory.advisory_id, m.component.id) for m in matches})
        fs["cache"] = cache
        fs["manifest_hash"] = manifest_hash
        if feed_baseline:
            fs["baselined_at"] = utcnow_iso()
        status = "FAIL" if new else "PASS"
        state.record_success(feed_id, status)
        info = {
            "status": status,
            "items": result.items_fetched,
            "advisories": len(result.advisories),
            "matches": len(matches),
            "matches_high": sum(1 for m in matches if m.confidence == "high"),
            "new_alerts": new,
            "baseline_seeded": seeded,
            "informational": listed,
            "full_history": full_history,
            "notes": result.notes,
        }
        summary["feeds"][feed_id] = info
        worst = max((a[0]["severity"] for a in alerts if a[2] == feed_id), key=severity_rank, default="info")
        statuses.append(
            _status_payload(
                check, feed_id, status, worst if new else "info",
                f"{feed_id}: {new} new match(es)" if new else f"{feed_id}: no new matches",
                f"{result.items_fetched} items, {len(matches)} matches, {new} new, {seeded} seeded by baseline, "
                f"{listed} informational (vendor-managed). {'; '.join(result.notes)}",
                run_url,
            )
        )

    # KEV join on CVE (3.3.0 review I11): a KEV entry whose CVE already matched a component through
    # another feed (this run or an earlier one) is a KEV match for that component, whatever CISA's
    # product spelling. It alerts (and pages) like any KEV match.
    for cid in list(cve_index):
        idx = cve_index[cid]
        if len(idx) > CVE_INDEX_MAX:
            cve_index[cid] = dict(list(idx.items())[-CVE_INDEX_MAX:])
    if kev_run is not None:
        kev_advs, kev_baseline, direct = kev_run
        joined = 0
        by_id = {c.id: c for c in components}
        for adv in kev_advs:
            for cid, idx in cve_index.items():
                comp = by_id.get(cid)
                if comp is None or (adv.advisory_id, cid) in direct:
                    continue
                hit = next((c for c in adv.cves if str(c).upper() in idx), None)
                if hit:
                    m = Match(adv, comp, "high", f"CVE {hit} already matched through {idx[str(hit).upper()]}", "critical")
                    joined += consider("cisa_kev", m, kev_baseline) == "new"
        info = summary["feeds"].get("cisa_kev")
        if info is not None:
            info["cve_join_alerts"] = joined
            info["new_alerts"] = info.get("new_alerts", 0) + joined
            if joined and info.get("status") == "PASS":
                info["status"] = "FAIL"

    # A baseline run names what it absorbed, and a lost state also says what it could not compare.
    error_feeds = sorted(f for f, i in summary["feeds"].items() if i.get("status") == "ERROR")
    summary["baseline_absorbed"] = list(absorbed)
    if components and (state_reset_reason or absorbed or opts.baseline):   # empty scope: nothing was compared
        shown: list[str] = []
        for item in absorbed[:NAMED_MAX]:
            if sum(len(x) + 2 for x in shown) + len(item) > NAMED_CHARS:
                break
            shown.append(item[:200])
        named = "; ".join(shown) + (f" (+{len(absorbed) - len(shown)} more)" if len(absorbed) > len(shown) else "")
        what = (f"{len(absorbed)} match(es) absorbed without an alert (not KEV, not paging): {named}." if absorbed
                else "No match was absorbed.")
        kev_note = " KEV and paging matches were alerted as usual."
        if state_reset_reason:
            title = "Advisory watch state was missing and has been re-seeded"
            lead = (f"{state_reset_reason}. Nothing could be compared with earlier runs, so advisories published "
                    "since the state was lost may already be in the list below.")
            if error_feeds:
                lead += f" Not compared at all (feed could not be read): {', '.join(error_feeds)}."
        elif opts.baseline:
            title = "Advisory watch baseline run (manual)"
            lead = "A baseline run was started by hand."
        else:
            title = "Advisory watch baseline for a new feed"
            lead = "A feed had its first good run."
        # First in the list, so the stable sort below keeps it ahead of equal-severity alerts: a
        # per-run post cap must never cut the one post that names what was absorbed.
        quiet = not state_reset_reason and not opts.baseline   # a new feed's first run: BASELINE
        alerts.insert(
            0,
            (
                _status_payload(
                    check, "state", "BASELINE" if quiet else "ERROR", "info" if quiet else rules.error_escalation_severity, title,
                    f"{lead} {what}{kev_note} Review the absorbed matches (run archive: {check}-summary.json, "
                    "baseline_absorbed).",
                    run_url, "notice:state-reset" if state_reset_reason else "notice:baseline",
                ),
                "status" if quiet else "teams",
                "state",
            )
        )

    # Deliver: pages first, then by severity.
    alerts.sort(key=lambda a: (not a[0]["page"], -severity_rank(a[0]["severity"])))
    delivery_failed = 0
    deferred = 0
    for p, route, feed_id in alerts:
        if route == "status" and p["status"] == "FAIL" and not any(s.accepts(route) for s in sinks):
            continue   # an informational match (K2) with no sink to list it: kept unseen, not an error
        outcome = _deliver(sinks, p, route)
        if not any(s.accepts(route) for s in sinks):
            _log(f"no sink takes route {route!r}; {p['dedup_key']} was not sent anywhere")
            outcome = "failed"   # nothing took it: never "seen" (3.3.0 review, scope 1 note)
        if outcome == "failed":
            delivery_failed += 1
        if p["status"] == "FAIL":
            if outcome == "ok":
                key, level = alert_meta.get(id(p), (p["dedup_key"], "page"))
                state.mark_seen(feed_id, key)
                state.feed(feed_id).setdefault("levels", {})[key] = level
                if level == "info":
                    summary["informational_sent"] = summary.get("informational_sent", 0) + 1
                else:
                    summary["alerts"] += 1
                summary["pages"] += int(p["page"])
            elif outcome == "deferred":
                deferred += 1  # left unseen, sent on a later run; not ERROR
    for p in statuses:
        _deliver(sinks, p, "status")
    # I13: every tracked item goes to the notify step each run, Open until a decision exists, then
    # Resolved once (same dedup_key and due). A decided item stays in the tracked file, quiet, while
    # its decision holds; once the decision expires or is removed (3.3.1, W3) it is Open again with a
    # new due, so a decision made against one version never closes the item for good.
    items = []
    by_comp = {c.id: c for c in all_components}
    retired: list[str] = []
    for key, t in sorted(tracked.items()):
        dec = opts.decisions.get((t["advisory_id"], t["component_id"]))
        why = _retire_reason(t, by_comp.get(t.get("component_id")), opts.scope)
        if why:
            # K2: an item this repo no longer tracks is sent once as Resolved (same dedup_key and due,
            # so the overdue rule sees the newer row) and dropped. Nothing re-opens it here: the match
            # is now informational, the other watch's (3.4.0 scope), or gone from the manifest.
            del tracked[key]
            retired.append(key)
            if not t.get("decided"):
                items.append({**t, "dedup_key": key, "state": "Resolved",
                              "summary": f"No longer tracked in this repo: {why}. First seen {t.get('first_seen')}."})
            continue
        reopened = False
        if t.get("decided"):
            if dec:
                continue
            first = now.replace(microsecond=0)
            t.pop("decided", None)
            t["due"] = (first + _escalation_span(t)).isoformat().replace("+00:00", "Z")
            t["first_seen"] = first.isoformat().replace("+00:00", "Z")
            reopened = True
        lead = "The decision in advisory-decisions.yml expired or was removed; open again. " if reopened else ""
        item = {**t, "dedup_key": key, "state": "Resolved" if dec else "Open",
                "summary": (f"Decided {dec['decision']} by {dec['owner']} (approved by {dec['approved_by']}) on {dec['date']}, "
                            f"until {dec['expires']}." if dec
                            else f"{lead}No decision yet in advisory-decisions.yml; first seen {t['first_seen']}, escalates after {t['due']}."
                            + _unknown_action_note(t, by_comp.get(t.get("component_id")), summary["feeds"]))}
        items.append(item)
    for item in items:
        if item["state"] == "Resolved" and item["dedup_key"] in tracked:
            tracked[item["dedup_key"]]["decided"] = True
    summary["retired_items"] = retired
    summary["informational"] = informational
    summary["open_items"] = sum(1 for i in items if i["state"] == "Open")
    summary["resolved_items"] = sum(1 for i in items if i["state"] == "Resolved")
    if opts.open_items_file is not None:
        opts.open_items_file.parent.mkdir(parents=True, exist_ok=True)
        opts.open_items_file.write_text(json.dumps({"schema": ITEMS_SCHEMA, "items": items}, indent=1, sort_keys=True) + "\n",
                                        encoding="utf-8")
    summary["delivery_failed"] = delivery_failed
    summary["deferred"] = deferred
    summary["state_reset"] = bool(state_reset_reason)
    for s in sinks:
        try:
            s.close(summary)
        except SinkError as exc:
            _log(f"sink {s.name} close failed: {exc}")
            delivery_failed += 1

    state.save()
    save_tracked(tracked_path, tracked)

    total = len([f for f in summary["feeds"].values() if f["status"] not in ("SKIPPED_CADENCE", "NOT_CONFIGURED")])
    passed = len([f for f in summary["feeds"].values() if f["status"] in ("PASS", "FAIL")])
    # A baseline of any kind is never a pass (it absorbed, or was asked to absorb, without alerting).
    if not components:
        # 3.4.0: nothing in this scope (an estate watch with no estate component, a repo that lists
        # only estate components): no feed was read. Not configured, never a pass; items were retired.
        summary["overall"] = "NOT_CONFIGURED"
        detail = (f"no scope: {opts.scope} component in the stack manifest" if opts.scope != "all"
                  else "the stack manifest has no component")
        write_result_file(opts.result_file, check_id=check, status="NOT_RUN", reason="not_configured", passed=0, total=0,
                          new_findings=0, detail=detail)
        return (EXIT_ERROR if delivery_failed else EXIT_OK), summary
    baseline_reason = ("state_reset" if state_reset_reason else "baseline_run" if opts.baseline
                       else "baseline_absorbed" if absorbed else None)
    if any_error or delivery_failed or baseline_reason in ("state_reset", "baseline_run") or total == 0:
        code, overall = EXIT_ERROR, "ERROR"
    elif summary["alerts"]:
        code, overall = EXIT_OK, "FAIL"          # a new alert is never hidden by a baseline
    elif baseline_reason:
        code, overall = EXIT_OK, "BASELINE"      # baseline_absorbed: a new feed's first run, quiet
    else:
        code, overall = EXIT_OK, "PASS"
    summary["overall"] = overall
    reason = (("baseline_absorbed" if baseline_reason else "ok") if code == EXIT_OK
              else ("delivery_failed" if delivery_failed else "feed_error" if any_error
                    else baseline_reason or "no_feeds"))
    write_result_file(opts.result_file, check_id=check, status=overall, reason=reason, passed=passed, total=total, new_findings=summary["alerts"])
    return code, summary
