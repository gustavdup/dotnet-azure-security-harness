"""The shared notify step (harness/README.md#alert-routes).

Every workflow reports through this module. Checks never talk to a channel directly.

- Payloads follow the contract in harness/github/advisory-watch/alert-payload.schema.json
  (schema 2.0) and are validated with that tool's own validator before any send.
- Each payload is routed page / teams / summary by <settings>/alert-routes.yml.
- Alert state: Open when a FAIL or ERROR alert is first sent, Resolved automatically when the
  same check reports PASS again. Acknowledged is set by a person (Azure portal or mobile app on
  the Azure side); the GitHub side does not set it yet (later item).
  State is an envelope field, not part of the payload, so the schema stays unchanged.
- Every send attempt writes a delivery record: dedup_key, channel, timestamp, outcome
  (HTTP status or error), retry count. Records go to the run archive (deliveries.jsonl) and,
  when Azure is configured, to HarnessResults_CL as RecordType=delivery rows.
- "Open" is recorded per channel (3.3.0 final review R3-1): an alert already open with the same
  finding is folded to the summary route only on a channel that took it. A page whose Azure row was
  refused (HTTP error, no token, schema too old) is sent with route page again by the next run that
  sees it, and a Teams post that keeps failing is never folded away.
- A failed Teams post stays pending in the notify state until Teams takes it; from
  retry.max_attempts on, every run that still cannot post it is a final failure (notify ERROR).
- A page that reached no channel at all (no Teams post, no Azure row) is a final failure too, so
  the advisory watch keeps the match unseen and the run red until a channel exists.
- In the advisory watch only (3.3.1, W1), a teams-route alert that had nowhere to go (no Teams URL,
  no Azure row, and not waiting in the Teams retry queue) is a final failure as well: the watch
  marks a match seen only when its state is saved, and that happens only when notify exits 0. The
  nightly and the pr-gate keep exit 0 for the same case (a GitHub-only install has no channel).
- Only allow-listed checks and sources may page (3.3.1, AZ-1): `page` is refused in error_route,
  pass_route, severity_route and workflow_route, since no Azure rule pages an ERROR row.

Sinks: stdout (always), file (run archive, always), teams (only if TEAMS_WEBHOOK_URL is set),
azure_monitor (only if AZURE_MONITOR_DCR_ENDPOINT, AZURE_MONITOR_DCR_ID and a token are set,
and never on pull_request events).
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
AW = HERE.parents[1] / "github" / "advisory-watch"
if str(AW) not in sys.path:
    sys.path.insert(0, str(AW))

from advisory_watch import payload as AWP  # noqa: E402  (vendored contract and validator)
from advisory_watch.sinks.teams import ALLOWED_HOST_SUFFIXES, build_card  # noqa: E402

from . import paths  # noqa: E402
from . import policy as P  # noqa: E402
from .result import BASELINE_TEXT, ERROR_TEXT, Result  # noqa: E402

SHOWN = {"ERROR": ERROR_TEXT, "BASELINE": BASELINE_TEXT}

STREAM = "Custom-HarnessResults_CL"
INGEST_API_VERSION = "2023-01-01"
# Azure custom tables reserve some column names ("Columns 'title;latest' are invalid or
# reserved"). The payload contract and the run archive keep their own names; only the rows sent
# to HarnessResults_CL use these. harness/azure/core/results.bicep declares the same names.
# 'group' and 'scope' (schema 2 rows) are renamed too: not known to be reserved, not worth a failed
# deploy to find out. 4.0.0: the self-improvement status row's 'switch' is stored as switch_state (same reason).
AZURE_COLUMN_RENAMES = {"title": "alert_title", "latest": "latest_version", "group": "update_group",
                        "scope": "dependency_scope", "switch": "switch_state"}


def schema_level(env: dict | None = None) -> int:
    """The HarnessResults_CL schema this install accepts, from the Actions variable
    HARNESS_AZURE_SCHEMA (setup.sh core sets it after deploying harness/azure/core/results.bicep). 1 when unset or
    not a number: an install from before 3.2.0, whose stream drops columns it does not declare.
    Nothing is sent to Azure below MIN_SCHEMA."""
    raw = str((os.environ if env is None else env).get("HARNESS_AZURE_SCHEMA", "")).strip()
    return int(raw) if raw.isdigit() and int(raw) >= 1 else 1
# 3.3.0: rows say ERROR (a new word); the rules and dashboards of a workspace below
# this level read the old words, so nothing is sent to it (a named failure, see notify()).
MIN_SCHEMA = 3


def schema_too_old(env: dict | None = None) -> str:
    return (f"HARNESS_AZURE_SCHEMA is {schema_level(env)}, this harness needs {MIN_SCHEMA}: redeploy with "
            "harness/azure/setup.sh (it sets the variable after harness-results is deployed)")


STATES = ("Open", "Acknowledged", "Resolved")


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class NotifyError(Exception):
    pass


# --------------------------------------------------------------------------- routing


@dataclass
class Routes:
    page_allowed_checks: set
    page_allowed_sources: set
    severity_route: dict
    workflow_route: dict
    pass_route: str
    error_route: str
    max_attempts: int


ROUTE_WORDS = ("page", "teams", "summary")
# The routes a setting may name (3.3.1, AZ-1). Paging is only for the allow-listed checks and sources
# (page_allowed_checks, page_allowed_sources): an ERROR or a medium FAIL routed page by a setting
# reached no Azure rule (finding-opened takes route teams, W-6 takes FAIL only), so it was silent.
SETTING_ROUTE_WORDS = ("teams", "summary")


def _route_value(value, where: str) -> str:
    if value == "page":
        raise P.PolicyError(f"alert-routes.yml: {where} may not be page: only page_allowed_checks and page_allowed_sources page "
                            f"(no alert rule pages a row routed page by a setting). Use one of {', '.join(SETTING_ROUTE_WORDS)}")
    if value not in SETTING_ROUTE_WORDS:
        raise P.PolicyError(f"alert-routes.yml: {where} has unknown route {value!r} (one of {', '.join(SETTING_ROUTE_WORDS)})")
    return value


# Paging levels (3.4.0): each wake_up item pages by call (voice, SMS, e-mail) or text (SMS, e-mail);
# every not_wake_up item is notify. The Azure rules read them at deploy (harness/azure/lib/paging_levels.py,
# the strict checks); a GitHub page (route page) reaches a phone through the W-6 rule, so it has W-6's
# level and this module keeps no copy. A wrong level value is refused here too, so a product repo's copy
# cannot carry one.
PAGE_LEVELS = ("call", "text")


def _check_page_levels(data: dict) -> None:
    wake, rest = data.get("wake_up"), data.get("not_wake_up")
    if wake is None:
        return  # a product repo's minimal copy may hold only the github and advisory_watch sections
    if not isinstance(wake, list) or not isinstance(rest or [], list):
        raise P.PolicyError("alert-routes.yml: wake_up and not_wake_up must be lists")
    seen: set = set()
    for e in wake:
        i = (e or {}).get("id") if isinstance(e, dict) else None
        if not i:
            raise P.PolicyError("alert-routes.yml wake_up: an entry without an id")
        lvl = e.get("level")
        # A missing level is accepted here: a product repo's copy never sets an Azure rule's level, and the
        # one file Azure reads (harness/config/alert-routes.yml) is held to "every wake_up item has a level"
        # by the setup plan (harness/azure/lib/paging_levels.py). A wrong value is refused everywhere.
        if lvl not in (None, "") and lvl not in PAGE_LEVELS:
            raise P.PolicyError(f"alert-routes.yml wake_up {i}: level {lvl!r} is not call or text")
        seen.add(i)
    for e in rest or []:
        if not isinstance(e, dict):
            continue
        if e.get("id") in seen:
            raise P.PolicyError(f"alert-routes.yml: {e.get('id')} is in both wake_up and not_wake_up")
        if e.get("level") not in (None, "", "notify"):
            raise P.PolicyError(f"alert-routes.yml not_wake_up {e.get('id')}: level {e.get('level')!r}; a not_wake_up item is notify. "
                                "To page, move it to wake_up with level call or text")


def _check_page_allowed_ids(allowed: list) -> None:
    """4.0.0 (TODO row 54): every page_allowed_checks entry is a check id in checks.yml. A renamed or
    misspelt id used to stop that check paging with no error (a KEV match went to Teams only)."""
    registry = P.load_registry(paths.central_config() / "checks.yml")
    for cid in allowed:
        if registry.find(str(cid)) is None:
            raise P.PolicyError(f"alert-routes.yml: github.page_allowed_checks names {cid!r}, which is not a check id in "
                                "checks.yml (4.0.0 renamed the repo watch's check id advisory-watch to repo-watch). Fix the id "
                                "(see harness/templates/settings/alert-routes.yml)")


def load_routes(path: Path) -> Routes:
    """Every route value and retry.max_attempts is checked (3.3.0 final review R3-12): a misspelt
    route used to send every ERROR or main verdict nowhere, with no error."""
    data = P.load_yaml(path)
    g = data.get("github") or {}
    if not isinstance(g, dict):
        raise P.PolicyError("alert-routes.yml: github must be a mapping")
    if "notify_escalation" in g:
        # 3.3.0: the escalation is recorded once, in advisory_watch.notify_when.
        raise P.PolicyError("alert-routes.yml: github.notify_escalation was merged into advisory_watch.notify_when in 3.3.0. "
                            "Delete it (see harness/templates/settings/alert-routes.yml)")
    if "infra_route" in g:
        raise P.PolicyError("alert-routes.yml: github.infra_route was renamed to github.error_route in 3.3.0 (could not run is "
                            "called ERROR everywhere). Rename it (see harness/templates/settings/alert-routes.yml)")
    _check_page_levels(data)
    sev = g.get("severity_route") or {}
    if not isinstance(sev, dict):
        raise P.PolicyError("alert-routes.yml: github.severity_route must be a mapping")
    for k, v in sev.items():
        _route_value(v, f"github.severity_route.{k}")
    wfr = g.get("workflow_route") or {}
    if not isinstance(wfr, dict):
        raise P.PolicyError("alert-routes.yml: github.workflow_route must be a mapping")
    for wf, events in wfr.items():
        if not isinstance(events, dict):
            raise P.PolicyError(f"alert-routes.yml: github.workflow_route.{wf} must be a mapping of event to route")
        for ev, v in events.items():
            _route_value(v, f"github.workflow_route.{wf}.{ev}")
    pass_route = _route_value(g.get("pass_route", "summary"), "github.pass_route")
    error_route = _route_value(g.get("error_route", "teams"), "github.error_route")
    retry = g.get("retry") or {}
    if not isinstance(retry, dict):
        raise P.PolicyError("alert-routes.yml: github.retry must be a mapping")
    attempts = retry.get("max_attempts", 3)
    if isinstance(attempts, bool) or not isinstance(attempts, int) or attempts < 1:
        raise P.PolicyError(f"alert-routes.yml: github.retry.max_attempts must be a whole number of at least 1, not {attempts!r}")
    allowed = g.get("page_allowed_checks") or []
    if not isinstance(allowed, list):
        raise P.PolicyError("alert-routes.yml: github.page_allowed_checks must be a list of check ids")
    _check_page_allowed_ids(allowed)
    return Routes(
        page_allowed_checks=set(allowed),
        page_allowed_sources=set(g.get("page_allowed_sources") or []),
        severity_route=sev, workflow_route=wfr,
        pass_route=pass_route, error_route=error_route,
        max_attempts=attempts,
    )


# The workflows that run once, in the harness repo only (checks.yml sections with scope: estate). A
# test keeps this equal to the registry, so a new estate workflow is a deliberate paging decision.
ESTATE_WORKFLOWS = frozenset({"estate-github", "estate-azure", "estate-watch"})


def route_for(p: dict, routes: Routes, workflow: str, event: str) -> str:
    """page | teams | summary. Paging is only honoured for allow-listed checks and sources,
    and the payload validator already refuses page=true unless FAIL and high confidence."""
    if p["status"] == "BASELINE":
        return "summary"  # a first-run record (3.3.0, review A1): the dashboard and archive, never a channel
    if p["page"] and p["check_id"] in routes.page_allowed_checks and p["source"] in routes.page_allowed_sources:
        # The harness repo's own REPO workflows never page (3.2.0): its repo watch reads the same feeds
        # as the product repos, so a KEV match there would page twice. It still reaches Teams.
        # The estate workflows (3.4.0) are the only place an estate KEV match (FortiGate, Entra, App
        # Service) is reported at all, so they page exactly as a product repo's KEV match does.
        if paths.is_central() and workflow not in ESTATE_WORKFLOWS:
            return "teams"
        return "page"
    if ":status:" in p["dedup_key"]:
        return "summary"  # advisory-watch per-feed status records: too chatty for Teams
    wf = routes.workflow_route.get(workflow) or {}
    if event in wf:
        return "summary" if p["status"] == "PASS" else wf[event]
    if p["status"] == "PASS":
        return routes.pass_route
    if p["status"] == "ERROR":
        return routes.error_route
    return routes.severity_route.get(p["severity"], "teams")


# --------------------------------------------------------------------------- payloads from results


# Checks whose FAIL carries the real advisory severity from their findings (G8): a critical NuGet
# advisory found by the default-branch rescan is sent as critical, not as the registry's "high".
FINDING_SEVERITY_CHECKS = ("EST-06",)
_SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def finding_severity(findings: list[dict]) -> str | None:
    """The highest severity among a check's findings (NuGet says Low, Moderate, High, Critical), or None."""
    best = None
    for f in findings or []:
        s = str((f or {}).get("severity") or "").strip().lower()
        s = "medium" if s == "moderate" else s
        if s in _SEV_RANK and (best is None or _SEV_RANK[s] > _SEV_RANK[best]):
            best = s
    return best


def payload_from_result(r: Result, outcome: str, check_def: P.CheckDef | None, workflow: str, run_url: str | None,
                        severity: str | None = None) -> dict:
    """severity: the real severity from the check's findings (finding_severity). A FAIL takes it when
    it is higher than the registry's per-check default (critical stays critical)."""
    status = r.status if r.status in ("PASS", "FAIL", "ERROR") else "ERROR"
    if outcome == "PASS":
        status = "PASS"
    elif outcome == "BASELINE":
        status = "BASELINE"   # only the aggregator's BASELINE outcome (an allowed first-run record)
    base = check_def.severity if check_def else "high"
    if severity in _SEV_RANK and _SEV_RANK[severity] > _SEV_RANK.get(base, 0):
        base = severity  # raised only: a low finding never moves a FAIL off its usual route
    sev = base if status == "FAIL" else ("medium" if status == "ERROR" else "info")
    name = check_def.name if check_def else r.check_id
    page = bool(check_def and check_def.page_on_fail and status == "FAIL")
    summary = f"{r.reason}. {r.detail}".strip(". ") if r.detail else r.reason
    if check_def:
        summary += f" Owner: {check_def.owner}. Card: {check_def.card or '-'}."
    return AWP.make(
        check_id=r.check_id, source=r.check_id, severity=sev, status=status, confidence="high",
        title=f"{r.check_id} {SHOWN.get(status, status)}: {name}"[:250], summary=summary[:1500], component_id=None,
        advisory_id=None, url=None, run_url=run_url, dedup_key=f"{workflow}:{r.check_id}",
        page=page, timestamp=utcnow(),
    )


# --------------------------------------------------------------------------- state


# Delivery records that could not go with their own run's Azure batch (3.3.0, M28): the batch's
# own record when the batch failed, and the heartbeat's, which is sent after notify. They go with
# the next run's batch, so "Delivery failures" and the Heartbeat table see all three channels.
CARRIED_MAX = 200
# An open alert no run has sent for this many days is dropped from the state (3.3.0 final review
# R3-13: the file only grew). Counted from the last run that sent it, never from when it opened, so
# an alert that is still being sent every night is never dropped and never pages again.
OPEN_MAX_DAYS = 90


def _status_record(p: dict) -> bool:
    """An advisory-watch per-feed status record (dedup key <check>:<feed>:status:<run id>): a result
    row for the dashboard, never an open alert (3.3.0 final review R3-13)."""
    return ":status:" in p["dedup_key"]


def _notice(p: dict) -> bool:
    """An advisory-watch one-off notice (dedup key <check>:<feed>:notice:<kind>:<run id>): sent to its
    channel every time, never kept open, since no later payload could resolve it (R3-13)."""
    return ":notice:" in p["dedup_key"]


class NotifyState:
    """open alerts, pending (failed) deliveries and carried delivery records, persisted with actions/cache.

    open[key]: since, last_seen, fingerprint (the payload summary), check_id, severity and
    delivered {teams, azure}: which channel took this fingerprint (3.3.0 final review R3-1).
    pending[key]: payload, attempts, state (Open or Resolved) and route of a Teams post not taken yet.
    No migration from the 3.3.0 shape: an entry without `delivered` counts as delivered nowhere, so
    the first run after the upgrade sends an open page once more."""

    def __init__(self, path: Path | None):
        self.path = path
        self.data = {"open": {}, "pending": {}, "carried": []}
        if path and path.exists():
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    self.data["open"] = loaded.get("open") or {}
                    self.data["pending"] = loaded.get("pending") or {}
                    carried = loaded.get("carried")
                    self.data["carried"] = [r for r in carried if isinstance(r, dict)][-CARRIED_MAX:] if isinstance(carried, list) else []
            except (OSError, json.JSONDecodeError):
                path.rename(path.with_name(path.name + ".corrupt"))

    def prune(self, now: datetime) -> list[str]:
        """Drop open alerts no run has sent for OPEN_MAX_DAYS days. Returns the keys dropped."""
        gone = []
        for key, o in list(self.data["open"].items()):
            when = str((o or {}).get("last_seen") or (o or {}).get("since") or "")
            try:
                t = datetime.fromisoformat(when.replace("Z", "+00:00"))
                if t.tzinfo is None:
                    t = t.replace(tzinfo=timezone.utc)
            except ValueError:
                t = None
            if t is None or (now - t).days > OPEN_MAX_DAYS:
                del self.data["open"][key]
                gone.append(key)
        return gone

    def carry(self, row: dict) -> None:
        """Keep a delivery record for the next run's Azure batch (newest CARRIED_MAX kept)."""
        self.data["carried"] = (self.data["carried"] + [row])[-CARRIED_MAX:]

    def save(self) -> None:
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.data, indent=1, sort_keys=True), encoding="utf-8")
            tmp.replace(self.path)


# --------------------------------------------------------------------------- sinks


@dataclass
class Delivery:
    dedup_key: str
    channel: str
    outcome: str  # sent | failed | skipped | pending | cancelled
    http_status: int | None = None
    error: str = ""
    retry_count: int = 0
    timestamp: str = field(default_factory=utcnow)

    def row(self) -> dict:
        return {"RecordType": "delivery", "dedup_key": self.dedup_key, "channel": self.channel,
                "outcome": self.outcome, "http_status": self.http_status, "error": self.error[:300],
                "retry_count": self.retry_count, "timestamp": self.timestamp}


def http_post_json(url: str, body, headers: dict | None = None, timeout: float = 15.0) -> int:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (host checked by caller)
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code


class TeamsSink:
    channel = "teams"

    def __init__(self, url: str, poster=http_post_json, max_posts: int = 20):
        host = urlparse(url).hostname or ""
        if urlparse(url).scheme != "https" or not host.endswith(ALLOWED_HOST_SUFFIXES):
            raise NotifyError("TEAMS_WEBHOOK_URL is not https on an allowed Workflows host")
        self.url, self.poster, self.max_posts, self.posted = url, poster, max_posts, 0

    def send(self, p: dict, route: str, state: str) -> Delivery:
        if self.posted >= self.max_posts:
            return Delivery(p["dedup_key"], self.channel, "pending", error="max_posts_per_run reached")
        card = build_card(p)
        prefix = "[PAGE] " if route == "page" else ""
        if state == "Resolved":
            prefix = "[RESOLVED] "
        card["attachments"][0]["content"]["body"][0]["text"] = (prefix + card["attachments"][0]["content"]["body"][0]["text"])[:300]
        try:
            status = int(self.poster(self.url, card))
        except Exception as exc:  # network errors of any kind
            return Delivery(p["dedup_key"], self.channel, "failed", error=type(exc).__name__)
        if 200 <= status < 300:
            self.posted += 1
            return Delivery(p["dedup_key"], self.channel, "sent", http_status=status)
        return Delivery(p["dedup_key"], self.channel, "failed", http_status=status, error=f"HTTP {status}")


def azure_row(row: dict) -> dict:
    """A row as HarnessResults_CL takes it: reserved names renamed, and keys whose value is None
    left out, so the column is null in Azure (never the text "None" or an empty string)."""
    return {AZURE_COLUMN_RENAMES.get(k, k): v for k, v in row.items() if v is not None}


class AzureMonitorSink:
    """Logs Ingestion API through a Direct-kind DCR (no DCE). Token from `az account
    get-access-token --resource https://monitor.azure.com` after azure/login with OIDC."""

    channel = "azure_monitor"

    def __init__(self, endpoint: str, dcr_id: str, token: str, poster=http_post_json):
        if urlparse(endpoint).scheme != "https":
            raise NotifyError("AZURE_MONITOR_DCR_ENDPOINT must be https")
        self.url = f"{endpoint.rstrip('/')}/dataCollectionRules/{dcr_id}/streams/{STREAM}?api-version={INGEST_API_VERSION}"
        self.token, self.poster = token, poster
        self.rows: list[dict] = []

    def add(self, row: dict) -> None:
        self.rows.append(azure_row({"TimeGenerated": utcnow(), **row}))

    def flush(self) -> Delivery:
        if not self.rows:
            return Delivery("batch", self.channel, "skipped")
        try:
            status = int(self.poster(self.url, self.rows, {"Authorization": f"Bearer {self.token}"}))
        except Exception as exc:
            return Delivery(f"batch:{len(self.rows)}", self.channel, "failed", error=type(exc).__name__)
        ok = status in (200, 204)
        return Delivery(f"batch:{len(self.rows)}", self.channel, "sent" if ok else "failed", http_status=status,
                        error="" if ok else f"HTTP {status}")


# The workflows whose state marks a match seen only when notify exits 0 (W1): the repo watch and,
# from 3.4.0, the estate watch in the harness repo.
WATCH_WORKFLOWS = frozenset({"repo-watch", "estate-watch"})

# Events whose runs never post to a channel (they hold no secrets): one list for Teams and Azure
# (3.3.0 final review R3-18).
PR_EVENTS = ("pull_request", "pull_request_target")


def azure_configured(env: dict, event: str) -> tuple[bool, str]:
    if event in PR_EVENTS:
        return False, "pull request runs never use Azure"
    need = ("AZURE_MONITOR_DCR_ENDPOINT", "AZURE_MONITOR_DCR_ID", "AZURE_MONITOR_TOKEN")
    missing = [k for k in need if not str(env.get(k, "")).strip()]
    return (not missing), ("not_configured: " + ", ".join(missing)) if missing else "configured"


# --------------------------------------------------------------------------- the run


@dataclass
class NotifyRun:
    sent: int = 0
    failed_final: int = 0
    pending: int = 0
    unsent_pages: int = 0  # pages that reached no channel in this run or before (counted in failed_final)
    unsent_alerts: int = 0  # advisory watch only: teams-route alerts that had nowhere to go (counted in failed_final)
    deliveries: list[Delivery] = field(default_factory=list)
    envelopes: list[dict] = field(default_factory=list)
    azure: str = "not_configured"
    teams: str = "not_configured"
    azure_rows: int = 0  # rows Azure Monitor accepted in this run's batch (0 when skipped or failed)

    @property
    def exit_code(self) -> int:
        return 2 if self.failed_final else 0

    def summary(self, payloads: int) -> str:
        """The one log line: what each channel actually took. `sent` alone used to count Teams
        messages only, so a run whose rows all reached Azure Monitor said "sent 0"."""
        az = next((d for d in reversed(self.deliveries) if d.channel == AzureMonitorSink.channel), None)
        if az is None or az.outcome == "skipped":
            azure = f"azure_monitor not sent ({self.azure if self.azure != 'configured' else 'nothing to send'})"
        elif az.outcome == "sent":
            azure = f"azure_monitor sent {self.azure_rows} rows (HTTP {az.http_status})"
        else:
            azure = f"azure_monitor FAILED ({az.error or 'error'})"
        unsent = f"; pages that reached no channel {self.unsent_pages}" if self.unsent_pages else ""
        unsent += f"; alerts that had nowhere to go {self.unsent_alerts}" if self.unsent_alerts else ""
        return (f"notify: {payloads} payloads; teams sent {self.sent} ({self.teams}), pending retry {self.pending}; "
                f"{azure}{unsent}; final failures {self.failed_final}")


def _bad_payload(p, why: str, attempts: int = 0) -> Delivery:
    key = str(p.get("dedup_key", "payload")) if isinstance(p, dict) else "payload"
    return Delivery(key, "teams", "failed", retry_count=attempts, error=why[:300])


def notify(
    payloads: list[dict],
    routes: Routes,
    workflow: str,
    event: str,
    archive_dir: Path,
    state: NotifyState,
    env: dict | None = None,
    teams_poster=http_post_json,
    azure_poster=http_post_json,
    out=sys.stdout,
    extra_rows: list[dict] | None = None,
    now: datetime | None = None,
) -> NotifyRun:
    """extra_rows: dashboard rows (RecordType check, warn_gate, suppression_expiring) that go to
    the archive and Azure Monitor only, never to a channel."""
    env = dict(os.environ if env is None else env)
    now = now or datetime.now(timezone.utc)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    run = NotifyRun()
    archive_dir.mkdir(parents=True, exist_ok=True)
    teams = None
    if env.get("TEAMS_WEBHOOK_URL", "").strip() and event not in PR_EVENTS:
        try:
            teams = TeamsSink(env["TEAMS_WEBHOOK_URL"].strip(), teams_poster)
            run.teams = "configured"
        except NotifyError as exc:
            run.teams = f"misconfigured: {exc}"
            run.failed_final += 1
    ok, why = azure_configured(env, event)
    if ok and schema_level(env) < MIN_SCHEMA:
        ok, why = False, schema_too_old(env)
        run.failed_final += 1   # Azure is set up but would misread these rows: a final failure, never quiet
    azure = AzureMonitorSink(env["AZURE_MONITOR_DCR_ENDPOINT"], env["AZURE_MONITOR_DCR_ID"], env["AZURE_MONITOR_TOKEN"], azure_poster) if ok else None
    run.azure = why
    envelope_base = {"workflow": workflow, "run_id": env.get("GITHUB_RUN_ID", "local"), "repo": env.get("GITHUB_REPOSITORY", ""),
                     "commit": env.get("GITHUB_SHA", "")}

    # Every payload is validated before the first send (3.3.0 final review R3-18): one bad line used
    # to stop the run after some Teams posts, so the next run posted them again. A bad payload is a
    # named final failure; the others are still sent.
    fresh: list[dict] = []
    for p in payloads:
        try:
            AWP.validate(p)
        except AWP.PayloadError as exc:
            run.deliveries.append(_bad_payload(p, f"payload not valid, not sent: {exc}"))
            run.failed_final += 1
            continue
        fresh.append(p)
    fresh_keys = {p["dedup_key"] for p in fresh}

    # Teams posts still pending from earlier runs go first. A pending key that comes again in this
    # run is merged into the fresh payload (its attempts kept), so a key is sent once per run.
    pending, state.data["pending"] = dict(state.data["pending"]), {}
    work: list[tuple[dict, int, dict | None]] = []
    merged: dict[str, dict] = {}
    for key, pend in pending.items():
        pend = pend if isinstance(pend, dict) else {}
        attempts = int(pend.get("attempts", 1) or 1)
        try:
            AWP.validate(pend.get("payload"))
        except AWP.PayloadError as exc:
            # A retry saved by an older harness (payload 1.0, old status word): never resent, never
            # dropped quietly. A final failure the run reports (3.3.0: payload 2.0).
            run.deliveries.append(_bad_payload(pend.get("payload") or {"dedup_key": key},
                                               f"pending payload not valid any more, not resent: {exc}", attempts))
            run.failed_final += 1
            continue
        if key in fresh_keys:
            merged[key] = pend
        else:
            work.append((pend["payload"], attempts, pend))
    work += [(p, int(merged.get(p["dedup_key"], {}).get("attempts", 0) or 0), merged.get(p["dedup_key"])) for p in fresh]
    # Pages first (stable): a Teams backlog over the per-run post cap never holds back a new page.
    work.sort(key=lambda w: not w[0].get("page"))

    azure_keys: list[str] = []   # open alerts whose row is in this run's Azure batch
    page_keys: list[str] = []    # open alerts routed page in this run
    teams_keys: list[str] = []   # advisory watch only: open alerts routed teams in this run (W1)
    for p, attempts, pend in work:
        key = p["dedup_key"]
        route = route_for(p, routes, workflow, event)
        opened = state.data["open"].get(key)
        status_record = _status_record(p)
        pure_retry = pend is not None and key not in fresh_keys
        entry = None
        if p["status"] == "BASELINE" or status_record or _notice(p):
            # A first-run record neither opens nor resolves an alert: an open FAIL or ERROR of the
            # same check stays open (a baseline never hides one), and nothing goes to a channel. A
            # per-feed status record of the advisory watch is a result row, never an open alert; a
            # one-off notice is an alert row that goes to its channel but is never kept open.
            alert_state = ""
        elif p["status"] == "PASS":
            if opened:
                alert_state = "Resolved"
                route = "teams" if route == "summary" else route
                del state.data["open"][key]
            elif pend and pend.get("state") == "Resolved":
                # A [RESOLVED] post that failed before keeps its state and route (R3-1).
                alert_state = "Resolved"
                route = pend.get("route") if pend.get("route") in ("page", "teams") else "teams"
            else:
                alert_state = ""
        else:
            alert_state = "Open"
            same = bool(opened) and opened.get("fingerprint") == p["summary"]
            took = (opened or {}).get("delivered") if same else None
            took = took if isinstance(took, dict) else {}
            entry = {"since": (opened or {}).get("since", p["timestamp"]), "last_seen": stamp, "fingerprint": p["summary"],
                     "check_id": p["check_id"], "severity": p["severity"],
                     "delivered": {"teams": took.get("teams") is True, "azure": took.get("azure") is True}}
            state.data["open"][key] = entry
        to_channel = route in ("page", "teams")
        if entry is not None:
            # Folded to summary per channel, only on a channel that already took this finding.
            teams_due = to_channel and not entry["delivered"]["teams"]
            azure_route = route if to_channel and not entry["delivered"]["azure"] else "summary"
            shown = route if teams_due or (azure is not None and azure_route != "summary") else "summary"
            if route == "page":
                page_keys.append(key)
            elif route == "teams" and workflow in WATCH_WORKFLOWS and event not in PR_EVENTS:
                teams_keys.append(key)
        else:
            teams_due = to_channel
            # A retried [RESOLVED] post goes to Teams only: its Azure row went with its first run (R3-5).
            azure_route = "summary" if pure_retry else route
            shown = route
        env_row = {**envelope_base,
                   "RecordType": "result" if status_record or (p["status"] in ("PASS", "BASELINE") and not alert_state) else "alert",
                   "state": alert_state, "route": shown, **p}
        run.envelopes.append(env_row)
        print(f"[{shown.upper()}] {p['status']} {p['severity']} {p['check_id']}: {p['title']}" + (f" ({alert_state})" if alert_state else ""), file=out)

        if teams_due:
            if teams is None:
                run.deliveries.append(Delivery(key, "teams", "skipped", error="TEAMS_WEBHOOK_URL not set"))
            else:
                d = teams.send(p, route, alert_state)
                d.retry_count = attempts
                run.deliveries.append(d)
                if d.outcome == "sent":
                    run.sent += 1
                    if entry is not None:
                        entry["delivered"]["teams"] = True
                elif d.outcome == "pending":
                    # Over the per-run post cap: not an attempt, posted on a later run.
                    state.data["pending"][key] = {"payload": p, "attempts": attempts, "state": alert_state, "route": route}
                    run.pending += 1
                else:
                    # Kept until Teams takes it (R3-1): from max_attempts on, each run that still
                    # cannot post it is a final failure, never a quiet drop.
                    state.data["pending"][key] = {"payload": p, "attempts": attempts + 1, "state": alert_state, "route": route}
                    if attempts + 1 >= routes.max_attempts:
                        run.failed_final += 1
                    else:
                        run.pending += 1
        if azure is not None:
            azure.add({**env_row, "route": azure_route})
            if entry is not None:
                azure_keys.append(key)

    with (archive_dir / "payloads.jsonl").open("a", encoding="utf-8") as fh:
        for e in run.envelopes:
            fh.write(json.dumps(e, sort_keys=True) + "\n")
    if extra_rows:
        with (archive_dir / "records.jsonl").open("a", encoding="utf-8") as fh:
            for r in extra_rows:
                row = {**envelope_base, **r}
                fh.write(json.dumps(row, sort_keys=True) + "\n")
                if azure is not None:
                    azure.add(row)
    if azure is not None:
        for d in run.deliveries:
            azure.add({**envelope_base, **d.row()})
        carried = list(state.data["carried"])
        for r in carried:
            azure.add(r)          # their own run's envelope and time (timestamp); TimeGenerated is now
        n = len(azure.rows)
        d = azure.flush()
        run.deliveries.append(d)
        if d.outcome == "sent":
            run.azure_rows = n
            state.data["carried"] = state.data["carried"][len(carried):]
            for key in azure_keys:
                if key in state.data["open"]:
                    state.data["open"][key]["delivered"]["azure"] = True
        elif d.outcome == "failed":
            run.failed_final += 1
            state.carry({**envelope_base, **d.row()})
    else:
        run.deliveries.append(Delivery("batch", "azure_monitor", "failed" if run.azure.startswith("HARNESS_AZURE_SCHEMA") else "skipped",
                                       error=run.azure))
    # A page that no channel took, in this run or before, is a final failure (3.3.0 final review,
    # owner decision 7): the watch then keeps the match unseen and its run red until a channel exists.
    for key in dict.fromkeys(page_keys):
        took = (state.data["open"].get(key) or {}).get("delivered") or {}
        if not (took.get("teams") or took.get("azure")):
            run.unsent_pages += 1
            run.failed_final += 1
            run.deliveries.append(Delivery(key, "page", "failed",
                                           error="page reached no channel: no Teams post and no Azure row took it"))
            print(f"::error::page {key} reached no channel (no Teams post, no Azure row): connect Teams or Azure", file=out)
    # The same for a teams-route alert of the advisory watch (3.3.1, W1; owner decision 11): the watch
    # saves its state (and so marks the match seen) only when notify exits 0, so an alert no channel
    # took must not exit 0 there. A post waiting in the Teams retry queue is not counted: it is still
    # on its way, and the max_attempts rule above turns it into a final failure in time.
    for key in dict.fromkeys(teams_keys):
        took = (state.data["open"].get(key) or {}).get("delivered") or {}
        if not (took.get("teams") or took.get("azure")) and key not in state.data["pending"]:
            run.unsent_alerts += 1
            run.failed_final += 1
            run.deliveries.append(Delivery(key, "teams", "failed",
                                           error=f"alert had nowhere to go: Teams {run.teams}; Azure {run.azure}"))
            print(f"::error::alert {key} had nowhere to go (Teams {run.teams}; Azure {run.azure}): the advisory watch keeps it "
                  "unseen until TEAMS_WEBHOOK_URL or Azure works", file=out)
    with (archive_dir / "deliveries.jsonl").open("a", encoding="utf-8") as fh:
        for d in run.deliveries:
            fh.write(json.dumps({**envelope_base, **d.row()}, sort_keys=True) + "\n")
    state.prune(now)
    state.save()
    return run


# --------------------------------------------------------------------------- heartbeat

HEARTBEAT_HOSTS = ("heartbeat.uptimerobot.com",)


def heartbeat(url: str, archive_dir: Path, getter=None, state: "NotifyState | None" = None, workflow: str = "",
              env: dict | None = None) -> Delivery:
    """One GET to the UptimeRobot heartbeat URL. Call only when the run completed. With a notify
    state, the record also goes with the next run's Azure batch (3.3.0, M28)."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or (parsed.hostname or "") not in HEARTBEAT_HOSTS:
        d = Delivery("heartbeat", "heartbeat", "failed", error="URL is not https on an UptimeRobot heartbeat host")
    else:
        def _get(u):
            with urllib.request.urlopen(urllib.request.Request(u, method="GET"), timeout=15) as r:  # noqa: S310
                return r.status
        try:
            status = int((getter or _get)(url))
            d = Delivery("heartbeat", "heartbeat", "sent" if 200 <= status < 300 else "failed", http_status=status,
                         error="" if 200 <= status < 300 else f"HTTP {status}")
        except Exception as exc:
            d = Delivery("heartbeat", "heartbeat", "failed", error=type(exc).__name__)
    archive_dir.mkdir(parents=True, exist_ok=True)
    with (archive_dir / "deliveries.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(d.row(), sort_keys=True) + "\n")
    if state is not None:
        env = dict(os.environ if env is None else env)
        state.carry({"workflow": workflow, "run_id": env.get("GITHUB_RUN_ID", "local"), "repo": env.get("GITHUB_REPOSITORY", ""),
                     "commit": env.get("GITHUB_SHA", ""), **d.row()})
        state.save()
    return d
