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
- A failed Teams post stays pending in the notify state and is retried on later runs; after
  retry.max_attempts it is a final failure and the notify result is ERROR.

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
# to HarnessResults_CL use these. harness/azure/results/main.bicep declares the same names.
# 'group' and 'scope' (schema 2 rows) are renamed too: not known to be reserved, not worth a failed
# deploy to find out.
AZURE_COLUMN_RENAMES = {"title": "alert_title", "latest": "latest_version", "group": "update_group",
                        "scope": "dependency_scope"}


def schema_level(env: dict | None = None) -> int:
    """The HarnessResults_CL schema this install accepts, from the Actions variable
    HARNESS_AZURE_SCHEMA (setup.sh sets it after deploying harness/azure/results). 1 when unset or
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


def load_routes(path: Path) -> Routes:
    data = P.load_yaml(path)
    g = data.get("github") or {}
    if "notify_escalation" in g:
        # 3.3.0: the escalation is recorded once, in advisory_watch.notify_when.
        raise P.PolicyError("alert-routes.yml: github.notify_escalation was merged into advisory_watch.notify_when in 3.3.0. "
                            "Delete it (see harness/templates/settings/alert-routes.yml)")
    if "infra_route" in g:
        raise P.PolicyError("alert-routes.yml: github.infra_route was renamed to github.error_route in 3.3.0 (could not run is "
                            "called ERROR everywhere). Rename it (see harness/templates/settings/alert-routes.yml)")
    sev = g.get("severity_route") or {}
    for k, v in sev.items():
        if v not in ("page", "teams", "summary"):
            raise P.PolicyError(f"alert-routes.yml: severity {k} has unknown route {v!r}")
    return Routes(
        page_allowed_checks=set(g.get("page_allowed_checks") or []),
        page_allowed_sources=set(g.get("page_allowed_sources") or []),
        severity_route=sev, workflow_route=g.get("workflow_route") or {},
        pass_route=g.get("pass_route", "summary"), error_route=g.get("error_route", "teams"),
        max_attempts=int((g.get("retry") or {}).get("max_attempts", 3)),
    )


def route_for(p: dict, routes: Routes, workflow: str, event: str) -> str:
    """page | teams | summary. Paging is only honoured for allow-listed checks and sources,
    and the payload validator already refuses page=true unless FAIL and high confidence."""
    if p["status"] == "BASELINE":
        return "summary"  # a first-run record (3.3.0, review A1): the dashboard and archive, never a channel
    if p["page"] and p["check_id"] in routes.page_allowed_checks and p["source"] in routes.page_allowed_sources:
        # The harness repo's own runs never page (3.2.0): its watch reads the same feeds as the
        # product repos, so a KEV match there would page twice. It still reaches Teams.
        return "teams" if paths.is_central() else "page"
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


class NotifyState:
    """open alerts, pending (failed) deliveries and carried delivery records, persisted with actions/cache."""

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


def azure_configured(env: dict, event: str) -> tuple[bool, str]:
    if event in ("pull_request", "pull_request_target"):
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
        return (f"notify: {payloads} payloads; teams sent {self.sent} ({self.teams}), pending retry {self.pending}; "
                f"{azure}; final failures {self.failed_final}")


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
) -> NotifyRun:
    """extra_rows: dashboard rows (RecordType check, warn_gate, suppression_expiring) that go to
    the archive and Azure Monitor only, never to a channel."""
    env = dict(os.environ if env is None else env)
    run = NotifyRun()
    archive_dir.mkdir(parents=True, exist_ok=True)
    teams = None
    if env.get("TEAMS_WEBHOOK_URL", "").strip() and event not in ("pull_request",):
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

    # Retry what failed on earlier runs first.
    work: list[tuple[dict, int]] = []
    for key, pend in list(state.data["pending"].items()):
        work.append((pend["payload"], int(pend.get("attempts", 1))))
        del state.data["pending"][key]
    work += [(p, 0) for p in payloads]

    for p, attempts in work:
        if attempts:
            try:
                AWP.validate(p)
            except AWP.PayloadError as exc:
                # A retry saved by an older harness (payload 1.0, old status word): never resent, never
                # dropped quietly. A final failure the run reports (3.3.0: payload 2.0).
                run.deliveries.append(Delivery(str((p or {}).get("dedup_key", "pending")), "teams", "failed", retry_count=attempts,
                                               error=f"pending payload not valid any more, not resent: {exc}"[:300]))
                run.failed_final += 1
                continue
        AWP.validate(p)
        key = p["dedup_key"]
        route = route_for(p, routes, workflow, event)
        opened = state.data["open"].get(key)
        if p["status"] == "BASELINE":
            # A first-run record neither opens nor resolves an alert: an open FAIL or ERROR of the
            # same check stays open (a baseline never hides one), and nothing goes to a channel.
            alert_state = ""
        elif p["status"] == "PASS":
            if opened:
                alert_state = "Resolved"
                route = "teams" if route == "summary" else route
                del state.data["open"][key]
            else:
                alert_state = ""
        else:
            alert_state = "Open"
            if opened and opened.get("fingerprint") == p["summary"] and attempts == 0:
                route = "summary"  # already open with the same finding: do not repeat in Teams
            state.data["open"][key] = {"since": (opened or {}).get("since", p["timestamp"]), "fingerprint": p["summary"],
                                       "check_id": p["check_id"], "severity": p["severity"]}
        env_row = {**envelope_base, "RecordType": "alert" if p["status"] not in ("PASS", "BASELINE") or alert_state else "result",
                   "state": alert_state, "route": route, **p}
        run.envelopes.append(env_row)
        print(f"[{route.upper()}] {p['status']} {p['severity']} {p['check_id']}: {p['title']}" + (f" ({alert_state})" if alert_state else ""), file=out)

        if route in ("page", "teams"):
            if teams is None:
                run.deliveries.append(Delivery(key, "teams", "skipped", error="TEAMS_WEBHOOK_URL not set"))
            else:
                d = teams.send(p, route, alert_state)
                d.retry_count = attempts
                run.deliveries.append(d)
                if d.outcome == "sent":
                    run.sent += 1
                elif attempts + 1 >= routes.max_attempts:
                    d.outcome = "failed"
                    run.failed_final += 1
                else:
                    state.data["pending"][key] = {"payload": p, "attempts": attempts + 1}
                    run.pending += 1
        if azure is not None:
            azure.add(env_row)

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
        elif d.outcome == "failed":
            run.failed_final += 1
            state.carry({**envelope_base, **d.row()})
    else:
        run.deliveries.append(Delivery("batch", "azure_monitor", "failed" if run.azure.startswith("HARNESS_AZURE_SCHEMA") else "skipped",
                                       error=run.azure))
    with (archive_dir / "deliveries.jsonl").open("a", encoding="utf-8") as fh:
        for d in run.deliveries:
            fh.write(json.dumps({**envelope_base, **d.row()}, sort_keys=True) + "\n")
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
