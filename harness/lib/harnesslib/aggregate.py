"""The aggregator: one verdict from many result files.

Rules (harness/README.md#reading-the-results):

- An expected result that is missing is a blocking failure (the job crashed, was cancelled,
  or was switched off without a reviewed change).
- PASS is accepted only when PASSED == TOTAL and TOTAL > 0; otherwise it is treated as FAIL.
  A PROBE run is never PASS.
- SKIPPED is a blocking failure unless the check is on the dated skip allowlist.
- NOT_RUN with REASON=not_configured (NOT_CONFIGURED) is allowed only for checks marked
  `optional` (the estate modules). It is left out of the overall status and listed by name.
  On a non-optional check it is a blocking failure: skip is not pass.
- Any other NOT_RUN (for example baseline_created) is treated like INFRA: not a pass.
- A FAIL is turned into block or warn by the rollout mode of its gate.
- The harness's own policy (suppressions, dated baselines, skip allowlist) is evaluated here as
  check HX-POLICY, mode block: an expired or invalid exception fails the gate.

Exit codes: 0 pass, 1 a blocking FAIL, 2 INFRA and no blocking FAIL, 3 configuration error.

`job_status()` applies the same rules to the checks of one scan job, so the job itself turns red
when one of its checks would block the verdict (or could not finish). It calls `aggregate()` and
keeps that job's rows: there is one policy, not two. The verdict never reads job conclusions.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path

from . import harness_version
from . import policy as P
from .result import FINDINGS_ARTIFACT, Result, owned_layout, read_dir, read_findings, read_owned

EXIT_PASS, EXIT_FAIL, EXIT_INFRA, EXIT_CONFIG = 0, 1, 2, 3
POLICY_CHECK = "HX-POLICY"
RESULTS_CHECK = "HX-RESULTS"
MAX_REPORT_FINDINGS = 30


@dataclass
class Row:
    check_id: str
    name: str
    owner: str
    card: str
    status: str  # raw status from the file, or MISSING
    outcome: str  # PASS | WARN | BLOCK | INFRA | NOT_CONFIGURED
    reason: str
    mode: str
    passed: int = 0
    total: int = 0
    new_findings: int = 0
    backlog_findings: int = 0
    days_left: int | None = None
    page: bool = False
    severity: str = "high"
    detail: str = ""
    turn_on: str = ""  # optional checks: how to switch it on (checks.yml turn_on)
    findings: list = field(default_factory=list)  # display only, from the findings sidecar


@dataclass
class Verdict:
    workflow: str
    event: str
    today: str
    exit_code: int
    overall: str  # PASS | FAIL | INFRA | CONFIG_ERROR
    rows: list[Row] = field(default_factory=list)
    not_configured: list[str] = field(default_factory=list)
    unexpected: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    policy_errors: list[str] = field(default_factory=list)
    expiring_soon: list[dict] = field(default_factory=list)
    warn_gates: list[dict] = field(default_factory=list)
    tiers: dict = field(default_factory=dict)
    run_id: str = ""
    commit: str = ""
    generated_at: str = ""
    harness_version: str = field(default_factory=harness_version)
    harness_source: str = field(default_factory=lambda: __import__("harnesslib.paths", fromlist=["source"]).source() or "workspace")

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, sort_keys=True, default=str)


def _classify(r: Result | None, c: P.CheckDef, gate: P.Gate, today: date, skip_allow: dict) -> tuple[str, str]:
    if r is None:
        return "BLOCK", "missing_result"
    s = r.status
    if s == "PASS":
        if r.total <= 0 or r.passed != r.total:
            return "BLOCK", f"invalid_pass_{r.passed}_of_{r.total}"
        if r.label == "PROBE":
            return "INFRA", "probe_run"
        return "PASS", r.reason or "ok"
    if s == "INFRA":
        return "INFRA", r.reason or "infra"
    if s == "SKIPPED":
        exp = skip_allow.get(c.id)
        if exp and exp >= today:
            return "PASS", f"skipped_allowlisted_until_{exp}"
        return "BLOCK", "skipped_not_allowlisted"
    if s == "NOT_RUN":
        if r.not_configured:
            return ("NOT_CONFIGURED", "not_configured") if c.optional else ("BLOCK", "not_configured_on_required_check")
        return "INFRA", r.reason or "not_run"
    # FAIL
    return ("BLOCK" if gate.decide("FAIL", r.new_findings, r.backlog_findings, today) == "block" else "WARN"), r.reason


def _central_for(config_dir: Path) -> Path:
    """Library default for callers that pass one folder (tests, the harness repo layout): that folder
    when it holds checks.yml, else HARNESS_HOME/config. The command line always passes central_dir
    explicitly, so a product repo cannot bring its own checks.yml."""
    from . import paths
    return config_dir if (config_dir / "checks.yml").exists() else paths.central_config()


def aggregate(
    results_dir: Path,
    config_dir: Path,
    workflow: str,
    event: str,
    tiers: dict[str, bool],
    now: datetime | None = None,
    repo_root: Path | None = None,
    findings_dir: Path | None = None,
    central_dir: Path | None = None,
    digests: dict[str, str] | None = None,
) -> Verdict:
    """config_dir: the product settings (rollout, suppressions, owners); a file missing there is
    read from central_dir, the harness's own config. checks.yml is read from central_dir only."""
    now = now or datetime.now(timezone.utc)
    central_dir = central_dir or _central_for(config_dir)

    def f(name: str) -> Path:
        own = config_dir / name
        return own if own.exists() else central_dir / name
    v = Verdict(workflow=workflow, event=event, today="", exit_code=EXIT_CONFIG, overall="CONFIG_ERROR", tiers=tiers,
                generated_at=now.strftime("%Y-%m-%dT%H:%M:%SZ"))
    try:
        rollout = P.load_rollout(f("rollout.yml"))
        registry = P.load_registry(central_dir / "checks.yml")
        today = rollout.today(now)
        v.today = today.isoformat()
        sup = P.load_suppressions(f("suppressions.yml"), today)
        baseline_errors = P.check_baselines(P.load_yaml(f("rollout.yml")), today, repo_root or config_dir.parent.parent)
        expected = registry.expected(workflow, event, tiers)
        off_by_tier = registry.off_by_tier(workflow, event, tiers)
    except P.PolicyError as exc:
        v.errors.append(str(exc))
        return v

    stale_skips = [f"skip allowlist entry for {cid} expired on {d}" for cid, d in registry.skip_allowlist.items() if d < today]
    v.policy_errors = sup.errors + baseline_errors + stale_skips
    v.expiring_soon = sup.expiring_soon

    owners = registry.owners(workflow)
    owned = owned_layout(results_dir) and bool(owners)
    if owned:
        # The verdict job's layout: one folder per job artifact, each check only from its own job.
        results, read_errors = read_owned(results_dir, owners, digests)
    else:
        results, read_errors = read_dir(results_dir)
    v.errors.extend(read_errors)

    def findings_for(cid: str):
        if owned and findings_dir and owners.get(cid):
            return read_findings(Path(findings_dir) / f"{FINDINGS_ARTIFACT}{owners[cid]}", cid)
        return read_findings(findings_dir, cid)
    if results:
        any_r = next(iter(results.values()))
        v.run_id, v.commit = any_r.run_id, any_r.commit

    for c in expected:
        r = results.get(c.id)
        gate = rollout.gate(c.id)
        outcome, reason = _classify(r, c, gate, today, registry.skip_allowlist)
        row = Row(
            check_id=c.id, name=c.name, owner=c.owner, card=c.card, status=r.status if r else "MISSING",
            outcome=outcome, reason=reason, mode=gate.mode_text,
            passed=r.passed if r else 0, total=r.total if r else 0,
            new_findings=r.new_findings if r else 0, backlog_findings=r.backlog_findings if r else 0,
            days_left=gate.days_left(today), severity=c.severity, detail=r.detail if r else "",
            turn_on=c.turn_on,
        )
        row.page = c.page_on_fail and outcome == "BLOCK" and r is not None and r.status == "FAIL"
        if outcome != "PASS" and r is not None:
            row.findings = findings_for(c.id)[:MAX_REPORT_FINDINGS]
        v.rows.append(row)
        if outcome == "NOT_CONFIGURED":
            v.not_configured.append(f"{c.id} ({c.name})")
        if gate.in_warn_mode(today):
            v.warn_gates.append({"check_id": c.id, "mode": gate.mode_text, "flip_date": gate.flip_date().isoformat() if gate.flip_date() else "",
                                 "days_left": gate.days_left(today), "owner": gate.owner or c.owner})

    # The harness's own policy check.
    # A check whose paid tier is off does not run. It is listed, never silently dropped, and never a pass.
    for c in off_by_tier:
        v.rows.append(Row(check_id=c.id, name=c.name, owner=c.owner, card=c.card, status="NOT_RUN",
                          outcome="NOT_CONFIGURED", reason=f"needs_tier:{c.requires}", mode="off (tier)",
                          severity=c.severity, turn_on=c.turn_on))
        v.not_configured.append(f"{c.id} ({c.name})")

    pol_outcome = "BLOCK" if v.policy_errors else "PASS"
    v.rows.append(Row(
        check_id=POLICY_CHECK, name="Suppressions, baselines and skip allowlist", owner="[Security owner]",
        card="gate-drift", status="FAIL" if v.policy_errors else "PASS", outcome=pol_outcome,
        reason="; ".join(v.policy_errors)[:500] if v.policy_errors else "ok", mode="block",
        passed=0 if v.policy_errors else 1, total=1, new_findings=len(v.policy_errors),
    ))

    expected_ids = {c.id for c in expected}
    v.unexpected = sorted(k for k in results if k not in expected_ids)

    outcomes = [r.outcome for r in v.rows]
    if v.errors:
        # Unreadable or duplicate result files: fail closed.
        v.rows.append(Row(check_id=RESULTS_CHECK, name="Result files readable", owner="[Dev lead]", card="",
                          status="FAIL", outcome="BLOCK", reason="; ".join(v.errors)[:500], mode="block"))
        outcomes.append("BLOCK")
    if "BLOCK" in outcomes:
        v.exit_code, v.overall = EXIT_FAIL, "FAIL"
    elif "INFRA" in outcomes:
        v.exit_code, v.overall = EXIT_INFRA, "INFRA"
    elif not any(o in ("PASS", "WARN") for o in outcomes):
        v.exit_code, v.overall = EXIT_INFRA, "INFRA"  # nothing enabled actually ran
    else:
        v.exit_code, v.overall = EXIT_PASS, "PASS"
    try:
        owners = P.load_owners(config_dir / "owners.yml")
    except P.PolicyError as exc:
        owners = {}
        v.errors.append(str(exc))
    if owners:
        for r in v.rows:
            r.owner = P.apply_owners(r.owner, owners)
        for g in v.warn_gates:
            g["owner"] = P.apply_owners(str(g.get("owner", "")), owners)
    return v


@dataclass
class JobStatus:
    exit_code: int  # 0 green (PASS, WARN, NOT_CONFIGURED), 1 a check would block, 2 INFRA, 3 configuration error
    rows: list[Row] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def job_status(
    results_dir: Path,
    config_dir: Path,
    workflow: str,
    event: str,
    tiers: dict[str, bool],
    check_ids: list[str],
    now: datetime | None = None,
    repo_root: Path | None = None,
    findings_dir: Path | None = None,
    central_dir: Path | None = None,
) -> JobStatus:
    """The verdict's own rules, applied to the checks one job reports.

    A check this job should report but did not is a missing result (BLOCK), as in the verdict.
    A check id that the workflow does not expect for this event and tier set is a configuration
    error: the job and checks.yml disagree. Unreadable or duplicate result files block.
    """
    v = aggregate(results_dir, config_dir, workflow, event, tiers, now=now, repo_root=repo_root, findings_dir=findings_dir,
                  central_dir=central_dir)
    js = JobStatus(exit_code=EXIT_PASS)
    if v.overall == "CONFIG_ERROR":
        js.exit_code, js.errors = EXIT_CONFIG, list(v.errors)
        return js
    # Tier-off rows are listed for people, but a job that runs such a check is still misconfigured.
    by_id = {r.check_id: r for r in v.rows if not r.reason.startswith("needs_tier:")}
    for cid in check_ids:
        if cid not in by_id or cid in (POLICY_CHECK, RESULTS_CHECK):
            js.errors.append(f"{cid} is not a {workflow} check for event {event} (checks.yml)")
            continue
        js.rows.append(by_id[cid])
    if RESULTS_CHECK in by_id:
        js.rows.append(by_id[RESULTS_CHECK])
    outcomes = {r.outcome for r in js.rows}
    if js.errors:
        js.exit_code = EXIT_CONFIG
    elif "BLOCK" in outcomes:
        js.exit_code = EXIT_FAIL
    elif "INFRA" in outcomes:
        js.exit_code = EXIT_INFRA
    return js
