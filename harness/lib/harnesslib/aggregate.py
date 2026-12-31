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
- Any other NOT_RUN is treated like ERROR: not a pass.
- BASELINE (a first run recorded a baseline) is quiet: listed, never a pass, never over a BLOCK or an
  ERROR, and only for the checks and reasons in result.BASELINE_ALLOWED (anything else blocks).
- A FAIL is turned into block or warn by the rollout mode of its gate.
- A check rollout.yml switches off (`enabled: false`, 4.0.0) is not evaluated: its row says so on
  every run (NOT_CONFIGURED, reason switched_off, the owner and the note), never a pass. The lock
  table refuses the switch for the secrets, workflow hardening and build checks (policy.py). With
  `base_switched_off` given (the base commit's switches), a pull request cannot switch off a check
  for itself: the switch counts from the next pull request after it merges.
- 4.0.0-beta.6: with `base_rollout` given (a pull request), each FAIL is decided with the base commit's gate
  and with the pull request's gate, both resolved by this code (same unlisted defaults, same agent-added
  registry); the verdict blocks if either blocks. So a pull request cannot loosen a mode for itself, and a
  tightening applies at once. `rollout_only` (the pull request changes only the settings rollout.yml, so it
  adds no finding) uses the pull request's modes. A base that cannot be read is judged block. Every mode
  change is listed in `Verdict.mode_changes` and named at the top of the comment and the report.
- 4.0.0-beta.7 (the beta group): a beta check (policy.Registry.beta) is never expected, and its result in a
  gate artifact is refused (HX-RESULTS). A core check's registry `warn_until` gives it warn-until when
  rollout.yml does not list it, on both sides of a pull request.
- The harness's own policy (suppressions, dated baselines, skip allowlist) is evaluated here as
  check HX-POLICY, mode block: an expired or invalid exception fails the gate.

Exit codes: 0 pass, 1 a blocking FAIL, 2 ERROR and no blocking FAIL, 3 configuration error, 4 draft,
5 baseline recorded (nothing else wrong; the scheduled workflows stay green, pr-gate never passes on it).

`job_status()` applies the same rules to the checks of one scan job, so the job itself turns red
when one of its checks would block the verdict (or could not finish). It calls `aggregate()` and
keeps that job's rows: there is one policy, not two. The verdict never reads job conclusions.
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field, replace
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from . import agentadded, harness_version
from . import policy as P
from .result import BASELINE_ALLOWED, FINDINGS_ARTIFACT, RESULTS_ARTIFACT, TAMPERED, UNVERIFIED, Result, owned_layout, read_dir, read_findings, read_owned
from .result import notices as result_notices

HARNESS_TEMPLATE_VIA = "harness-template"   # scanners.HARNESS_IAC_VIA (kept here so aggregate does not import scanners)

EXIT_PASS, EXIT_FAIL, EXIT_ERROR, EXIT_CONFIG = 0, 1, 2, 3
# 3.2.1 draft mode: a draft pull request runs the quick checks only, and its verdict is never a
# pass (it must not satisfy the required check). Its own exit code, never 0.
EXIT_DRAFT = 4
# 3.3.0 (review A1): a first run recorded a baseline and nothing blocks or errored. Never 0.
EXIT_BASELINE = 5
# The pr-gate jobs a draft runs (secrets and key files, Semgrep, workflow and policy guards). Every
# other job's checks show "not run: draft".
DRAFT_JOBS = frozenset({"secrets", "semgrep", "policy"})
DRAFT_REASON = "draft"
# 3.4.0: a light run (base branch outside HARNESS_GATE_BRANCHES) takes the draft path; its skipped
# checks say why.
LIGHT_REASON = "light (base branch not in HARNESS_GATE_BRANCHES)"
POLICY_CHECK = "HX-POLICY"
RESULTS_CHECK = "HX-RESULTS"
MAX_REPORT_FINDINGS = 30
# HX-RESULTS reasons, and the reason of a check whose job's results were refused.
FLIP_NOTICE_DAYS = 14
RESULTS_TAMPERED = "results_changed_after_seal"
RESULTS_UNREADABLE = "result_files_unreadable"
UNTRUSTED_REASON = {TAMPERED: "results_not_trusted", UNVERIFIED: "results_not_verified"}
SWITCHED_OFF = "switched_off"


@dataclass
class Row:
    check_id: str
    name: str
    owner: str
    card: str
    status: str  # raw status from the file, or MISSING
    outcome: str  # PASS | WARN | BLOCK | ERROR | BASELINE | NOT_CONFIGURED | NOT_RUN (draft)
    reason: str
    mode: str
    passed: int = 0
    total: int = 0
    new_findings: int = 0
    backlog_findings: int = 0
    window_findings: int = 0   # D14: findings of an agent-added rule still in its window (WINDOW_FINDINGS)
    days_left: int | None = None
    page: bool = False
    severity: str = "high"
    detail: str = ""
    turn_on: str = ""  # optional checks: how to switch it on (checks.yml turn_on)
    findings: list = field(default_factory=list)  # display only, from the findings sidecar
    notice: list = field(default_factory=list)    # result.NOTICE_KEY: shown on every run, also on PASS (FIX7-1)


@dataclass
class Verdict:
    workflow: str
    event: str
    today: str
    exit_code: int
    overall: str  # PASS | FAIL | ERROR | BASELINE | CONFIG_ERROR | DRAFT
    rows: list[Row] = field(default_factory=list)
    not_configured: list[str] = field(default_factory=list)
    unexpected: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    policy_errors: list[str] = field(default_factory=list)
    expiring_soon: list[dict] = field(default_factory=list)
    warn_gates: list[dict] = field(default_factory=list)
    # Gates and dated baselines that start blocking within FLIP_NOTICE_DAYS ("blocks soon"): the
    # comment, the report and an annotation warn before a date turns every pull request red.
    upcoming_blocks: list[dict] = field(default_factory=list)
    # 4.0.0-beta.6: rollout modes this pull request changes ({check_id, base, head, applied: base | head | both,
    # loosens, rollout_only}), and why the base commit's rollout.yml could not be read ('' when it could).
    mode_changes: list[dict] = field(default_factory=list)
    base_rollout_error: str = ""
    rollout_only: bool = False   # the pull request changes only the settings rollout.yml (its own modes judged it)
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
            return "ERROR", "probe_run"
        return "PASS", r.reason or "ok"
    if s == "ERROR":
        return "ERROR", r.reason or "error"
    if s == "BASELINE":
        if r.reason in BASELINE_ALLOWED.get(c.id, ()):
            return "BASELINE", r.reason
        return "BLOCK", "baseline_not_allowed"   # only a listed first-run record may be quiet
    if s == "SKIPPED":
        exp = skip_allow.get(c.id)
        if exp and exp >= today:
            return "PASS", f"skipped_allowlisted_until_{exp}"
        return "BLOCK", "skipped_not_allowlisted"
    if s == "NOT_RUN":
        if r.not_configured:
            return ("NOT_CONFIGURED", r.reason) if c.optional else ("BLOCK", "not_configured_on_required_check")
        return "ERROR", r.reason or "not_run"
    # FAIL
    if r.new_findings == 0 and r.backlog_findings == 0 and window_count(r) > 0:
        # D14: only findings of an agent-added rule in code that was already there, before the rule's
        # date: a warning, whatever the check's mode (even a locked one). A FAIL with no counts blocks.
        return "WARN", r.reason
    return ("BLOCK" if gate.decide("FAIL", r.new_findings, r.backlog_findings, today) == "block" else "WARN"), r.reason


def base_gate(base: P.Rollout, check_id: str) -> P.Gate:
    """The base side's gate for one check: block when the base file or this entry could not be read."""
    if base.unreadable:
        return P.Gate(check_id, "block", note=f"the base commit's rollout.yml could not be read: {base.unreadable}")
    if check_id in base.unread:
        return P.Gate(check_id, "block", note=f"its entry on the base commit does not parse: {base.unread[check_id]}")
    return base.gate(check_id)


def rollout_change(check_id: str, base: P.Gate, head: P.Gate, today: date, rollout_only: bool) -> dict | None:
    """One mode change a pull request makes (None: the same outcomes on both sides; an owner or note change
    is not a change). applied: base (the head is looser: the base decides), head (a tightening, or a
    rollout-only pull request), both (neither is stricter in every case: each FAIL takes the stricter
    outcome). Switching a check off is never exempt (GATE-7)."""
    if base.kind == "off":
        return None
    loosens, tightens = P.looser(base, head, today), P.looser(head, base, today)
    if not loosens and not tightens:
        return None
    if head.kind == "off":
        applied = "base"
    elif rollout_only or not loosens:
        applied = "head"
    else:
        applied = "both" if tightens else "base"
    b = base.mode_text + (" (its entry does not parse)" if base.note.startswith("its entry on the base commit") else "")
    return {"check_id": check_id, "base": b, "head": head.mode_text, "applied": applied, "loosens": loosens,
            "rollout_only": bool(rollout_only)}


def mode_change_detail(m: dict) -> str:
    """The row detail that names a mode change."""
    what = f"this pull request changes rollout.yml {m['check_id']}: {m['base']} -> {m['head']}"
    if m["applied"] == "base":
        return f"{what}; judged here with the base commit's mode (the change counts from the next pull request after it merges)"
    if m["applied"] == "both":
        return f"{what}; judged here with both modes, the stricter result counts"
    if m.get("loosens"):
        return f"{what}; only rollout.yml changes, so its own mode applied"
    return f"{what}; a stricter mode applies at once"


def mode_change_lines(verdict: dict) -> list[str]:
    """Plain lines for the top of the comment and the report: every loosening this pull request makes, and a
    base rollout.yml that could not be read. A tightening is not named (it applies at once). Reads a
    verdict.json mapping defensively (an older verdict has no mode_changes)."""
    out = []
    err = str((verdict or {}).get("base_rollout_error") or "")
    changes = [m for m in (verdict or {}).get("mode_changes") or [] if isinstance(m, dict) and m.get("loosens")]
    only = bool((verdict or {}).get("rollout_only")) or any(m.get("rollout_only") for m in changes)
    if err:
        out.append(f"The base commit's rollout.yml could not be read ({err}). "
                   + ("This pull request changes only rollout.yml, so this run used its modes. A code owner must review it."
                      if only else "This run judged every failing check as block."))
    for m in changes[:10]:
        cid, change = str(m.get("check_id") or "?"), f"{m.get('base', '?')} -> {m.get('head', '?')}"
        if m.get("applied") == "head":
            out.append(f"This pull request changes only rollout.yml and loosens {cid} ({change}). It adds no finding, so "
                       "this run used the new modes. A code owner must review it.")
        elif m.get("applied") == "both":
            out.append(f"This pull request loosens {cid} ({change}). The change counts from the next pull request after "
                       f"this one merges. This run judged {cid} with both modes and kept the stricter result.")
        else:
            out.append(f"This pull request loosens {cid} ({change}). The change counts from the next pull request after "
                       f"this one merges. This run judged {cid} with the base mode.")
    if len(changes) > 10:
        out.append(f"And {len(changes) - 10} more loosened checks (verdict.json mode_changes).")
    return out


def window_count(r: Result | None) -> int:
    """WINDOW_FINDINGS of a result (0 when absent or not a number)."""
    try:
        return max(0, int(str((r.extra if r else {}).get("WINDOW_FINDINGS", "0") or 0)))
    except ValueError:
        return 0


_UNEXPECTED = re.compile(r"^unexpected result (\S+) in the artifact of job (\S+)$")


def beta_refusal(check_id: str, where: str) -> str:
    return (f"result for beta check {check_id} {where}: a beta check runs in the beta run only and never feeds a "
            "verdict, so the gate refuses its result")


def refuse_beta(results: dict, errors: list[str], beta_ids) -> list[str]:
    """4.0.0-beta.7: drop every beta check's result from `results` with an error (HX-RESULTS blocks), and name the
    beta check in read_owned's refusal of an unowned id. Returns the errors list to use."""
    if not beta_ids:
        return errors
    out = []
    for e in errors:
        m = _UNEXPECTED.match(e)
        out.append(beta_refusal(m.group(1), f"in the artifact of job {m.group(2)}") if m and m.group(1) in beta_ids else e)
    for cid in sorted(set(results) & set(beta_ids)):
        results.pop(cid)
        out.append(beta_refusal(cid, "in the gate's results"))
    return out


def _central_for(config_dir: Path) -> Path:
    """Library default for callers that pass one folder (tests, the harness repo layout): that folder
    when it holds checks.yml, else HARNESS_HOME/config. The command line always passes central_dir
    explicitly, so a product repo cannot bring its own checks.yml."""
    from . import paths
    return config_dir if (config_dir / "checks.yml").exists() else paths.central_config()


def settings_problems(config_dir: Path, f, today: date) -> list[str]:
    """The settings files only the scheduled workflows read, loaded with the loaders that read them,
    on every run (3.3.0 final fix R1-I5, R3-3, F4-7): alert-routes.yml (notify's routes and the advisory
    watch's paging rules), advisory-decisions.yml and the stack manifest. A file they cannot load
    fails HX-POLICY on the pull request that breaks it, instead of stopping every alert after the
    merge. f(name) is the settings file the run uses (the product's, else the harness default)."""
    from . import notify, paths   # notify puts the advisory watch package on sys.path
    from advisory_watch import manifest as aw_manifest
    from advisory_watch import rules as aw_rules
    from advisory_watch import tracking as aw_tracking
    out: list[str] = []
    routes = f("alert-routes.yml")
    loaders = [
        ("alert-routes.yml", lambda: notify.load_routes(routes)),
        ("alert-routes.yml advisory_watch", lambda: aw_rules.load_rules(routes)),
        ("advisory-decisions.yml", lambda: aw_tracking.load_decisions(f("advisory-decisions.yml"), today)),
    ]
    own = Path(config_dir) / "stack-manifest.yml"
    if own.exists():
        loaders.append(("stack-manifest.yml", lambda: aw_manifest.load_manifest(own)))
    elif not paths.is_central():
        out.append(f"{own.name} is missing from the settings folder: the advisory watch and EST-01 match the repo's own "
                   "stack (copy harness/templates/settings/stack-manifest.yml)")
    for name, load in loaders:
        try:
            load()
        except Exception as exc:  # noqa: BLE001 - any loader failure is a settings error, never a pass
            msg = str(exc).strip() or type(exc).__name__
            out.append(msg if msg.startswith(name.split()[0]) else f"{name}: {msg}")
    # 3.4.0 (Part B): EST-04 and EST-05 run in the harness repo's Azure estate job only. A product repo
    # whose estate.yml still switches one on is told where it moved; switched off it loads unchanged.
    # In the harness repo, its `repos:` list (the estate jobs read each product repo) must be owner/name.
    own_estate = Path(config_dir) / "estate.yml"
    from . import estate
    try:
        if not paths.is_central():
            if own_estate.exists():
                out.extend(estate.product_settings_problems(P.load_yaml(own_estate) or {}))
        else:
            out.extend(estate.estate_repos(P.load_yaml(f("estate.yml")) or {})[1])
    except Exception as exc:  # noqa: BLE001 - an unreadable estate.yml is a settings error, never a pass
        out.append(f"estate.yml: {str(exc).strip() or type(exc).__name__}")
    return out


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
    draft: bool = False,
    light: bool = False,
    base_switched_off: set[str] | None = None,
    base_rollout: "P.Rollout | None" = None,
    base_agent_added: str | None = None,
    rollout_only: bool = False,
) -> Verdict:
    """config_dir: the product settings (rollout, suppressions, owners); a file missing there is
    read from central_dir, the harness's own config. checks.yml is read from central_dir only.
    base_switched_off: on a pull request, the checks the base commit's rollout.yml switches off (None:
    not known, a push: this run's own rollout.yml decides). base_rollout: the base commit's modes; a check
    this pull request switches off is judged with its base mode (block when the base cannot be read), and every
    FAIL is decided with the base mode too (the stricter outcome counts) unless rollout_only (4.0.0-beta.6)."""
    now = now or datetime.now(timezone.utc)
    central_dir = central_dir or _central_for(config_dir)

    def f(name: str) -> Path:
        own = config_dir / name
        return own if own.exists() else central_dir / name
    v = Verdict(workflow=workflow, event=event, today="", exit_code=EXIT_CONFIG, overall="CONFIG_ERROR", tiers=tiers,
                generated_at=now.strftime("%Y-%m-%dT%H:%M:%SZ"))
    try:
        added = agentadded.load_central(central_dir)       # D14: what self-improvement added (harness config only)
        if base_agent_added is not None:
            # FIX7-4: an entry's added never moves (the harness repo's pull requests; base_agent_added: the
            # registry text at the base commit).
            moved = agentadded.added_moved(base_agent_added, (central_dir / agentadded.FILE_NAME).read_text(encoding="utf-8")
                                           if (central_dir / agentadded.FILE_NAME).is_file() else None)
            if moved:
                raise P.PolicyError("; ".join(moved))
        registry = P.load_registry(central_dir / "checks.yml")
        # refuses what the lock table does not allow; the registry's warn_until dates give unlisted checks their mode
        rollout = P.load_rollout(f("rollout.yml"), now, agent_added=added, registry=registry)
        today = rollout.today(now)
        v.today = today.isoformat()
        sup = P.load_suppressions(f("suppressions.yml"), today)
        baseline_errors = P.check_baselines(P.load_yaml(f("rollout.yml")), today, repo_root or config_dir.parent.parent)
        expected = registry.expected(workflow, event, tiers)
        off_by_tier = registry.off_by_tier(workflow, event, tiers)
        off_problems = P.switched_off_problems(rollout, registry)
        if off_problems:
            raise P.RolloutError(off_problems)
    except P.PolicyError as exc:
        v.errors.extend(getattr(exc, "problems", None) or [str(exc)])
        return v

    stale_skips = [f"skip allowlist entry for {cid} expired on {d}" for cid, d in registry.skip_allowlist.items() if d < today]
    # owners.yml (role name -> owner) is display only, but a file that cannot be read is a settings
    # error like the others: HX-POLICY blocks, decided with the verdict (3.3.1, G10), never an error
    # added after a PASS.
    try:
        role_owners = P.load_owners(config_dir / "owners.yml")
        owner_errors = []
    except P.PolicyError as exc:
        role_owners, owner_errors = {}, [str(exc)]
    v.policy_errors = (sup.errors + baseline_errors + stale_skips + settings_problems(config_dir, f, today)
                       + owner_errors)
    v.expiring_soon = sup.expiring_soon

    owners = registry.owners(workflow)
    owned = owned_layout(results_dir) and bool(owners)
    rejected: dict[str, str] = {}
    if owned:
        # The verdict job's layout: one folder per job artifact, each check only from its own job.
        results, read_errors = read_owned(results_dir, owners, digests, rejected)
    elif digests is not None and owners:
        # The verdict job passed the job seals, but the results are not one folder per job (a
        # download that put a single artifact flat, say): ownership and seals cannot be checked, so
        # nothing is read and HX-RESULTS blocks. Never fall back to reading files by name.
        results, read_errors = {}, [f"result files are not in one folder per job ({RESULTS_ARTIFACT}<job>/) in {Path(results_dir).name}/: "
                                    "ownership and seals cannot be checked, so no result is read (the verdict job's download "
                                    "steps must put each job's artifact in its own folder)"]
    else:
        results, read_errors = read_dir(results_dir)
    # 4.0.0-beta.7: a beta check never feeds a verdict, so its result in a gate artifact is refused (HX-RESULTS).
    read_errors = refuse_beta(results, read_errors, registry.beta_ids())
    v.errors.extend(read_errors)
    if owned and findings_dir:
        # Findings are display only, but each is attributed through its job's artifact folder name
        # alone. A file anywhere else cannot be attributed: an error, never dropped or guessed.
        v.errors.extend(stray_findings(Path(findings_dir), set(owners.values())))

    def findings_for(cid: str):
        if owned and findings_dir and owners.get(cid):
            return read_findings(Path(findings_dir) / f"{FINDINGS_ARTIFACT}{owners[cid]}", cid)
        return read_findings(findings_dir, cid)
    if results:
        any_r = next(iter(results.values()))
        v.run_id, v.commit = any_r.run_id, any_r.commit

    if base_rollout is not None:
        # R2: the same agent-added registry on both sides, whatever the caller passed; only rollout.yml differs.
        base_rollout = replace(base_rollout, agent_added=dict(rollout.agent_added),
                               registry_until=dict(rollout.registry_until))
        v.rollout_only = bool(rollout_only)
        if base_rollout.unreadable:
            v.base_rollout_error = base_rollout.unreadable[:300]
    shown_gates: dict[str, P.Gate] = {}
    pending_locked: list[dict] = []
    pending_window: list[dict] = []
    switched_off = rollout.switched_off()
    for c in expected:
        r = results.get(c.id)
        gate = rollout.gate(c.id)
        self_off = ""
        if gate.kind == "off":
            if base_switched_off is not None and c.id not in base_switched_off:
                # Switched off by this pull request itself: it still runs here, so the change that
                # switches a check off is checked by it, with the mode the base commit gave it (a check
                # that warned there still warns: GATE-7). The switch counts once it is on the base.
                b_gate = base_gate(base_rollout, c.id) if base_rollout is not None else None
                gate = b_gate if b_gate is not None and b_gate.kind != "off" else P.Gate(c.id, "block")
                self_off = (f"enabled: false in this pull request counts from the next one after it merges; checked here "
                            f"with the base commit's mode ({gate.mode_text})")
                change = rollout_change(c.id, gate, switched_off[c.id], today, False)
                if change:
                    v.mode_changes.append(change)
            else:
                v.rows.append(switched_off_row(c, switched_off[c.id]))
                v.not_configured.append(f"{c.id} ({c.name})")
                continue
        outcome, reason = _classify(r, c, gate, today, registry.skip_allowlist)
        change, judged = None, ""
        if base_rollout is not None and not self_off:
            # 4.0.0-beta.6 (R1): decide with the base gate too; the stricter outcome counts. Base off and head on:
            # the head applies at once (R4).
            b_gate = base_gate(base_rollout, c.id)
            if b_gate.kind != "off":
                if not base_rollout.unreadable:
                    change = rollout_change(c.id, b_gate, gate, today, rollout_only)
                    if change:
                        v.mode_changes.append(change)
                if not rollout_only:
                    b_outcome, _ = _classify(r, c, b_gate, today, registry.skip_allowlist)
                    if b_outcome == "BLOCK" and outcome != "BLOCK":
                        outcome, gate = "BLOCK", b_gate
                        judged = b_gate.note if base_rollout.unreadable or c.id in base_rollout.unread else ""
                    elif change and change["applied"] != "head" and not (outcome == "BLOCK" and b_outcome != "BLOCK"):
                        gate = b_gate
                    shown_gates[c.id] = gate
        if draft and workflow == "pr-gate" and r is None and owners.get(c.id) not in DRAFT_JOBS:
            # Skipped on purpose in a draft: shown as not run, never as PASS (the overall is DRAFT).
            outcome, reason = "NOT_RUN", LIGHT_REASON if light else DRAFT_REASON
        if r is None and owners.get(c.id) in rejected:
            # Its job's results were refused (HX-RESULTS): say so, not just "missing". Never a pass,
            # whatever the gate's rollout mode, and no findings are read from that job.
            reason = UNTRUSTED_REASON[rejected[owners[c.id]]]
        row = Row(
            check_id=c.id, name=c.name, owner=c.owner, card=c.card, status=r.status if r else "MISSING",
            outcome=outcome, reason=reason, mode=gate.mode_text,
            passed=r.passed if r else 0, total=r.total if r else 0,
            new_findings=r.new_findings if r else 0, backlog_findings=r.backlog_findings if r else 0,
            window_findings=window_count(r), days_left=gate.days_left(today), severity=c.severity, detail=r.detail if r else "",
            turn_on=c.turn_on, notice=result_notices(r),
        )
        if self_off:
            row.detail = f"{self_off}; {row.detail}".rstrip("; ")
        elif change or judged:
            row.detail = f"{mode_change_detail(change) if change else judged + '; judged block here'}; {row.detail}".rstrip("; ")
        row.page = c.page_on_fail and outcome == "BLOCK" and r is not None and r.status == "FAIL"
        if outcome != "PASS" and r is not None:
            all_found = findings_for(c.id)
            row.findings = all_found[:MAX_REPORT_FINDINGS]
            # PR-02 findings of a locked rule that moves into PR-02-HX on a date, and findings of an
            # agent-added rule in its window (via agent-added, D14). Display only.
            pending_locked += [x for x in all_found if isinstance(x, dict) and x.get("blocks_from")
                               and x.get("via") not in (agentadded.VIA, HARNESS_TEMPLATE_VIA)]
            pending_window += [{**x, "check_id": c.id} for x in all_found if isinstance(x, dict) and x.get("blocks_from")
                               and x.get("via") in (agentadded.VIA, HARNESS_TEMPLATE_VIA)]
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

    # The gate that decided each row, so "blocks soon" counts from the date that judged this run.
    shown = replace(rollout, gates={**rollout.gates, **shown_gates}) if shown_gates else rollout
    v.upcoming_blocks = upcoming_blocks(v.rows, shown, registry, P.load_yaml(f("rollout.yml")), today, workflow)
    v.upcoming_blocks += locked_announcements(pending_locked, today)
    v.upcoming_blocks += window_announcements(pending_window, today)

    pol_outcome = "BLOCK" if v.policy_errors else "PASS"
    v.rows.append(Row(
        check_id=POLICY_CHECK, name="Suppressions, baselines and skip allowlist", owner="[Security owner]",
        card="gate-drift", status="FAIL" if v.policy_errors else "PASS", outcome=pol_outcome,
        reason="; ".join(v.policy_errors)[:500] if v.policy_errors else "ok", mode=rollout.gate(POLICY_CHECK).mode_text,
        passed=0 if v.policy_errors else 1, total=1, new_findings=len(v.policy_errors),
    ))

    expected_ids = {c.id for c in expected}
    v.unexpected = sorted(k for k in results if k not in expected_ids)

    outcomes = [r.outcome for r in v.rows]
    if v.errors:
        # Unreadable, duplicate, refused or changed result files: fail closed.
        tampered = TAMPERED in rejected.values()
        v.rows.append(Row(check_id=RESULTS_CHECK, name="Result files readable and unchanged", owner="[Dev lead]",
                          card="gate-drift", status="FAIL", outcome="BLOCK",
                          reason=RESULTS_TAMPERED if tampered else RESULTS_UNREADABLE, mode=rollout.gate(RESULTS_CHECK).mode_text,
                          detail="; ".join(v.errors)[:500],
                          findings=[{"file": None, "line": None, "message": e[:300]} for e in v.errors[:MAX_REPORT_FINDINGS]]))
        outcomes.append("BLOCK")
    if "BLOCK" in outcomes:
        v.exit_code, v.overall = EXIT_FAIL, "FAIL"
    elif draft:
        # Quick checks found nothing that blocks, but a draft verdict is never a pass.
        v.exit_code, v.overall = EXIT_DRAFT, "DRAFT"
    elif "ERROR" in outcomes:
        v.exit_code, v.overall = EXIT_ERROR, "ERROR"
    elif "BASELINE" in outcomes:
        v.exit_code, v.overall = EXIT_BASELINE, "BASELINE"
    elif not any(o in ("PASS", "WARN") for o in outcomes):
        v.exit_code, v.overall = EXIT_ERROR, "ERROR"  # nothing enabled actually ran
    else:
        v.exit_code, v.overall = EXIT_PASS, "PASS"
    if role_owners:
        for r in v.rows:
            r.owner = P.apply_owners(r.owner, role_owners)
        for g in v.warn_gates:
            g["owner"] = P.apply_owners(str(g.get("owner", "")), role_owners)
    return v


def switched_off_row(c: P.CheckDef, gate: P.Gate) -> Row:
    """The row of a check rollout.yml switches off: listed on every run, never a pass."""
    return Row(check_id=c.id, name=c.name, owner=gate.owner or c.owner, card=c.card, status="NOT_RUN",
               outcome="NOT_CONFIGURED", reason=SWITCHED_OFF, mode=gate.mode_text, severity=c.severity,
               detail=f"Switched off for this repository in rollout.yml (enabled: false) by {gate.owner}: {gate.note}"[:300],
               turn_on=f"Remove `enabled: false` from {c.id} under `gates:` in .harness/rollout.yml")


def stray_findings(findings_dir: Path, jobs: set[str]) -> list[str]:
    """Findings files the verdict cannot attribute to a job: anything outside a
    harness-findings-<job>/ folder of a job that reports checks. [] when the layout is per job."""
    if not findings_dir.is_dir():
        return []
    known = {f"{FINDINGS_ARTIFACT}{j}" for j in jobs}
    bad = sorted(p.relative_to(findings_dir).as_posix() for p in findings_dir.rglob("*")
                 if p.is_file() and p.relative_to(findings_dir).parts[0] not in known)
    if not bad:
        return []
    return [f"findings files outside a job's folder ({FINDINGS_ARTIFACT}<job>/) cannot be attributed to a job: "
            f"{', '.join(bad[:5])}{' and more' if len(bad) > 5 else ''}"]


def _findings_count(r: Row | None) -> int:
    if r is None:
        return 0
    return max(r.new_findings + r.backlog_findings, len(r.findings), 1 if r.status == "FAIL" else 0)


def upcoming_blocks(rows: list[Row], rollout: P.Rollout, registry: P.Registry, rollout_raw: dict, today: date,
                    workflow: str, days: int = FLIP_NOTICE_DAYS) -> list[dict]:
    """What starts blocking within `days`: a warn-until date or a backlog_blocks_from date of a
    pr-gate check, and a dated baseline expiry (HX-POLICY then blocks every pull request).

    In a pr-gate run a gate is listed only when this run has findings it would block (the row
    warns today); the count is how many. Other workflows (the nightly) cannot see pull request
    findings, so they list every pr-gate gate that flips soon, with findings None."""
    out: list[dict] = []
    by_id = {r.check_id: r for r in rows}
    for c in registry.workflows.get("pr-gate", []):
        g = rollout.gate(c.id)
        d = g.flip_date()
        if d is None or g.kind == "warn" or not 0 < (d - today).days <= days:
            continue
        kind = "backlog" if g.kind == "block-new" else "all"
        if workflow == "pr-gate":
            r = by_id.get(c.id)
            if r is None or r.outcome != "WARN":
                continue
            n = r.backlog_findings if kind == "backlog" and r.backlog_findings else _findings_count(r)
        else:
            n = None
        out.append({"kind": "gate", "check_id": c.id, "name": c.name, "date": d.isoformat(), "days_left": (d - today).days,
                    "findings": n, "what": "backlog findings" if kind == "backlog" else "findings", "owner": g.owner or c.owner})
    for name, b in (rollout_raw.get("baselines") or {}).items():
        try:
            exp = P.to_date((b or {}).get("expires"), f"baseline {name}")
        except P.PolicyError:
            continue
        if 0 <= (exp - today).days <= days:
            out.append({"kind": "baseline", "check_id": "HX-POLICY", "name": f"dated baseline {name} ({b.get('file')})",
                        "date": (exp + timedelta(days=1)).isoformat(), "days_left": (exp - today).days + 1, "findings": None,
                        "what": "", "owner": str(b.get("owner") or "")})
    return sorted(out, key=lambda x: (x["days_left"], x["check_id"]))


def locked_announcements(pending: list[dict], today: date) -> list[dict]:
    """"Blocks soon" for PR-02-HX: this run's PR-02 findings of community rules that move into
    PR-02-HX (always blocks) on their locked-rules.yml date. Announced from the release on, not
    only in the last 14 days, so teams have the whole window to fix or except them."""
    by_date: dict[str, int] = {}
    for x in pending:
        try:
            d = P.to_date(x.get("blocks_from"), "blocks_from")
        except P.PolicyError:
            continue
        if d > today:
            by_date[d.isoformat()] = by_date.get(d.isoformat(), 0) + 1
    return [{"kind": "locked", "check_id": "PR-02-HX", "name": "Injection flaws (always blocks)", "date": d,
             "days_left": (date.fromisoformat(d) - today).days, "findings": n, "what": "findings", "owner": "[Security owner]"}
            for d, n in sorted(by_date.items())]


def window_announcements(pending: list[dict], today: date) -> list[dict]:
    """"Blocks soon" for agent-added rules (D14): this run's findings of a rule a self-improvement task
    added, in code that was already there, which warn until the rule's date. Announced on every run, not
    only in the last 14 days, as for the locked rules."""
    by: dict[tuple, int] = {}
    templates: dict[tuple, int] = {}
    for x in pending:
        try:
            d = P.to_date(x.get("blocks_from"), "blocks_from")
        except P.PolicyError:
            continue
        if d > today and x.get("via") == HARNESS_TEMPLATE_VIA:
            # The harness's own Bicep under PR-07 (harness repo, 4.0.0-beta.6): one line per check and date.
            k = (d.isoformat(), str(x.get("check_id") or ""))
            templates[k] = templates.get(k, 0) + 1
        elif d > today:
            k = (d.isoformat(), str(x.get("check_id") or ""), str(x.get("rule") or "?"))
            by[k] = by.get(k, 0) + 1
    return [{"kind": "agent-rule", "check_id": cid, "name": f"agent-added rule {rule}", "rule": rule, "date": d,
             "days_left": (date.fromisoformat(d) - today).days, "findings": n, "what": "existing findings", "owner": "[Dev lead]"}
            for (d, cid, rule), n in sorted(by.items())] + [
        {"kind": "harness-template", "check_id": cid, "name": "the harness's own Bicep", "date": d,
         "days_left": (date.fromisoformat(d) - today).days, "findings": n, "what": "existing findings",
         "owner": "[Security owner]"} for (d, cid), n in sorted(templates.items())]


def upcoming_text(u: dict) -> str:
    """One plain line: "In 13 days (2026-12-28) PR-07-BASICAUTH will block: 2 existing findings"."""
    when = f"In {u['days_left']} day{'s' if u['days_left'] != 1 else ''} ({u['date']})"
    if u.get("kind") == "locked":
        n = u.get("findings") or 0
        return (f"{when} PR-02-HX (injection flaws, always blocks) takes over the Semgrep injection rules (SQL, "
                f"deserialisation, XXE): {n} finding{'s' if n != 1 else ''} in this run will block then, whatever "
                f"PR-02's mode or baseline. Fix {'them' if n != 1 else 'it'}, or add a PR-02-HX suppression "
                f"(python -m harnesslib locked-findings prints the entries)")
    if u.get("kind") == "agent-rule":
        n = u.get("findings") or 0
        return (f"{when} the new rule {u.get('rule')} of {u['check_id']} (added by a self-improvement task) starts to "
                f"block its {n} existing finding{'s' if n != 1 else ''} in this run (they warn until then)")
    if u.get("kind") == "harness-template":
        n = u.get("findings") or 0
        return (f"{when} {u['check_id']} starts to block its {n} existing finding{'s' if n != 1 else ''} in the "
                f"harness's own Bicep (Checkov findings and files it cannot parse; they warn until then)")
    if u["kind"] == "baseline":
        return (f"{when} the {u['name']} expires: HX-POLICY then blocks every pull request until it is renewed "
                f"or the backlog it covers is fixed")
    if u.get("findings") is None:
        return f"{when} {u['check_id']} ({u['name']}) starts to block its {u['what']}"
    return f"{when} {u['check_id']} will block: {u['findings']} existing {u['what']} (this run warns about them)"


@dataclass
class JobStatus:
    exit_code: int  # 0 green (PASS, WARN, NOT_CONFIGURED), 1 a check would block, 2 ERROR, 3 configuration error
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
    elif "ERROR" in outcomes:
        js.exit_code = EXIT_ERROR
    return js
