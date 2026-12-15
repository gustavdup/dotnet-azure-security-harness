"""Gate policy: rollout modes, suppressions, dated baselines and the check registry.

Rollout modes (<settings>/rollout.yml: .harness/rollout.yml, or harness/config/rollout.yml in the
harness repo), per gate:

- `block`                 a FAIL blocks.
- `block-new`             a FAIL with NEW_FINDINGS > 0 blocks. A FAIL that is backlog only
                          (NEW_FINDINGS == 0, BACKLOG_FINDINGS > 0) warns, until the optional
                          `backlog_blocks_from` date, from which it blocks too. A FAIL with
                          no counts at all (the tool broke the build, say) blocks.
- `warn-until:YYYY-MM-DD` a FAIL warns before the date and blocks on and after it.
- `warn`                  a FAIL always warns and never blocks. Needs a `note` saying why. Not
                          allowed for the secrets checks. Listed on every run, the PR comment
                          and the dashboard, so a permanent warning stays visible.

FORCE_BLOCK checks (secrets, key files, the scanner suppression audit) always block, whatever
rollout.yml says: an entry for them, or the `default`, with any other mode is ignored and the
report shows "block (forced)".

"Today" is the calendar date in South African Standard Time (UTC+2, no daylight saving), set
by `timezone_offset_hours`. A gate dated 2027-02-08 blocks from 00:00 SAST on 8 February 2027.
The flip needs no commit: the next run after midnight SAST blocks.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import yaml

MAX_LIFE_DAYS = {"critical": 7, "high": 30, "medium": 90, "low": 180}
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_WARN = re.compile(r"^warn-until:(\d{4}-\d{2}-\d{2})$")
SECRET_CHECKS = {"PR-04"}  # secrets are never excepted (harness/README.md#suppressions)
NEVER_WARN_ONLY = {"PR-04", "PR-04-KEYS"}  # mode `warn` is a configuration error for these
# Always block, whatever rollout.yml says (warn-until, block-new or the default are ignored).
FORCE_BLOCK = NEVER_WARN_ONLY | {"HX-SUPPRESS"}
SEVERITIES = ("critical", "high", "medium", "low")
# Checks whose suppressions the harness applies, and how. Any other check is refused: an entry
# that is accepted but never applied would only look like an exception.
APPLIED = {
    "PR-01": "NuGetAuditSuppress from nuget_advisory_url (harnesslib nuget-props)",
    "PR-01-MED": "NuGetAuditSuppress from nuget_advisory_url (harnesslib nuget-props)",
    "PR-03": "the dependency review action's allow-ghsas (finding: GHSA id)",
    "PR-07": "Checkov failed checks and checkov:skip comments (finding: CHECK_ID, or CHECK_ID:resource)",
    "EST-07": "open GitHub alerts (finding: GHSA id)",
}
NEEDS_ADVISORY_URL = {"PR-01", "PR-01-MED"}


class PolicyError(ValueError):
    """Harness configuration error (exit code 3)."""


def load_yaml(path: Path) -> dict:
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise PolicyError(f"cannot read {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise PolicyError(f"{path}: top level must be a mapping")
    return data


def to_date(value, what: str) -> date:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str) and _DATE.match(value):
        try:
            return date.fromisoformat(value)
        except ValueError as exc:
            raise PolicyError(f"{what}: {value!r} is not a real date") from exc
    raise PolicyError(f"{what}: {value!r} is not a YYYY-MM-DD date")


def today_local(offset_hours: float = 2.0, now: datetime | None = None) -> date:
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    return (now.astimezone(timezone.utc) + timedelta(hours=offset_hours)).date()


# --------------------------------------------------------------------------- rollout


@dataclass
class Gate:
    check_id: str
    kind: str  # block | block-new | warn-until | warn
    until: date | None = None  # warn-until date
    backlog_blocks_from: date | None = None
    owner: str = ""
    note: str = ""
    forced: bool = False  # FORCE_BLOCK: rollout.yml asked for another mode, ignored

    @property
    def mode_text(self) -> str:
        if self.forced:
            return "block (forced; this check always blocks)"
        if self.kind == "warn-until":
            return f"warn-until:{self.until.isoformat()}"
        if self.kind == "warn":
            return "warn (always; never blocks)"
        if self.kind == "block-new" and self.backlog_blocks_from:
            return f"block-new (backlog blocks from {self.backlog_blocks_from.isoformat()})"
        return self.kind

    def flip_date(self) -> date | None:
        return self.until if self.kind == "warn-until" else self.backlog_blocks_from

    def days_left(self, today: date) -> int | None:
        d = self.flip_date()
        return None if d is None else (d - today).days

    def in_warn_mode(self, today: date) -> bool:
        if self.kind == "warn":
            return True
        d = self.flip_date()
        return d is not None and today < d

    def decide(self, status: str, new: int, backlog: int, today: date) -> str:
        """For a FAIL result: 'block' or 'warn'."""
        if status != "FAIL":
            raise ValueError("decide() is for FAIL results only")
        if self.kind == "block":
            return "block"
        if self.kind == "warn":
            return "warn"
        if self.kind == "warn-until":
            return "warn" if today < self.until else "block"
        # block-new
        if new > 0:
            return "block"
        if backlog > 0:
            if self.backlog_blocks_from and today >= self.backlog_blocks_from:
                return "block"
            return "warn"
        return "block"


@dataclass
class Rollout:
    offset_hours: float
    gates: dict[str, Gate]
    default: Gate

    def gate(self, check_id: str) -> Gate:
        g = self.gates.get(check_id) or Gate(check_id, self.default.kind, self.default.until)
        if check_id in FORCE_BLOCK and (g.kind != "block" or g.forced):
            # Secrets, key files and the suppression audit must always be able to block.
            return Gate(check_id, "block", owner=g.owner, note=g.note, forced=g.kind != "block" or g.forced)
        return g

    def today(self, now: datetime | None = None) -> date:
        return today_local(self.offset_hours, now)


def parse_mode(check_id: str, raw) -> Gate:
    if not isinstance(raw, dict):
        raw = {"mode": raw}
    mode = str(raw.get("mode", "")).strip()
    g = Gate(check_id=check_id, kind="", owner=str(raw.get("owner", "")), note=str(raw.get("note", "")))
    if mode in ("block", "block-new"):
        g.kind = mode
    elif mode == "warn":
        if check_id in NEVER_WARN_ONLY:
            raise PolicyError(f"rollout {check_id}: mode warn is not allowed for secrets checks; they must be able to block")
        if not g.note.strip():
            raise PolicyError(f"rollout {check_id}: mode warn needs a note saying why this check never blocks")
        g.kind = "warn"
    else:
        m = _WARN.match(mode)
        if not m:
            raise PolicyError(f"rollout {check_id}: mode must be block, block-new, warn or warn-until:YYYY-MM-DD, not {mode!r}")
        g.kind, g.until = "warn-until", to_date(m.group(1), f"rollout {check_id}")
    if raw.get("backlog_blocks_from") is not None:
        if g.kind != "block-new":
            raise PolicyError(f"rollout {check_id}: backlog_blocks_from only applies to block-new")
        g.backlog_blocks_from = to_date(raw["backlog_blocks_from"], f"rollout {check_id} backlog_blocks_from")
    return g


def load_rollout(path: Path) -> Rollout:
    data = load_yaml(path)
    gates_raw = data.get("gates") or {}
    if not isinstance(gates_raw, dict):
        raise PolicyError("rollout.yml: 'gates' must be a mapping")
    gates = {cid: parse_mode(cid, raw) for cid, raw in gates_raw.items()}
    default = parse_mode("default", data.get("default", "block"))
    return Rollout(float(data.get("timezone_offset_hours", 2)), gates, default)


# --------------------------------------------------------------------------- suppressions


@dataclass
class Suppression:
    id: str
    check: str
    finding: str
    reason: str
    owner: str
    expires: date
    severity: str = ""
    created: date | None = None
    approved_by: str = ""
    nuget_advisory_url: str = ""


@dataclass
class PolicyFindings:
    errors: list[str] = field(default_factory=list)  # each one fails the gate
    expiring_soon: list[dict] = field(default_factory=list)  # for the report and dashboard
    active: list[Suppression] = field(default_factory=list)


REQUIRED = ("id", "check", "finding", "reason", "owner", "severity", "created", "expires")


def load_suppressions(path: Path, today: date, soon_days: int = 14) -> PolicyFindings:
    """Validate suppressions.yml. Expired or invalid entries become errors (they fail the gate)."""
    data = load_yaml(path)
    entries = data.get("suppressions")
    if entries is None:
        entries = []
    if not isinstance(entries, list):
        raise PolicyError("suppressions.yml: 'suppressions' must be a list")
    out = PolicyFindings()
    seen: set[str] = set()
    for n, e in enumerate(entries, 1):
        where = f"suppressions.yml entry {n}"
        if not isinstance(e, dict):
            out.errors.append(f"{where}: not a mapping")
            continue
        missing = [k for k in REQUIRED if not str(e.get(k) or "").strip()]
        if missing:
            out.errors.append(f"{where} ({e.get('id', '?')}): missing {', '.join(missing)}")
            continue
        sid = str(e["id"])
        where = f"suppression {sid}"
        if sid in seen:
            out.errors.append(f"{where}: duplicate id")
            continue
        seen.add(sid)
        try:
            expires = to_date(e["expires"], f"{where} expires")
            created = to_date(e["created"], f"{where} created")
        except PolicyError as exc:
            out.errors.append(str(exc))
            continue
        s = Suppression(
            id=sid, check=str(e["check"]), finding=str(e["finding"]), reason=str(e["reason"]),
            owner=str(e["owner"]), expires=expires, severity=str(e.get("severity") or "").lower(),
            created=created, approved_by=str(e.get("approved_by") or ""),
            nuget_advisory_url=str(e.get("nuget_advisory_url") or ""),
        )
        if s.check in SECRET_CHECKS:
            out.errors.append(f"{where}: secrets are never excepted; rotate the secret instead")
            continue
        if s.check not in APPLIED:
            out.errors.append(
                f"{where}: the harness does not apply suppressions for {s.check}; fix the finding, or for PR-02 "
                f"backlog use a dated baseline (rollout.yml baselines). Suppressions apply to "
                f"{', '.join(sorted(APPLIED))} only")
            continue
        if s.severity not in SEVERITIES:
            out.errors.append(f"{where}: severity must be one of {', '.join(SEVERITIES)}, not {s.severity!r}")
            continue
        if s.check in NEEDS_ADVISORY_URL and not s.nuget_advisory_url:
            out.errors.append(f"{where}: a {s.check} suppression needs nuget_advisory_url (the advisory link NuGet Audit "
                              f"reports); without it nothing is suppressed")
            continue
        if s.created > s.expires:
            out.errors.append(f"{where}: created {s.created} is after expires {s.expires}")
            continue
        if s.approved_by and s.approved_by == s.owner:
            # A text compare: role names ("[Dev lead]", "[Security owner]") count as different even
            # when owners.yml maps both to the same person (harness/README.md#suppressions).
            out.errors.append(f"{where}: approver must not be the owner")
        if s.severity in MAX_LIFE_DAYS and (s.expires - s.created).days > MAX_LIFE_DAYS[s.severity]:
            out.errors.append(
                f"{where}: a {s.severity} exception may last at most {MAX_LIFE_DAYS[s.severity]} days "
                f"({s.created} to {s.expires})"
            )
        if s.expires < today:
            out.errors.append(f"{where} ({s.check} {s.finding}) expired on {s.expires}; owner {s.owner}")
            continue
        days = (s.expires - today).days
        if days <= soon_days:
            out.expiring_soon.append({"id": s.id, "check": s.check, "finding": s.finding, "owner": s.owner,
                                      "expires": s.expires.isoformat(), "days_left": days})
        out.active.append(s)
    return out


def check_baselines(data: dict, today: date, root: Path) -> list[str]:
    """Dated backlog baselines from rollout.yml `baselines:`. Expired or missing ones are errors."""
    errors = []
    for name, b in (data.get("baselines") or {}).items():
        if not isinstance(b, dict) or not b.get("file") or not b.get("expires"):
            errors.append(f"baseline {name}: needs file and expires")
            continue
        try:
            exp = to_date(b["expires"], f"baseline {name}")
        except PolicyError as exc:
            errors.append(str(exc))
            continue
        if exp < today:
            errors.append(f"baseline {name} ({b['file']}) expired on {exp}; owner {b.get('owner', '?')}")
        if not (root / b["file"]).exists():
            errors.append(f"baseline {name}: file {b['file']} is missing")
    return errors


# --------------------------------------------------------------------------- check registry


@dataclass
class CheckDef:
    id: str
    name: str
    owner: str
    card: str = ""
    requires: str = ""  # "", "code_security", "secret_protection"
    events: tuple = ()  # empty = every event
    optional: bool = False  # may report NOT_CONFIGURED (estate modules)
    page_on_fail: bool = False
    severity: str = "high"
    turn_on: str = ""  # optional checks: how to switch it on (shown in "Not running in this repo")
    job: str = ""  # pr-gate: the only job whose results artifact may carry this check


@dataclass
class Registry:
    workflows: dict[str, list[CheckDef]]
    skip_allowlist: dict[str, date]

    def expected(self, workflow: str, event: str, tiers: dict[str, bool]) -> list[CheckDef]:
        if workflow not in self.workflows:
            raise PolicyError(f"checks.yml: unknown workflow {workflow!r}")
        out = []
        for c in self.workflows[workflow]:
            if c.requires == "central":
                if tiers.get("central") is False:   # a product repo's run: the harness's own tests run in its repo
                    continue
            elif c.requires and not tiers.get(c.requires, False):
                continue
            if c.events and event not in c.events:
                continue
            out.append(c)
        return out

    def off_by_tier(self, workflow: str, event: str, tiers: dict[str, bool]) -> list[CheckDef]:
        """Checks this workflow would run for this event, but whose paid tier is off in this repo."""
        return [c for c in self.workflows.get(workflow, [])
                if c.requires and c.requires != "central" and not tiers.get(c.requires, False)
                and (not c.events or event in c.events)]

    def owners(self, workflow: str) -> dict[str, str]:
        """check id -> the job that owns its result (checks.yml `job`), for one workflow."""
        return {c.id: c.job for c in self.workflows.get(workflow, []) if c.job}

    def find(self, check_id: str) -> CheckDef | None:
        for checks in self.workflows.values():
            for c in checks:
                if c.id == check_id:
                    return c
        return None


def load_registry(path: Path) -> Registry:
    data = load_yaml(path)
    wfs: dict[str, list[CheckDef]] = {}
    for wf, body in (data.get("workflows") or {}).items():
        checks = []
        for c in (body or {}).get("checks") or []:
            if not isinstance(c, dict) or not c.get("id") or not c.get("owner"):
                raise PolicyError(f"checks.yml {wf}: every check needs an id and an owner")
            if c.get("requires", "") not in ("", "code_security", "secret_protection", "central"):
                raise PolicyError(f"checks.yml {c['id']}: unknown requires {c.get('requires')!r}")
            checks.append(CheckDef(
                id=str(c["id"]), name=str(c.get("name", c["id"])), owner=str(c["owner"]),
                card=str(c.get("card", "")), requires=str(c.get("requires", "")),
                events=tuple(c.get("events") or ()), optional=bool(c.get("optional", False)),
                page_on_fail=bool(c.get("page_on_fail", False)), severity=str(c.get("severity", "high")),
                turn_on=str(c.get("turn_on", "")), job=str(c.get("job", "")),
            ))
        ids = [c.id for c in checks]
        if len(ids) != len(set(ids)):
            raise PolicyError(f"checks.yml {wf}: duplicate check ids")
        wfs[wf] = checks
    allow = {}
    for e in data.get("skip_allowlist") or []:
        if not isinstance(e, dict) or not e.get("check") or not e.get("expires") or not e.get("reason"):
            raise PolicyError("checks.yml skip_allowlist: each entry needs check, reason and expires")
        allow[str(e["check"])] = to_date(e["expires"], f"skip_allowlist {e['check']}")
    return Registry(wfs, allow)


def tiers_from_env(env: dict) -> dict[str, bool]:
    def on(name: str) -> bool:
        return str(env.get(name, "")).strip().lower() in ("true", "on", "1", "yes")

    from . import paths
    # central: this run is the harness repo itself (or embedded), so the harness's own checks
    # (requires: central, for example HX-SELFTEST) are expected. False in a product repo's run.
    return {"secret_protection": on("HARNESS_SECRET_PROTECTION"), "code_security": on("HARNESS_CODE_SECURITY"),
            "central": paths.is_central()}


# --------------------------------------------------------------------------- owners (owners.yml)


def load_owners(path: Path) -> dict[str, str]:
    """Role name -> owner ("[Dev lead]" -> "@octo" or "@org/team"), from owners.yml written by
    repo-baseline init. Missing file: {} (the role names are shown as they are)."""
    if not Path(path).exists():
        return {}
    data = load_yaml(path) or {}
    owners = data.get("owners") or {}
    if not isinstance(owners, dict):
        raise PolicyError("owners.yml: owners must be a mapping of role to owner")
    return {str(k): str(v) for k, v in owners.items() if v}


def apply_owners(text: str, owners: dict[str, str]) -> str:
    for role, who in owners.items():
        text = text.replace(role, who)
    return text
