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

The lock table (harness/README.md#rollout-dates) limits what rollout.yml may ask for:

- LOCKED checks always block: `block` only.
- NEW_ALWAYS_BLOCKS checks (class b) take `block` or `block-new` only: new findings always block,
  existing ones (a dated baseline, a suppression, an accepted access entry) may wait.
- Every other check is free, within two limits: a `warn-until` date at most MAX_WARN_DAYS ahead,
  and permanent `warn` only for PERMANENT_WARN_OK.
- A `backlog_blocks_from` date, and every dated baseline's `expires`, is at most MAX_WARN_DAYS
  ahead too (3.3.1). block-new with no date stays allowed: PR-09, WF-02, GH-ACCESS and HX-VERSIONS
  use it on purpose, and a dated baseline ends the backlog of PR-02, PR-07 and WF-02.
- `default` must be `block`.

Per-check on and off (4.0.0, TODO row 8): `gates: {<id>: {enabled: false, owner, note}}` switches one
check off for this repo. Its row stays on every run ("Not running in this repo", never a pass) with
the owner and the note. Never (never_off_why()) for the secrets, workflow hardening and build checks, every
LOCKED and NEW_ALWAYS_BLOCKS check, and the harness's own HX-* checks. An unknown or planned id is
refused too, and so is any check that may neither warn for ever (PERMANENT_WARN_OK) nor is
optional: off is never weaker than the lock table allows (switched_off_problems()).

From 3.3.0 a value the table does not allow is a configuration error (exit 3, the verdict is
CONFIG_ERROR and blocks), with the line to write instead. 3.2.x ran such values as a "forced" mode
with a note; that transition is over. Rollout.validate() checks the whole file in one go.

"Today" is the calendar date in a fixed UTC offset (no daylight saving), set
by `timezone_offset_hours`. A gate dated 2027-02-08 blocks from 00:00 local time on 8 February 2027.
The flip needs no commit: the next run after local midnight blocks.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import yaml

MAX_LIFE_DAYS = {"critical": 7, "high": 30, "medium": 90, "low": 180}
# Checks whose exceptions may last longer than their severity allows (3.3.0 owner decision): a PR-05
# entry is one method that may be called without a login, a design decision reviewed once a year.
MAX_LIFE_DAYS_BY_CHECK = {"PR-05": 365}


def max_life_days(check: str, severity: str) -> int | None:
    """The longest an exception may last, created to expires (None: no limit for this severity)."""
    return MAX_LIFE_DAYS_BY_CHECK.get(check, MAX_LIFE_DAYS.get(severity))
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_WARN = re.compile(r"^warn-until:(\d{4}-\d{2}-\d{2})$")
SECRET_CHECKS = {"PR-04"}  # secrets are never excepted (harness/README.md#suppressions)
NEVER_WARN_ONLY = {"PR-04", "PR-04-KEYS"}  # mode `warn` is a configuration error for these (as in 3.1.x)
# The lock table (harness/README.md#rollout-dates). One place; Rollout.validate() enforces it.
# LOCKED: always block, whatever rollout.yml says. WF-01 is the gate-integrity part of the workflow
# guard (WF-02 is its hygiene part). EST-01, AW-HEARTBEAT, GH-BASELINE, EST-06 and EST-07 page or
# guard the gate: a WARN outcome is never sent, so a warn mode there would silence them (EST-06 and
# EST-07 locked in 3.3.1, R2-331-5). GH-GATEPROOF (3.3.1, G1, F-NEW-1, F-NEW-2): a merge without a
# real gate run is the gate being bypassed, never a warning. 3.4.0 (the estate jobs): EST-01-ESTATE and
# AW-HEARTBEAT-ESTATE are the estate halves of EST-01 and AW-HEARTBEAT; EST-08 (the log exports the
# Entra and Azure alerts read), EST-09 (an estate component no watch covers) and HX-RELEASE (a
# harness release that is not what it claims) are silent gaps when they only warn.
LOCKED = frozenset({"PR-04", "PR-04-KEYS", "HX-SUPPRESS", "HX-RESULTS", "HX-POLICY", "PR-02-HX", "EST-01",
                    "AW-HEARTBEAT", "GH-BASELINE", "WF-01", "EST-06", "EST-07", "GH-GATEPROOF",
                    "EST-01-ESTATE", "AW-HEARTBEAT-ESTATE", "EST-08", "EST-09", "HX-RELEASE",
                    # 4.0.0 (F0): HX-BOTPR is the control that keeps an agent pull request from weakening
                    # the gate; HX-SELFIMPROVE fails on misuse (a go-ahead from someone not allowed, agent
                    # activity while switched off, a merge by a harness identity). Neither may warn.
                    "HX-BOTPR", "HX-SELFIMPROVE"})
# Class (b), new findings always block: modes block or block-new only. GH-ACCESS (3.3.1, R2-331-5): a
# new admin, write key, webhook, app or runner always blocks; only its warn-level entries (a read
# collaborator, reported as backlog) may warn, so rollout.yml can never mute a new writer. GH-ORG
# (3.4.0) is the same for the organisation: a new owner or organisation app always blocks.
NEW_ALWAYS_BLOCKS = frozenset({"PR-01", "PR-03", "PR-05", "PR-06-SEC", "PR-07", "WF-02", "GH-ACCESS", "GH-ORG"})
# The only checks that may warn for ever (mode `warn`, no date). Advisory-grade checks whose fix is
# often outside the team's hands (an SDK band, a moderate advisory, analyser noise, the optional
# estate modules) or that have no security meaning on their own (unit tests).
# block-new on these needs backlog_blocks_from (3.3.1 F-07): their scope backlog has no baseline to end it.
BACKLOG_NEEDS_DATE = frozenset({"PR-01", "PR-07"})
PERMANENT_WARN_OK = frozenset({"PR-09", "PR-01-MED", "PR-01-CA", "PR-06", "EST-04", "EST-05",
                               # 4.0.0 (F0): reports for people, never a reason to stop a merge (plan 5).
                               "HX-COVERAGE", "HX-FLAKY"})
MAX_WARN_DAYS = 90
# 4.0.0: the mode of a new check a repo's rollout.yml does not list yet (Rollout.gate).
UNLISTED_4_0 = {
    "HX-COVERAGE": ("warn", "Coverage drift is a report for people (default when unlisted)"),
    "HX-FLAKY": ("warn", "Flaky tests are a report for people (default when unlisted)"),
    "PR-01-JS": ("block-new", "npm and yarn audit: runtime findings block, build-only ones warn (default when unlisted)"),
    "PR-11": ("block-new", "Licences: denied and copyleft in shipped packages block, the rest warns (default when unlisted)"),
}
# 4.0.0-beta.5 (SI-off C2): a new check that warns first when a repo's rollout.yml does not list it yet:
# warn-until the date (8 weeks from its release), then it blocks like any unlisted check.
UNLISTED_DATED = {
    "PR-07-DOCKER": (date(2027, 2, 18), "Dockerfiles and compose files: warns until the date, then blocks (default when unlisted)"),
}
# 4.0.0 (N4, TODO row 8): the checks `enabled: false` may never switch off. The three locked classes
# (secrets, workflow hardening, the build), plus every check that must always block or whose new
# findings always block, and the harness's own HX-* checks (their health is the gate's health).
OFF_LOCKED_CLASSES = {
    "secrets": frozenset({"PR-04", "PR-04-KEYS"}),
    "workflow hardening": frozenset({"WF-01", "WF-02", "HX-SUPPRESS", "HX-BOTPR"}),
    "the build": frozenset({"PR-01", "PR-01-CA"}),
}


def never_off_why(check_id: str) -> str:
    """'' when `enabled: false` may switch this check off, else why not."""
    for cls, ids in OFF_LOCKED_CLASSES.items():
        if check_id in ids:
            return f"it is one of the {cls} checks, which are never switched off"
    if check_id in LOCKED:
        return "it always blocks (lock table)"
    if check_id in NEW_ALWAYS_BLOCKS:
        return "its new findings always block (lock table)"
    if check_id.startswith("HX-"):
        return "it is one of the harness's own checks"
    return ""


def lock_refuses_warn(check_id: str) -> str:
    """'' when the lock table lets this check warn until a date, else why not (4.0.0-beta.7: a registry
    `warn_until` on such a check is refused, and Rollout.gate never applies one)."""
    if check_id in LOCKED:
        return "it always blocks (lock table)"
    if check_id in NEW_ALWAYS_BLOCKS:
        return "its new findings always block (lock table)"
    return ""
# Baselines whose expiry may be at most MAX_WARN_DAYS ahead: every baseline the harness reads (3.3.1, G7;
# 3.2.0 capped only `workflows`).
CAPPED_BASELINES = frozenset({"workflows", "checkov", "semgrep"})
SEVERITIES = ("critical", "high", "medium", "low")
# Checks whose suppressions the harness applies, and how. Any other check is refused: an entry
# that is accepted but never applied would only look like an exception.
APPLIED = {
    "PR-01": "NuGetAuditSuppress from nuget_advisory_url (harnesslib nuget-props)",
    "PR-01-MED": "NuGetAuditSuppress from nuget_advisory_url (harnesslib nuget-props)",
    "PR-03": "the dependency review action's allow-ghsas (finding: GHSA id)",
    "PR-07": "Checkov failed checks and checkov:skip comments (finding: CHECK_ID, or CHECK_ID:resource)",
    "EST-07": "GitHub alerts (finding: the GHSA id of a Dependabot alert, open or dismissed; code-scanning:<alert number> "
              "for a dismissed code scanning alert; secret-scanning:<alert number> for a secret scanning alert resolved "
              "other than as revoked)",
    "PR-02-HX": "Semgrep findings by fingerprint (finding: the 24-character fingerprint harnesslib locked-findings prints)",
    "PR-01-CA": "security analyser warnings, and the pragma, SuppressMessage, NoWarn or severity line that silences them "
                "(finding: CAxxxx, or CAxxxx:path/in/repo)",
    "PR-05": "methods that may be called without a login; the login allowlist file mirrors them (finding: Namespace.Class.Method)",
    "PR-04-KEYS": "a key file guard.yml key_file_allowlist lets through, one per line (finding: the file's repo path)",
    "PR-06-SEC": "security tests or security test projects allowed to disappear since the base commit "
                 "(finding: Class.Method, or the project name)",
    "PR-06": "unit test projects allowed to disappear since the base commit (finding: the project name)",
    # 4.0.0 (N4, TODO row 59): a false positive from a community Semgrep rule (PR-02) had no route. One
    # finding by fingerprint, as PR-02-HX, approved by someone else; a locked rule's finding is never
    # covered by a PR-02 entry (only by a PR-02-HX one).
    "PR-02": "Semgrep community rule findings by fingerprint (finding: the 24-character fingerprint of one finding, "
             "suppress_fingerprint in the PR-02 findings); never a locked rule's finding",
    # 4.0.0 (N1's request): npm and yarn advisories, by GHSA id; harnesslib js-audit applies them.
    "PR-01-JS": "npm and yarn audit advisories (finding: the GHSA id, harnesslib js-audit)",
    # 4.0.0 (N3's request): one package's licence finding; harnesslib licences applies them.
    "PR-11": "licence findings (finding: nuget:<id> or npm:<name>, optionally @<version>; harnesslib licences)",
    # 4.0.0-beta.5 (SI-off C2): Dockerfile and compose findings; harnesslib container-scan applies them.
    "PR-07-DOCKER": "Checkov Dockerfile checks and the harness compose rules (finding: the rule id, e.g. CKV_DOCKER_3 or "
                    "COMPOSE-PRIVILEGED, or RULE:path/in/repo for one file; harnesslib container-scan)",
}
# Checks whose exceptions need approved_by, someone other than the owner (as PR-02-HX, which checks it
# with its fingerprint rules). A removed security test or test project (3.3.1, G6, F-NEW-5, owner
# decision 3) blocks unless someone else approved its removal.
NEEDS_APPROVER = {"PR-04-KEYS", "PR-06-SEC", "PR-06", "PR-02", "PR-01-JS", "PR-11"}
# PR-02-HX is locked: an exception names one finding (rule, file and the code on its line, so an
# edit to the line ends it), says what reduces the risk, is approved by someone else and lasts at
# most 30 days (high) or 7 days (critical).
FINGERPRINT_CHECKS = {"PR-02-HX"}
_FINGERPRINT = re.compile(r"^[0-9a-f]{24}$")
# The key prefix fingerprint_suppressions() gives PR-02 entries in its combined map, so the Semgrep
# parser applies each entry to its own check only (a PR-02 entry never covers a PR-02-HX finding).
PR02_KEY = "PR-02:"
NEEDS_ADVISORY_URL = {"PR-01", "PR-01-MED"}



class PolicyError(ValueError):
    """Harness configuration error (exit code 3)."""


class RolloutError(PolicyError):
    """rollout.yml values the lock table refuses. `problems`: one line per value, each with its fix
    (the verdict lists them one by one, so no fix is cut off)."""

    def __init__(self, problems: list[str]):
        self.problems = [f"rollout.yml {p} (harness/README.md#rollout-dates)" for p in problems]
        super().__init__("; ".join(self.problems))


def load_yaml(path: Path) -> dict:
    """A settings file. A key written twice in one mapping is refused (SEC10-4): PyYAML would keep the
    last copy, so one added line could silently replace a value set above it."""
    from .weaken import strict_load          # the reader HX-BOTPR uses (agent-locked); never a crash (#322 N4)
    try:
        data = strict_load(Path(path).read_text(encoding="utf-8"))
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


def today_local(offset_hours: float = 0.0, now: datetime | None = None) -> date:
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
    asked: str = ""  # the mode rollout.yml asked for, as written

    @property
    def mode_text(self) -> str:
        if self.kind == "off":
            return "off (enabled: false)"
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
        if self.kind == "off":
            raise ValueError("a check switched off (enabled: false) is never decided")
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


def _asked(g: Gate) -> str:
    if g.asked:
        return g.asked
    if g.kind == "warn-until" and g.until:
        return f"warn-until:{g.until.isoformat()}"
    return g.kind


@dataclass
class Rollout:
    offset_hours: float
    gates: dict[str, Gate]
    default: Gate
    # 4.0.0-beta.7: check id -> the `warn_until` date checks.yml (or a core fragment) gives it. Unlisted, such a
    # check is warn-until that date (Rollout.gate). Read from the harness's own registry, never a repo's settings.
    registry_until: dict = field(default_factory=dict)
    # 4.0.0-beta.6: only on the base side of a pull request (parse_base_rollout). unread: check id -> why its
    # entry did not parse; unreadable: why the whole file could not be read. Either way the check is
    # judged block there (fail closed).
    unread: dict = field(default_factory=dict)
    unreadable: str = ""

    def switched_off(self) -> dict[str, Gate]:
        """check id -> its gate, for every check rollout.yml switches off (enabled: false)."""
        return {cid: g for cid, g in self.gates.items() if g.kind == "off"}

    def gate(self, check_id: str) -> Gate:
        """The mode the gate runs with. load_rollout() has already refused anything the lock table
        does not allow (validate()), so this only fills in the defaults."""
        own = self.gates.get(check_id)
        if own is None and check_id == "WF-02":
            # New in 3.2.0: block-new when not listed, so its dated baseline works without a rollout
            # change. With no baseline every finding is new and blocks.
            own = Gate("WF-02", "block-new", owner="[Dev lead]", note="Workflow hygiene")
        if own is None and check_id == "GH-ACCESS":
            # New in 3.3.0, so no older rollout.yml lists it: block-new, so new high access entries
            # (NEW_FINDINGS) block and warn-level ones (BACKLOG_FINDINGS, a read collaborator) warn.
            own = Gate("GH-ACCESS", "block-new", owner="[Security owner]", note="Access drift")
        if own is None and check_id in UNLISTED_4_0:
            # New in 4.0.0, so no older rollout.yml lists them: the reports warn (plan 5), and the npm
            # and licence checks block new findings only (block would also block build-only packages
            # and unknown licences, which are backlog).
            kind, note = UNLISTED_4_0[check_id]
            own = Gate(check_id, kind, owner="[Dev lead]", note=note)
        if own is None and check_id in UNLISTED_DATED:
            until, note = UNLISTED_DATED[check_id]
            own = Gate(check_id, "warn-until", until=until, owner="[Dev lead]", note=note)
        if own is None and check_id in self.registry_until and not lock_refuses_warn(check_id):
            # 4.0.0-beta.7: a core check whose registry entry carries warn_until (load_registry and load_rollout cap
            # it; `graduate` sets one when a person graduates a beta check). A rollout.yml line wins; the lock table
            # wins over all. No owner here: the check's own owner is shown.
            d = self.registry_until[check_id]
            own = Gate(check_id, "warn-until", until=d,
                       note=f"checks.yml warn_until: warns until {d.isoformat()}, then blocks (default when unlisted)")
        if own is None:
            return Gate(check_id, "block")
        return own

    def validate(self, today: date) -> None:
        """Refuse every value the lock table does not allow, all at once, each with its fix.
        Raises PolicyError (a configuration error: exit 3, the verdict blocks)."""
        problems = []
        if self.default.kind != "block":
            problems.append(f"default: asks {_asked(self.default)}; a check not listed always blocks. "
                            "Write `default: block` and list each gate that may warn under `gates:`")
        for g in self.gates.values():
            why = gate_problem(g, today)
            if why:
                problems.append(why)
        if problems:
            raise RolloutError(problems)

    def today(self, now: datetime | None = None) -> date:
        return today_local(self.offset_hours, now)


def gate_problem(g: Gate, today: date) -> str:
    """'' when the lock table allows this gate's mode, else what is wrong and the line to write."""
    cid = g.check_id
    if g.kind == "off":
        why = never_off_why(cid) if cid != "default" else "a check not listed always runs"
        if why:
            return (f"{cid}: asks enabled: false; {cid} can never be switched off: {why}. Remove `enabled: false` "
                    f"(a warn window, where the lock table allows one, is the way to wait)")
        return ""
    cap = today + timedelta(days=MAX_WARN_DAYS)
    asked = _asked(g) + (f" with backlog_blocks_from {g.backlog_blocks_from.isoformat()}" if g.backlog_blocks_from else "")
    if cid in LOCKED:
        if g.kind == "block" and not g.backlog_blocks_from:
            return ""
        fix = f"{cid} always blocks. Write `{cid}: {{ mode: block }}`"
        if cid == "PR-02-HX":
            fix += ("; the dated Semgrep baseline no longer covers PR-02-HX: an exception is a PR-02-HX "
                    "suppression (harnesslib locked-findings)")
        elif cid == "WF-01":
            fix += ("; it no longer carries to WF-02: list `WF-02: { mode: block-new }` and baseline the "
                    "existing findings (harnesslib wf-baseline)")
        elif cid in SECRET_CHECKS:
            fix += "; a leaked secret is rotated, never excepted"
        elif cid == "PR-04-KEYS":
            fix += ("; a committed key is rotated and removed. A file that holds no secret is allowed by path: a "
                    "guard.yml key_file_allowlist line with a PR-04-KEYS suppression")
        return f"{cid}: asks {asked}; {fix}"
    if g.backlog_blocks_from and g.backlog_blocks_from > cap:
        # 3.3.1 (G7): a backlog date is a warn window too. A date in the past simply blocks.
        return (f"{cid}: asks {asked}; backlog may warn at most {MAX_WARN_DAYS} days ahead. Write "
                f"`{cid}: {{ mode: block-new, backlog_blocks_from: {cap.isoformat()} }}` or an earlier date "
                "(renew it with a reviewed change)")
    if cid in BACKLOG_NEEDS_DATE and g.kind == "block-new" and not g.backlog_blocks_from:
        # 3.3.1 F-07: the strays outside the scan (project_outside_solution, bicep_outside_infra_dir) are
        # in no baseline, so without a date nothing ends their warning.
        return (f"{cid}: asks block-new without backlog_blocks_from; files outside the scan would warn for ever. Write "
                f"`{cid}: {{ mode: block-new, backlog_blocks_from: {cap.isoformat()} }}` or an earlier date, "
                f"or `{cid}: {{ mode: block }}`")
    if cid in NEW_ALWAYS_BLOCKS:
        if g.kind in ("block", "block-new"):
            return ""
        d = min(g.until, cap) if g.kind == "warn-until" else cap
        if cid == "GH-ACCESS":
            return (f"{cid}: asks {asked}; new findings always block for {cid}. Write `{cid}: {{ mode: block-new }}` "
                    "and record an existing entry in accepted-access.yml (owner, approver, expiry)")
        return (f"{cid}: asks {asked}; new findings always block for {cid}. Write "
                f"`{cid}: {{ mode: block-new, backlog_blocks_from: {d.isoformat()} }}` and record the existing findings "
                "in a dated baseline or a suppression")
    if g.kind == "warn-until" and g.until > cap:
        return (f"{cid}: asks {asked}; a warn window may reach at most {MAX_WARN_DAYS} days ahead. Write "
                f"`{cid}: {{ mode: \"warn-until:{cap.isoformat()}\" }}` or an earlier date (renew it with a reviewed change)")
    if g.kind == "warn" and cid not in PERMANENT_WARN_OK:
        return (f"{cid}: asks warn; only {', '.join(sorted(PERMANENT_WARN_OK))} may warn for ever. Write "
                f"`{cid}: {{ mode: \"warn-until:{cap.isoformat()}\" }}` (at most {MAX_WARN_DAYS} days ahead) or an earlier date")
    return ""


def parse_mode(check_id: str, raw) -> Gate:
    if not isinstance(raw, dict):
        raw = {"mode": raw}
    mode = str(raw.get("mode", "")).strip()
    g = Gate(check_id=check_id, kind="", owner=str(raw.get("owner", "")), note=str(raw.get("note", "")), asked=mode)
    if "enabled" in raw:
        enabled = raw["enabled"]
        if not isinstance(enabled, bool):
            raise PolicyError(f"rollout {check_id}: enabled is true or false, not {enabled!r}")
        if enabled is False:
            # 4.0.0 (TODO row 8): switched off for this repo, visibly. Who decided and why are required.
            if mode or raw.get("backlog_blocks_from") is not None:
                raise PolicyError(f"rollout {check_id}: enabled: false takes no mode or backlog_blocks_from (the check does not run)")
            if not g.owner.strip() or not g.note.strip():
                raise PolicyError(f"rollout {check_id}: enabled: false needs an owner and a note saying why this check "
                                  "does not fit this repo")
            g.kind, g.asked = "off", "enabled: false"
            return g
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


def switched_off_problems(rollout: Rollout, registry: "Registry") -> list[str]:
    """A check rollout.yml switches off that checks.yml does not run (an unknown id, or one that is
    planned and runs nowhere yet): refused, so a typo never looks like a switch that works."""
    out = []
    for cid in sorted(rollout.switched_off()):
        c = registry.find(cid)
        if c is None:
            out.append(f"{cid}: asks enabled: false; no check has this id (checks.yml). Fix the id or remove the entry")
        elif c.planned:
            out.append(f"{cid}: asks enabled: false; {cid} does not run yet (planned in checks.yml). Remove the entry")
        elif not never_off_why(cid) and cid not in PERMANENT_WARN_OK and not c.optional:
            # Off is weaker than a permanent warn: only a check that may warn for ever, or one that is
            # optional anyway, may be switched off. Any other waits with a dated warn window.
            out.append(f"{cid}: asks enabled: false; only a check that may warn for ever "
                       f"({', '.join(sorted(PERMANENT_WARN_OK))}) or an optional check may be switched off. Write "
                       f"`{cid}: {{ mode: \"warn-until:YYYY-MM-DD\" }}` (at most {MAX_WARN_DAYS} days ahead) where the lock "
                       "table allows it, or fix the findings")
    return out


def load_rollout(path: Path, now: datetime | None = None, registry: "Registry | None" = None) -> Rollout:
    """Parse and validate rollout.yml. A value the lock table does not allow raises PolicyError
    (validate(), with "today" from `now`, the run's clock). registry: the check registry whose core
    `warn_until` dates give unlisted checks their mode (None: the harness's own checks.yml; a missing file
    gives none)."""
    data = load_yaml(path)
    gates_raw = data.get("gates") or {}
    if not isinstance(gates_raw, dict):
        raise PolicyError("rollout.yml: 'gates' must be a mapping")
    gates = {cid: parse_mode(cid, raw) for cid, raw in gates_raw.items()}
    default = parse_mode("default", data.get("default", "block"))
    try:
        offset = float(data.get("timezone_offset_hours", 0))
    except (TypeError, ValueError):
        raise PolicyError("rollout.yml: timezone_offset_hours must be a number of hours (-12 to 14)") from None
    if not -12 <= offset <= 14:
        # "Today" decides every date (suppression expiry, warn windows, locked-rule dates): a real
        # UTC offset only, so the file cannot move the policy date by years.
        raise PolicyError(f"rollout.yml: timezone_offset_hours {offset:g} is not a real UTC offset (-12 to 14)")
    if registry is None:
        from . import paths
        central = paths.central_config() / "checks.yml"
        registry = load_registry(central) if central.is_file() else None
    r = Rollout(offset, gates, default, registry_until=registry.warn_until() if registry is not None else {})
    today = r.today(now)
    if registry is not None:
        problems = registry_date_problems(registry, today)
        if problems:
            raise PolicyError("; ".join(problems))
    r.validate(today)
    return r


def registry_date_problems(registry: "Registry", today: date) -> list[str]:
    """4.0.0-beta.7: the registry's warn_until dates against the run's clock. A date may reach at most
    MAX_WARN_DAYS ahead of today (as a rollout.yml warn-until), and `added` is never later than tomorrow, so
    the cap from `added` cannot be moved by a far-future `added`. Both only get easier as days pass, so a
    released registry never starts failing later."""
    out = []
    cap = today + timedelta(days=MAX_WARN_DAYS)
    for c in sorted((c for cs in registry.workflows.values() for c in cs if c.warn_until is not None), key=lambda c: c.id):
        if c.added is not None and c.added > today + timedelta(days=1):
            out.append(f"checks.yml {c.id}: added {c.added.isoformat()} is in the future; added is the day the check was "
                       "added. Write that day")
        if c.warn_until > cap:
            out.append(f"checks.yml {c.id}: warn_until {c.warn_until.isoformat()} is more than {MAX_WARN_DAYS} days ahead. "
                       f"Write `warn_until: {cap.isoformat()}` or an earlier date (renew it with a reviewed change)")
    return out


def parse_base_rollout(raw, registry_until: dict | None = None) -> Rollout:
    """4.0.0-beta.6: the base commit's rollout.yml (a mapping, already read) as a Rollout, for judging a pull
    request with the base modes too. Parsed, never validated: a base value the newer lock table would refuse
    still counts, so an upgrade is not stopped by it (the head is validated). registry_until: check id -> the
    registry's warn_until date, the same registry the head uses (aggregate copies the head's onto the base), so
    both sides resolve unlisted checks with the same code. An entry
    that does not parse is recorded in `unread`; a file that is not a mapping, or `gates` that is not one, sets
    `unreadable`."""
    r = Rollout(0.0, {}, Gate("default", "block"), registry_until=dict(registry_until or {}))
    if not isinstance(raw, dict):
        r.unreadable = "rollout.yml: top level must be a mapping"
        return r
    gates_raw = raw.get("gates") or {}
    if not isinstance(gates_raw, dict):
        r.unreadable = "rollout.yml: 'gates' must be a mapping"
        return r
    for cid, g in gates_raw.items():
        try:
            r.gates[str(cid)] = parse_mode(str(cid), g)
        except (PolicyError, TypeError, ValueError) as exc:
            r.unread[str(cid)] = str(exc) or type(exc).__name__
    return r


def looser(base: Gate, head: Gate, today: date) -> bool:
    """True when the head gate lets some FAIL through (warn) that the base gate blocks, today or on any later
    date (4.0.0-beta.6, for the notice; the verdict itself compares outcomes). Decided by outcomes, not by a
    rank of mode names: block-new and warn-until are not ordered. Off (enabled: false) on the head is looser
    than any mode; off on the base is never looser."""
    if base.kind == "off":
        return False
    if head.kind == "off":
        return True
    days = {today} | {d for d in (base.flip_date(), head.flip_date()) if d is not None and d >= today}
    for d in days:
        for new, backlog in ((1, 0), (0, 1), (0, 0)):
            if base.decide("FAIL", new, backlog, d) == "block" and head.decide("FAIL", new, backlog, d) == "warn":
                return True
    return False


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
    compensating_control: str = ""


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
            created=created, approved_by=str(e.get("approved_by") or "").strip(),
            nuget_advisory_url=str(e.get("nuget_advisory_url") or ""),
            compensating_control=str(e.get("compensating_control") or "").strip(),
        )
        if s.check in SECRET_CHECKS:
            out.errors.append(f"{where}: secrets are never excepted; rotate the secret instead")
            continue
        if s.check not in APPLIED:
            out.errors.append(
                f"{where}: the harness does not apply suppressions for {s.check}; fix the finding. Suppressions apply to "
                f"{', '.join(sorted(APPLIED))} only")
            continue
        if s.severity not in SEVERITIES:
            out.errors.append(f"{where}: severity must be one of {', '.join(SEVERITIES)}, not {s.severity!r}")
            continue
        if s.check in NEEDS_ADVISORY_URL and not s.nuget_advisory_url:
            out.errors.append(f"{where}: a {s.check} suppression needs nuget_advisory_url (the advisory link NuGet Audit "
                              f"reports); without it nothing is suppressed")
            continue
        if s.check in FINDING_SHAPE:
            problem = FINDING_SHAPE[s.check](s.finding)
            if problem:
                out.errors.append(f"{where}: {problem}")
                continue
        if s.check in NEEDS_APPROVER and not s.approved_by:
            # An exception approved by someone other than the owner, as for PR-02-HX (the owner check
            # follows below for every entry).
            out.errors.append(f"{where}: a {s.check} suppression needs approved_by (someone other than the owner)")
            continue
        if s.check in FINGERPRINT_CHECKS:
            problem = fingerprint_suppression_problem(s)
            if problem:
                out.errors.append(f"{where}: {problem}")
                continue
        if s.created > today:
            out.errors.append(f"{where}: created {s.created} is in the future; use the day the entry is added")
            continue
        if s.created > s.expires:
            out.errors.append(f"{where}: created {s.created} is after expires {s.expires}")
            continue
        if s.approved_by and s.approved_by.casefold() == s.owner.strip().casefold():
            # A text compare: role names ("[Dev lead]", "[Security owner]") count as different even
            # when owners.yml maps both to the same person (harness/README.md#suppressions).
            out.errors.append(f"{where}: approver must not be the owner")
            continue   # 3.3.0 final fix R1-M3: an invalid entry is never active, whoever reads `active`
        life = max_life_days(s.check, s.severity)
        if life is not None and (s.expires - s.created).days > life:
            what = f"a {s.check}" if s.check in MAX_LIFE_DAYS_BY_CHECK else f"a {s.severity}"
            out.errors.append(f"{where}: {what} exception may last at most {life} days ({s.created} to {s.expires})")
            continue
        if s.expires < today:
            out.errors.append(f"{where} ({s.check} {s.finding}) expired on {s.expires}; owner {s.owner}")
            continue
        days = (s.expires - today).days
        if days <= soon_days:
            out.expiring_soon.append({"id": s.id, "check": s.check, "finding": s.finding, "owner": s.owner,
                                      "expires": s.expires.isoformat(), "days_left": days})
        out.active.append(s)
    return out


_CA_FINDING = re.compile(r"^(?P<id>CA\d{4})(?::(?P<path>[^\s:][^:]*))?$")
_METHOD_FINDING = re.compile(r"^[A-Za-z_]\w*(\.[A-Za-z_][\w`]*)+$")


def ca_finding_problem(finding: str) -> str:
    """'' when a PR-01-CA suppression's finding is `CAxxxx` or `CAxxxx:repo/relative/file`."""
    m = _CA_FINDING.match(finding.strip())
    if not m:
        return f"a PR-01-CA suppression names one analyser rule, `CAxxxx` or `CAxxxx:path/in/repo`, not {finding[:60]!r}"
    p = m.group("path")
    if p and (p.startswith("/") or ".." in p.replace("\\", "/").split("/") or "*" in p):
        return f"a PR-01-CA suppression path is one repo-relative file (no leading /, no .., no *), not {p!r}"
    return ""


def method_finding_problem(finding: str) -> str:
    """'' when a PR-05 suppression's finding is one method, Namespace.Class.Method."""
    if not _METHOD_FINDING.match(finding.strip()):
        return f"a PR-05 suppression names one method, Namespace.Class.Method, not {finding[:60]!r}"
    return ""


def key_path_finding_problem(finding: str) -> str:
    """'' when a PR-04-KEYS suppression's finding is one repo-relative file path."""
    f = finding.strip()
    if not f or f.startswith("/") or "\\" in f or ".." in f.split("/") or "*" in f or any(ord(c) < 32 for c in f):
        return f"a PR-04-KEYS suppression names one repo-relative file (no leading /, no .., no *), not {finding[:60]!r}"
    return ""


def community_fingerprint_problem(finding: str) -> str:
    """'' when a PR-02 suppression's finding is one finding's 24-character fingerprint."""
    if not _FINGERPRINT.match(finding.strip()):
        return (f"a PR-02 suppression names one finding by its fingerprint (24 hex characters, the finding's "
                f"suppress_fingerprint), not {finding[:40]!r}; nosemgrep comments and rule-wide exclusions are not applied")
    return ""


def ghsa_finding_problem(finding: str) -> str:
    """'' when a PR-01-JS suppression's finding is one GHSA id (jsaudit.finding_problem, the rule
    harnesslib js-audit applies; imported here, not at the top, as jsaudit imports this module)."""
    from . import jsaudit
    return jsaudit.finding_problem(finding)


def package_finding_problem(finding: str) -> str:
    """'' when a PR-11 suppression's finding is one package (licences.finding_problem, the rule harnesslib
    licences applies; imported here, not at the top, as licences imports this module)."""
    from . import licences
    return licences.finding_problem(finding)


# check -> finding validator ('' when the finding is well formed).
FINDING_SHAPE = {"PR-01-CA": ca_finding_problem, "PR-05": method_finding_problem, "PR-04-KEYS": key_path_finding_problem,
                 "PR-02": community_fingerprint_problem, "PR-01-JS": ghsa_finding_problem, "PR-11": package_finding_problem}


def key_files_allowed(active) -> dict[str, str]:
    """Repo path -> suppression id, from the active PR-04-KEYS suppressions. A key_file_allowlist line
    lets a file through only when one of these names it (3.3.0 final fix R1-M2, as M33 for PR-05)."""
    return {s.finding.strip(): s.id for s in active if s.check == "PR-04-KEYS"}


def fingerprint_suppression_problem(s: Suppression) -> str:
    """A PR-02-HX exception: one finding by fingerprint, high or critical, approved by someone other
    than the owner, with the compensating control written down. '' when it is valid."""
    if not _FINGERPRINT.match(s.finding.strip()):
        return (f"a {s.check} suppression names one finding by its fingerprint (24 hex characters, from "
                f"harnesslib locked-findings), not {s.finding[:40]!r}")
    if s.severity not in ("critical", "high"):
        return f"a {s.check} suppression must be severity high (at most 30 days) or critical (7 days), not {s.severity!r}"
    if not s.approved_by:
        return f"a {s.check} suppression needs approved_by (someone other than the owner)"
    if not s.compensating_control:
        return f"a {s.check} suppression needs compensating_control: what reduces the risk until it is fixed"
    return ""


def fingerprint_suppressions(active: list[Suppression], check: str | None = None) -> dict[str, str]:
    """fingerprint -> suppression id. With `check`: that check's active entries, keyed by the bare
    fingerprint. Without (what the Semgrep parser takes): PR-02-HX entries by the bare fingerprint and
    PR-02 entries as PR02_KEY + fingerprint, so each applies to its own check only."""
    if check is not None:
        return {s.finding.strip(): s.id for s in active if s.check == check}
    out = {s.finding.strip(): s.id for s in active if s.check == "PR-02-HX"}
    out.update({PR02_KEY + s.finding.strip(): s.id for s in active if s.check == "PR-02"})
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
        if name in CAPPED_BASELINES and exp > today + timedelta(days=MAX_WARN_DAYS):
            errors.append(f"baseline {name}: expires {exp} is more than {MAX_WARN_DAYS} days ahead; set a date by "
                          f"{(today + timedelta(days=MAX_WARN_DAYS)).isoformat()} (renew it with a reviewed change)")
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
    # Display fields (3.3.0, checks.yml): the plain title people read (falls back to the id), what
    # it protects against, the tool behind it, its group in the comment and whether it is one of the
    # harness's own health checks (collapsed unless failing). Display only; never decide an outcome.
    title: str = ""
    protects: str = ""
    tool: str = ""
    group: str = ""
    internal: bool = False
    # 4.0.0 (F0): registered, not yet written by any workflow step. Registry.expected() leaves it out
    # (so a missing result never blocks) and the generated tables and the guide leave it out. The id
    # still counts as taken: unique across workflows, valid in the lock table and in rollout.yml.
    planned: bool = False
    # 4.0.0-beta.7 (the beta group). stage: core (checks.yml and harness/config/checks.d/, the verdict reads
    # them) or beta (a beta root's checks.d/, never expected by any verdict; the folder decides, never the
    # field). mode: the pr-gate mode that runs it, light (the quick checks: light and full gate) or full (full
    # gate only); beta is always full. warn_until: core only, at most MAX_WARN_DAYS after `added`; an unlisted
    # check is warn-until that date (Rollout.gate). added, issue, runner: required on beta (runner: module,
    # semgrep or checkov), added also with warn_until.
    stage: str = "core"
    mode: str = "full"
    warn_until: date | None = None
    added: date | None = None
    issue: int | None = None
    runner: str = ""


# Workflow-level keys in checks.yml (3.4.0, Part B). scope: repo runs in every product repo; estate
# runs once, in the harness repo. azure_read: the one workflow whose checks log in with the
# read-only estate identity. Every workflow section must carry all four.
WORKFLOW_SCOPES = ("repo", "estate")
WORKFLOW_META_KEYS = ("file", "scope", "reusable", "azure_read")
# 4.0.0-beta.7 (the beta group, plan J1, J2). Add-only fragment folders, one check per file named <id>.yml:
# core fragments in CORE_FRAGMENTS next to checks.yml (people only), beta fragments in BETA_FRAGMENTS under
# each beta root (BETA_ROOTS, relative to the harness folder; a team copy adds team/beta later). A fragment
# never changes an existing check, a workflow section or skip_allowlist; the folder decides the stage.
CORE_FRAGMENTS = "checks.d"
# 4.0.0-beta.7 (PR D): a graduated beta rule check's window, one file per graduated check (load_rule_windows).
RULE_WINDOWS = "rules.d"
# The D14 registry (4.0.0-beta.4 to beta.6), retired with no read-only release (plan J6): present, a configuration error.
RETIRED_AGENT_ADDED = "agent-added.yml"
BETA_ROOTS = ("beta",)
BETA_FRAGMENTS = "checks.d"
STAGES = ("core", "beta")
# The shape of a fragment's id (every shipped id matches), and the verdict's own row ids, which no check may take
# (aggregate.POLICY_CHECK and RESULTS_CHECK; a test keeps them equal). Ids are unique ignoring case.
FRAGMENT_ID = re.compile(r"^[A-Za-z0-9]+(-[A-Za-z0-9]+)*$")
FRAGMENT_ID_MAX = 40
RESERVED_IDS = frozenset({"HX-POLICY", "HX-RESULTS"})
MODES = ("light", "full")
BETA_RUNNERS = ("module", "semgrep", "checkov")
# The keys of one check entry (checks.yml and fragments alike); a fragment refuses any other key.
CHECK_KEYS = frozenset({"id", "name", "owner", "card", "requires", "events", "optional", "page_on_fail", "severity",
                        "turn_on", "job", "title", "protects", "tool", "group", "internal", "planned",
                        "stage", "mode", "warn_until", "added", "issue", "runner"})
# Keys only a beta entry carries, and keys a beta entry never carries (it is never part of a gate workflow).
BETA_ONLY_KEYS = ("runner",)
BETA_REFUSED_KEYS = ("warn_until", "job", "requires", "events", "optional", "page_on_fail", "planned", "turn_on")


@dataclass
class Registry:
    workflows: dict[str, list[CheckDef]]
    skip_allowlist: dict[str, date]
    # workflow key -> {file, scope, reusable, azure_read} (checks.yml)
    meta: dict[str, dict] = field(default_factory=dict)
    # 4.0.0-beta.7: beta checks by id (beta roots, plan J1). Kept apart from `workflows`, so no verdict, owner
    # map, table or agent instructions block ever sees one; only the beta run (later) reads them.
    beta: dict[str, CheckDef] = field(default_factory=dict)
    # check id -> the fragment file it came from (core and beta fragments; checks.yml entries are not listed)
    sources: dict[str, str] = field(default_factory=dict)

    def beta_ids(self) -> frozenset:
        return frozenset(self.beta)

    def warn_until(self) -> dict[str, date]:
        """check id -> warn_until, for every core check that has one (Rollout.registry_until)."""
        return {c.id: c.warn_until for cs in self.workflows.values() for c in cs if c.warn_until is not None}

    def workflow_of(self, check_id: str) -> str | None:
        """The one workflow key whose section lists this check id (None: no workflow)."""
        for wf, checks in self.workflows.items():
            if any(c.id == check_id for c in checks):
                return wf
        return None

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
            if c.planned:
                continue
            out.append(c)
        return out

    def planned(self) -> list[str]:
        """Ids registered with planned: true (4.0.0): not expected by any aggregator yet."""
        return [c.id for cs in self.workflows.values() for c in cs if c.planned]

    def off_by_tier(self, workflow: str, event: str, tiers: dict[str, bool]) -> list[CheckDef]:
        """Checks this workflow would run for this event, but whose paid tier is off in this repo."""
        return [c for c in self.workflows.get(workflow, [])
                if c.requires and c.requires != "central" and not tiers.get(c.requires, False) and not c.planned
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


def load_registry(path: Path, beta_roots: "list[Path] | None" = None) -> Registry:
    """The check registry: checks.yml, then the core fragments next to it (CORE_FRAGMENTS), then the beta
    fragments of each beta root (4.0.0-beta.7). beta_roots: folders holding a BETA_FRAGMENTS folder (None: each
    BETA_ROOTS folder of the harness folder, when checks.yml sits in its config/ folder). Every problem is a
    PolicyError (a configuration error) that names the file and what to write instead."""
    path = Path(path)
    retired = path.parent / RETIRED_AGENT_ADDED
    if retired.exists() or retired.is_symlink():
        # 4.0.0-beta.7 (plan J6): the D14 registry is gone, with no read-only release.
        raise PolicyError(f"{retired.parent.name}/{RETIRED_AGENT_ADDED}: this file is retired (4.0.0-beta.7) and is no longer "
                          "read. An agent's new check or rule is a beta check under harness/beta/ and only warns until a "
                          f"person graduates it (python -m harnesslib.graduate): a graduated check's window is `warn_until` "
                          f"in harness/config/{CORE_FRAGMENTS}/<ID>.yml, a graduated rule's is in harness/config/{RULE_WINDOWS}/"
                          "<ID>.yml, and a code scanning hold is an entry in harness/config/scan-holds.yml. Delete the file")
    data = load_yaml(path)
    wfs: dict[str, list[CheckDef]] = {}
    meta: dict[str, dict] = {}
    seen: dict[str, str] = {}
    for wf, body in (data.get("workflows") or {}).items():
        m = _workflow_meta(wf, body or {})
        if m:
            meta[wf] = m
        checks = []
        for c in (body or {}).get("checks") or []:
            if not isinstance(c, dict) or not c.get("id") or not c.get("owner"):
                raise PolicyError(f"checks.yml {wf}: every check needs an id and an owner")
            checks.append(_check_def(c, f"checks.yml {c['id']}", "core"))
        ids = [c.id for c in checks]
        if len(ids) != len(set(ids)):
            raise PolicyError(f"checks.yml {wf}: duplicate check ids")
        for cid in ids:
            # One owner per result (3.4.0): a check listed in two workflows would be expected, and
            # reported, twice, once per job, which is what the split by scope removes.
            if cid in seen:
                raise PolicyError(f"checks.yml: {cid} is listed in both {seen[cid]} and {wf}; a check belongs to one "
                                  "workflow (give the second one its own id)")
            seen[cid] = wf
        wfs[wf] = checks
    allow = {}
    for e in data.get("skip_allowlist") or []:
        if not isinstance(e, dict) or not e.get("check") or not e.get("expires") or not e.get("reason"):
            raise PolicyError("checks.yml skip_allowlist: each entry needs check, reason and expires")
        allow[str(e["check"])] = to_date(e["expires"], f"skip_allowlist {e['check']}")
    reg = Registry(wfs, allow, meta)
    where = {cid: f"checks.yml ({wf})" for cid, wf in seen.items()}
    for f in _fragment_files(path.parent / CORE_FRAGMENTS):
        c, wf = _fragment(f, "core", set(wfs))
        _add_once(c, f, where)
        wfs[wf].append(c)
        reg.sources[c.id] = str(f)
    if beta_roots is None:
        beta_roots = [path.parent.parent / r for r in BETA_ROOTS] if path.parent.name == "config" else []
    for root in beta_roots:
        if Path(root).is_symlink():
            raise PolicyError(f"{root}: a beta root must be a plain folder, not a link")
        for f in _fragment_files(Path(root) / BETA_FRAGMENTS):
            c, _ = _fragment(f, "beta", set(wfs))
            _add_once(c, f, where)
            reg.beta[c.id] = c
            reg.sources[c.id] = str(f)
    return reg


def _check_def(c: dict, at: str, stage: str) -> CheckDef:
    """One check entry (checks.yml or a fragment) as a CheckDef, after the checks every entry has."""
    if c.get("requires", "") not in ("", "code_security", "secret_protection", "central"):
        raise PolicyError(f"{at}: unknown requires {c.get('requires')!r}")
    if "internal" in c and not isinstance(c["internal"], bool):
        raise PolicyError(f"{at}: internal must be true or false, not {c['internal']!r}")
    if "planned" in c and c["planned"] is not True:
        raise PolicyError(f"{at}: planned is true or left out, not {c['planned']!r}")
    ev = c.get("events")
    if ev is not None and (not isinstance(ev, list) or not all(isinstance(x, str) for x in ev)):
        raise PolicyError(f"{at}: events must be a list of event names, not {ev!r}")
    asked = c.get("stage", stage)
    if asked not in STAGES:
        raise PolicyError(f"{at}: stage must be core or beta, not {asked!r}")
    if asked != stage:
        # Plan J2: the folder decides the stage, so a promotion is always a file move (graduate), never one field.
        if stage == "core":
            raise PolicyError(f"{at}: stage: beta, but checks.yml and harness/config/{CORE_FRAGMENTS}/ hold core checks "
                              f"only. A beta check is its own file in harness/beta/{BETA_FRAGMENTS}/<id>.yml")
        raise PolicyError(f"{at}: stage: {asked}, but a file under a beta root is a beta check. Write `stage: beta`; a "
                          f"person graduates a check to core by moving it to harness/config/{CORE_FRAGMENTS}/")
    mode = c.get("mode", "full")
    if mode not in MODES:
        raise PolicyError(f"{at}: mode must be light or full, not {mode!r}")
    added = to_date(c["added"], f"{at} added") if c.get("added") is not None else None
    issue = c.get("issue")
    if issue is not None and (isinstance(issue, bool) or not isinstance(issue, int) or issue <= 0):
        raise PolicyError(f"{at}: issue must be an issue number, not {issue!r}")
    runner = c.get("runner", "")
    if stage == "beta":
        for k in BETA_REFUSED_KEYS:
            if k in c:
                why = ("a beta check never blocks, so it has no warn window; a person sets one when graduating it"
                       if k == "warn_until" else "a beta check runs in the beta run only, never in a gate workflow")
                raise PolicyError(f"{at}: {k} is not allowed on a beta check ({why}). Remove `{k}`")
        if "mode" not in c or mode != "full":
            raise PolicyError(f"{at}: a beta check runs in the full gate only. Write `mode: full`")
        if "stage" not in c:
            raise PolicyError(f"{at}: a file under a beta root says what it is. Write `stage: beta`")
        missing = [k for k in ("added", "issue", "runner") if c.get(k) in (None, "")]
        if missing:
            raise PolicyError(f"{at}: a beta check needs {', '.join(missing)} (added: the day it was added; issue: the "
                              f"issue it came from; runner: one of {', '.join(BETA_RUNNERS)})")
        if runner not in BETA_RUNNERS:
            raise PolicyError(f"{at}: runner must be one of {', '.join(BETA_RUNNERS)}, not {runner!r}")
    else:
        for k in BETA_ONLY_KEYS:
            if k in c:
                raise PolicyError(f"{at}: {k} is only for a beta check (harness/beta/{BETA_FRAGMENTS}/). Remove `{k}`")
    until = None
    if c.get("warn_until") is not None:
        cid = str(c.get("id"))
        until = to_date(c["warn_until"], f"{at} warn_until")
        why = lock_refuses_warn(cid)
        if why:
            raise PolicyError(f"{at}: warn_until is not allowed for {cid}: {why}. Remove `warn_until`")
        if added is None:
            raise PolicyError(f"{at}: warn_until needs added (the day the check was added); the window is at most "
                              f"{MAX_WARN_DAYS} days from it")
        cap = added + timedelta(days=MAX_WARN_DAYS)
        if until > cap:
            raise PolicyError(f"{at}: warn_until {until.isoformat()} is more than {MAX_WARN_DAYS} days after added "
                              f"{added.isoformat()}. Write `warn_until: {cap.isoformat()}` or an earlier date")
    return CheckDef(
        id=str(c["id"]), name=str(c.get("name", c["id"])), owner=str(c["owner"]),
        card=str(c.get("card", "")), requires=str(c.get("requires", "")),
        events=tuple(c.get("events") or ()), optional=bool(c.get("optional", False)),
        page_on_fail=bool(c.get("page_on_fail", False)), severity=str(c.get("severity", "high")),
        turn_on=str(c.get("turn_on", "")), job=str(c.get("job", "")),
        title=str(c.get("title") or c["id"]), protects=str(c.get("protects") or ""),
        tool=str(c.get("tool") or ""), group=str(c.get("group") or ""),
        internal=c.get("internal") is True, planned=c.get("planned") is True,
        stage=stage, mode=str(mode), warn_until=until, added=added, issue=issue, runner=str(runner or ""),
    )


def _fragment_files(folder: Path) -> list[Path]:
    """The fragment files of one checks.d folder, sorted ([] when the folder does not exist). Anything but a
    plain <name>.yml file in it is refused, so a file is never skipped without a word."""
    if folder.is_symlink():
        raise PolicyError(f"{folder}: must be a plain folder of <id>.yml files, not a link")
    if not folder.exists():
        return []
    if not folder.is_dir():
        raise PolicyError(f"{folder}: must be a plain folder of <id>.yml files")
    out = []
    for f in sorted(folder.iterdir()):
        if f.is_symlink() or not f.is_file() or f.suffix != ".yml":
            raise PolicyError(f"{f}: a {folder.name}/ folder holds plain <id>.yml files only (one check per file). "
                              "Move or remove this entry")
        out.append(f)
    return out


def fragment_entries(folder: Path) -> list[dict]:
    """The raw entries of one core fragment folder, sorted by file, each with its `workflow` (checktable reads
    these; load_registry has already refused a bad one)."""
    out = []
    for f in _fragment_files(Path(folder)):
        out.append(dict(load_yaml(f)))
    return out


def _fragment(f: Path, stage: str, workflows: set) -> tuple[CheckDef, str]:
    """One fragment file: (the check, its workflow key; '' for beta)."""
    doc = load_yaml(f)
    at = f"{f.parent.parent.name}/{f.parent.name}/{f.name}"
    bad = sorted(set(map(str, doc)) - CHECK_KEYS - {"workflow"})
    if bad:
        hint = (" (a fragment adds one check; workflow sections and skip_allowlist stay in checks.yml)"
                if set(bad) & {"workflows", "skip_allowlist", "checks", "version", *WORKFLOW_META_KEYS} else "")
        raise PolicyError(f"{at}: unknown key(s) {', '.join(bad)}{hint}. A fragment is one check entry")
    if not doc.get("id") or not doc.get("owner"):
        raise PolicyError(f"{at}: a check needs an id and an owner")
    raw_id = doc["id"]
    if not isinstance(raw_id, str) or not FRAGMENT_ID.match(raw_id) or len(raw_id) > FRAGMENT_ID_MAX:
        raise PolicyError(f"{at}: id must be letters and digits in parts joined by single hyphens (like PR-02-HX), at "
                          f"most {FRAGMENT_ID_MAX} characters, not {raw_id!r}")
    if raw_id.upper() in RESERVED_IDS:
        raise PolicyError(f"{at}: {raw_id} is one of the verdict's own rows ({', '.join(sorted(RESERVED_IDS))}). Give "
                          "the check its own id")
    cid = raw_id
    if f.stem != cid:
        raise PolicyError(f"{at}: the file is named after its check. Rename it to {cid}.yml")
    wf = ""
    if stage == "core":
        wf = str(doc.get("workflow") or "")
        if wf not in workflows:
            raise PolicyError(f"{at}: workflow must name a workflow section of checks.yml "
                              f"({', '.join(sorted(workflows))}), not {doc.get('workflow')!r}")
    elif "workflow" in doc:
        raise PolicyError(f"{at}: workflow is not allowed on a beta check (it runs in the beta run only). Remove `workflow`")
    entry = {k: v for k, v in doc.items() if k != "workflow"}
    return _check_def(entry, at, stage), wf


def _add_once(c: CheckDef, f: Path, where: dict) -> None:
    """Add-only: a fragment never redefines a check that checks.yml or an earlier fragment has."""
    twin = next((k for k in where if k.lower() == c.id.lower()), None)
    if twin is not None:
        same = "" if twin == c.id else f" (as {twin}; ids are unique ignoring case)"
        raise PolicyError(f"{f.parent.parent.name}/{f.parent.name}/{f.name}: {c.id} is already defined in {where[twin]}"
                          f"{same}; a fragment adds a new check and never changes one (give it a new id)")
    where[c.id] = f"{f.parent.parent.name}/{f.parent.name}/{f.name}"


def _workflow_meta(wf: str, body: dict) -> dict:
    """{file, scope, reusable, azure_read} of one checks.yml workflow section ({} when none is given,
    for a test's small registry). Given partly or with a wrong type: a configuration error."""
    given = {k: body[k] for k in WORKFLOW_META_KEYS if k in body}
    if not given:
        return {}
    missing = [k for k in WORKFLOW_META_KEYS if k not in given]
    if missing:
        raise PolicyError(f"checks.yml {wf}: missing {', '.join(missing)} (every workflow section names "
                          f"{', '.join(WORKFLOW_META_KEYS)})")
    if given["scope"] not in WORKFLOW_SCOPES:
        raise PolicyError(f"checks.yml {wf}: scope must be repo or estate, not {given['scope']!r}")
    for k in ("reusable", "azure_read"):
        if not isinstance(given[k], bool):
            raise PolicyError(f"checks.yml {wf}: {k} must be true or false, not {given[k]!r}")
    if not isinstance(given["file"], str) or given["file"] != f"{wf}.yml":
        raise PolicyError(f"checks.yml {wf}: file must be {wf}.yml (the workflow key is the file name), not {given['file']!r}")
    if given["scope"] == "estate" and given["reusable"]:
        raise PolicyError(f"checks.yml {wf}: an estate workflow runs in the harness repo only, so reusable must be false")
    return dict(given)


def tiers_from_env(env: dict) -> dict[str, bool]:
    def on(name: str) -> bool:
        # Exactly what the workflows test (`vars.X == 'true'`, case-insensitive, nothing else): a
        # value read two ways would expect checks whose jobs never ran (3.3.0 fix M1).
        return str(env.get(name, "")).lower() == "true"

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


# ---------------------------------------------------------------------------------------------- rule windows
# 4.0.0-beta.7 (the beta group, PR D): a graduated beta rule check (runner semgrep or checkov) has no check of its
# own. `graduate` moves its rules into the owning core check's rules folder and writes one file here, named after
# the beta check's id: harness/config/rules.d/<ID>.yml. Until its warn_until, a finding of one of its rules in
# code that was already there (backlog) warns; a new finding blocks at once, as for any rule of that check (the
# lock table is never loosened: a rule window is never a check's warn-until). People only (agent-locked); read
# from the harness's own config only, never a product repo's settings folder.
RULE_WINDOW_KEYS = frozenset({"id", "check", "added", "issue", "warn_until", "rules", "note"})
# The checks whose rules folders a graduated rule can join: scanners.SEMGREP_CHECKS and PR-07 (custom Checkov
# checks). A test keeps the Semgrep part equal to scanners.SEMGREP_CHECKS.
RULE_WINDOW_SEMGREP_CHECKS = ("PR-02", "PR-02-HX", "PR-05")
RULE_WINDOW_CHECKS = RULE_WINDOW_SEMGREP_CHECKS + ("PR-07",)
# The rule id shapes a graduated rule may have (the beta folder's: graduate checks them too). `harness-` keeps a
# Semgrep id apart from every registry pack, `HX_` keeps a Checkov id apart from every built-in CKV_ check.
SEMGREP_RULE_ID = re.compile(r"^harness-[a-z0-9][a-z0-9-]*$")
CHECKOV_RULE_ID = re.compile(r"^HX_[A-Z0-9_]+$")


@dataclass(frozen=True)
class RuleWindow:
    id: str
    check: str
    added: date
    rules: tuple
    warn_until: date | None = None
    issue: int | None = None
    source: str = ""


@dataclass
class RuleWindows:
    windows: list = field(default_factory=list)

    def rule_windows(self, check_ids, today: date) -> dict:
        """{(check, rule): warn_until} for every graduated rule of these checks still in its window."""
        ids = {check_ids} if isinstance(check_ids, str) else set(check_ids)
        return {(w.check, r): w.warn_until for w in self.windows
                if w.check in ids and w.warn_until is not None and today < w.warn_until for r in w.rules}

    def date_problems(self, today: date) -> list[str]:
        """As registry_date_problems: a window at most MAX_WARN_DAYS ahead of today, `added` never after tomorrow."""
        out, cap = [], today + timedelta(days=MAX_WARN_DAYS)
        for w in self.windows:
            if w.added > today + timedelta(days=1):
                out.append(f"{RULE_WINDOWS}/{w.id}.yml: added {w.added.isoformat()} is in the future; added is the day "
                           "the beta check was added. Write that day")
            if w.warn_until is not None and w.warn_until > cap:
                out.append(f"{RULE_WINDOWS}/{w.id}.yml: warn_until {w.warn_until.isoformat()} is more than {MAX_WARN_DAYS} "
                           f"days ahead. Write `warn_until: {cap.isoformat()}` or an earlier date")
        return out


def rule_id_problem(check: str, rule) -> str:
    """'' when `rule` has the shape a graduated rule of `check` must have, else why not."""
    if check == "PR-07":
        return "" if isinstance(rule, str) and CHECKOV_RULE_ID.match(rule) else \
            f"a custom Checkov check id is HX_<NAME> (capitals, digits, underscores), not {rule!r}"
    return "" if isinstance(rule, str) and SEMGREP_RULE_ID.match(rule) else \
        f"a Semgrep rule id is harness-<name> (lower case, digits, hyphens, no dot), not {rule!r}"


def load_rule_windows(central_dir: Path | None = None, today: date | None = None) -> RuleWindows:
    """Every file of harness/config/rules.d (RuleWindows([]) when there is none). Each problem is a PolicyError (a
    configuration error) naming the file and what to write. today: also refuse dates against the run's clock."""
    if central_dir is None:
        from . import paths
        central_dir = paths.central_config()
    out, seen_ids, seen_rules = RuleWindows(), {}, {}
    for f in _fragment_files(Path(central_dir) / RULE_WINDOWS):
        at = f"{RULE_WINDOWS}/{f.name}"
        doc = load_yaml(f)
        bad = sorted(set(map(str, doc)) - RULE_WINDOW_KEYS)
        if bad:
            raise PolicyError(f"{at}: unknown key(s) {', '.join(bad)}. A rule window has "
                              f"{', '.join(sorted(RULE_WINDOW_KEYS))}")
        wid = doc.get("id")
        if not isinstance(wid, str) or not FRAGMENT_ID.match(wid) or len(wid) > FRAGMENT_ID_MAX:
            raise PolicyError(f"{at}: id is the graduated beta check's id (letters and digits in parts joined by single "
                              f"hyphens), not {wid!r}")
        if f.stem != wid:
            raise PolicyError(f"{at}: the file is named after its id. Rename it to {wid}.yml")
        if wid.lower() in seen_ids:
            raise PolicyError(f"{at}: {wid} is already in {seen_ids[wid.lower()]} (ids are unique ignoring case)")
        seen_ids[wid.lower()] = at
        check = doc.get("check")
        if check not in RULE_WINDOW_CHECKS:
            raise PolicyError(f"{at}: check must be the core check whose rules folder holds the rules "
                              f"({', '.join(RULE_WINDOW_CHECKS)}), not {check!r}")
        if doc.get("added") is None:
            raise PolicyError(f"{at}: added is required (the day the beta check was added)")
        added = to_date(doc["added"], f"{at} added")
        issue = doc.get("issue")
        if issue is not None and (isinstance(issue, bool) or not isinstance(issue, int) or issue <= 0):
            raise PolicyError(f"{at}: issue must be an issue number, not {issue!r}")
        until = None
        if doc.get("warn_until") is not None:
            until = to_date(doc["warn_until"], f"{at} warn_until")
            cap = added + timedelta(days=MAX_WARN_DAYS)
            if until > cap:
                raise PolicyError(f"{at}: warn_until {until.isoformat()} is more than {MAX_WARN_DAYS} days after added "
                                  f"{added.isoformat()}. Write `warn_until: {cap.isoformat()}` or an earlier date")
        rules = doc.get("rules")
        if not isinstance(rules, list) or not rules:
            raise PolicyError(f"{at}: rules is the list of rule ids the graduated check added")
        for r in rules:
            why = rule_id_problem(str(check), r)
            if why:
                raise PolicyError(f"{at}: {why}")
            if r in seen_rules:
                raise PolicyError(f"{at}: rule {r} is already in {seen_rules[r]}")
            seen_rules[r] = at
        out.windows.append(RuleWindow(id=wid, check=str(check), added=added, rules=tuple(rules), warn_until=until,
                                      issue=issue, source=str(f)))
    if today is not None:
        problems = out.date_problems(today)
        if problems:
            raise PolicyError("; ".join(problems))
    return out
