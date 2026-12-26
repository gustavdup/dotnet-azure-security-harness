"""The self-improvement data model (4.0.0, group F0): what every group passes to every other.

Three words (plan, top): a **signal** is something a detector found; a **task** is the one issue
the harness opened for a signal (with at most one pull request); an **attempt** is one pushed head
commit of that pull request with a finished gate run.

Everything here is plain data with to_dict/from_dict and a JSON schema, so a job can hand it to the
next job as an artifact. Facts decided in code live here too and are not settings: the category
list, each category's risk class, the stop and wait reasons, the HX-BOTPR reasons.

Binding contract: scratchpad naming-400.md section 3.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from enum import Enum

# ------------------------------------------------------------------ enums (str values are stored and shown)


class Category(str, Enum):
    DEPENDENCY_FIX = "dependency-fix"
    MISSING_TEST = "missing-test"
    REPO_CONFIG = "repo-config"
    NEW_GATE = "new-gate"
    HARNESS_FIX = "harness-fix"


class Risk(str, Enum):
    LOW = "low"
    HIGH = "high"


# Fixed in code (plan 3.3, 3.6): a settings file can never change a category's risk class.
RISK: dict[Category, Risk] = {
    Category.DEPENDENCY_FIX: Risk.LOW, Category.MISSING_TEST: Risk.LOW,
    Category.REPO_CONFIG: Risk.HIGH, Category.NEW_GATE: Risk.HIGH, Category.HARNESS_FIX: Risk.HIGH,
}
# Categories whose issue and pull request always go to the harness repo (plan 3.5).
HARNESS_REPO_ONLY = frozenset({Category.NEW_GATE, Category.HARNESS_FIX})


class Role(str, Enum):
    CREATE_ISSUE = "create_issue"
    REVIEW_ISSUE = "review_issue"
    PLAN = "plan"
    CODE = "code"
    REVIEW = "review"


TEXT_ROLES = (Role.CREATE_ISSUE, Role.REVIEW_ISSUE, Role.PLAN, Role.REVIEW)
PROVIDERS = ("copilot", "claude", "claude-subscription", "foundry", "fake")    # "fake": tests and plants only; refused in a settings file
ENGINES = ("runner", "cloud-agent")                      # cloud-agent: provider copilot only
EFFORTS = ("low", "medium", "high", "xhigh", "max")
START_POLICIES = ("never", "low-risk", "always")
COPILOT_CODE_REVIEW = ("off", "lite", "balanced", "max")


class SignalKind(str, Enum):
    """Which detector produced a signal (selfimprove/cli.py DETECTORS maps each to its module)."""
    COVERAGE = "coverage"            # D1 detect_coverage
    DEPENDABOT = "dependabot"        # D2 detect_dependabot
    CHECK_ERROR = "check-error"      # D2 detect_errors
    DEPRECATION = "deprecation"      # D2 detect_deprecations
    FLAKY = "flaky"                  # D2 flaky (issue only, never an agent change)
    DRILL = "drill"                  # R1 (a scheduled drill that was not blocked)
    MANUAL = "manual"                # a maintainer's request (dispatch or label harness-improve)
    MISSED_SECRET = "missed-secret"  # a secret scanning alert the gate's Gitleaks scan did not report (issue only)


class LockedClass(str, Enum):
    """Suggestions about these can only be snoozed (at most 30 days), never dismissed (Addendum A1)."""
    SECRETS = "secrets"
    WORKFLOW_HARDENING = "workflow-hardening"
    BUILD = "build"


class TaskState(str, Enum):
    WAITING = "waiting"          # label harness-waiting
    WORKING = "working"          # label harness-working
    REVIEWING = "reviewing"      # green, the AI review is running
    READY = "ready"              # marked ready, final gate green, reviewers asked
    NEEDS_HUMAN = "needs-human"  # stopped early (label harness-needs-human)
    SNOOZED = "snoozed"          # closed as not planned until a date (si:snooze)
    DISMISSED = "dismissed"      # si:wontfix, recorded in the ignores file
    DONE = "done"                # the pull request merged
    CLOSED = "closed"            # closed for another reason (signal gone, superseded)


class StopReason(str, Enum):
    """Why the loop stopped (plan 3.8). Each is shown with its numbers and sends one audit row."""
    SWITCHED_OFF = "switched_off"
    PROTECTED_PATH = "protected_path"          # guard: a locked path (HX-BOTPR reason of the same name)
    OUTSIDE_CATEGORY = "outside_category"
    CHECK_WEAKENED = "check_weakened"
    NO_GO_AHEAD = "no_go_ahead"
    PATCH_REFUSED = "patch_refused"            # engine runner: the guard refused the patch (or the patch is unusable)
    PUSH_BLOCKED = "push_blocked"              # engine runner: the push could not go ahead (the default branch moved
                                               # over the patch's files, a checkout mismatch); not a guard refusal (FIX5-7)
    INFRASTRUCTURE = "infrastructure"          # ERROR, cancelled, timed out or network after one re-run
    SAME_FAILURE = "same_failure"              # the same failure fingerprint as the attempt before
    LIMIT_ATTEMPTS = "limit_attempts"
    LIMIT_BUDGET = "limit_budget"
    LIMIT_MINUTES = "limit_minutes"
    LIMIT_WALL_TIME = "limit_wall_time"
    LIMIT_REVIEW_ROUNDS = "limit_review_rounds"
    SPEND_DAY = "spend_day"
    SPEND_MONTH = "spend_month"
    REVIEW_NOT_PASSING = "review_not_passing"
    CONFIRMATION_RED = "confirmation_red"      # the final run on the ready pull request was red twice
    SIGNAL_GONE = "signal_gone"                # e.g. the Dependabot pull request turned green or closed
    PROVIDER_ERROR = "provider_error"
    DATA_NOT_APPROVED = "data_not_approved"    # settings data.approved_by / approved_on empty
    NO_CHANGE = "no_change"                    # engine runner: the AI changed no file (not a guard refusal; L47-3)
    READY_REFUSED = "ready_refused"            # GitHub refused to mark the pull request ready, or put it back to draft
    WORKFLOW_NOT_GREEN = "workflow_not_green"  # a workflow the pull request changes has no green run of its own on the head (SEC6-3 B3)
    NO_PLAN = "no_plan"                        # before the start: the issue has no plan (the plan role gave none, or its job failed; SI-8)
    RECORD_EDITED = "record_edited"            # a harness record comment was edited after the harness wrote it (R2): not trusted
    RECORD_MISSING = "record_missing"          # the label timeline shows a record the comments no longer hold (deleted; R2)
    RECORD_UNVERIFIED = "record_unverified"    # GitHub could not confirm whether a record comment was edited: retried, never written
    WORKING_LABEL_NOT_HARNESS = "working_label_not_harness"   # a person put harness-working on (FR12-4): a go-ahead or /replan retries
    PR_CLOSED = "pr_closed"                    # the task's pull request was closed without merging: a go-ahead or /replan retries
    INJECTION_SUSPECTED = "injection_suspected"  # outside content for an AI holds hidden bidi or tag characters or AI-addressing text (beta.5)


class WaitReason(str, Enum):
    """Why an issue waits for a person's go-ahead (label harness-waiting; plan 3.6)."""
    START_POLICY_NEVER = "start_policy_never"
    HIGH_RISK = "high_risk"                    # start: low-risk and the category is high risk
    HARNESS_PINS = "harness_pins"              # touches the harness's own action or scanner pins
    AUTO_STARTS_DAY = "auto_starts_per_day"
    AUTO_STARTS_WEEK = "auto_starts_per_week"
    OPEN_AGENT_PRS = "open_agent_prs"
    SPEND_DAY = "spend_usd_per_day"
    SPEND_MONTH = "spend_usd_per_month"
    DATA_NOT_APPROVED = "data_not_approved"


# HX-BOTPR result REASON values (plan 4.2), in the order the guard tries them.
BOTPR_REASONS = ("protected_path", "outside_category", "no_go_ahead", "check_weakened", "no_task")


class Stage(str, Enum):
    """The stage column of a self_improve_event row (plan 4.7, Addendum A1)."""
    DETECT = "detect"
    ISSUE = "issue"
    ISSUE_REVIEW = "issue-review"
    PLAN = "plan"
    GO_AHEAD = "go-ahead"
    START = "start"
    ATTEMPT = "attempt"
    REVIEW = "review"
    READY = "ready"
    HANDOFF = "handoff"
    STOP = "stop"
    OUTCOME = "outcome"
    MISUSE = "misuse"
    SNOOZE = "snooze"
    DISMISS = "dismiss"


# ------------------------------------------------------------------ records

_FP = re.compile(r"^[0-9a-f]{24}$")
_REPO = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
_IDENTITY = re.compile(r"^[a-z0-9][a-z0-9_.@:/+-]{0,199}$")
MAX_EVIDENCE_LINES = 20       # plan 3.6: at most 20 structured lines
MAX_MESSAGE = 300             # each message capped at 300 characters


class ModelError(ValueError):
    """A record does not match its contract."""


def fingerprint(category: str, repo: str, identity: str) -> str:
    """One root cause = one fingerprint = one open issue (plan 3.6 dedup_key, Addendum A1).
    sha256 of 'category|repo|identity', first 24 hex characters."""
    return hashlib.sha256(f"{category}|{repo}|{identity}".encode()).hexdigest()[:24]


@dataclass
class Evidence:
    """One structured evidence line. Written by the harness from result files; message is the only
    free text (capped, sanitised by selfimprove.sanitize before it is shown)."""
    code: str = ""          # check id and reason, rule id, error code
    file: str = ""
    line: int | None = None
    message: str = ""

    def __post_init__(self):
        self.message = str(self.message or "")[:MAX_MESSAGE]


@dataclass
class Signal:
    kind: str                       # SignalKind value
    category: str                   # Category value
    repo: str                       # owner/name the signal was found in
    identity: str                   # the signal's own identity, e.g. "coverage:language:go:code-scanning",
                                    # "dependabot:<group or packages>", "check-error:<id>:<reason>",
                                    # "deprecation:<action>@<major>" (lower case, no spaces)
    title: str                      # harness-written plain title (no untrusted text)
    summary: str = ""               # harness-written plain paragraph: what failed or is missing
    evidence: list[Evidence] = field(default_factory=list)
    affected: list[str] = field(default_factory=list)     # packages "name from -> to", or files and folders
    links: list[str] = field(default_factory=list)        # run and check URLs
    target_repo: str = ""           # where the issue goes; "" = repo (new-gate and harness-fix: the harness repo)
    locked_class: str = ""          # LockedClass value, or "": snooze only, never dismiss
    issue_only: bool = False        # an issue, never an agent change (flaky, a security failure)
    allowed_paths: list[str] = field(default_factory=list)   # globs the change may touch (shown in the issue)
    data: dict = field(default_factory=dict)              # detector facts (JSON-safe); never free text from outside

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.category, self.repo, self.identity)

    def validate(self) -> "Signal":
        try:
            SignalKind(self.kind)
            Category(self.category)
        except ValueError as exc:
            raise ModelError(str(exc)) from None
        if not _REPO.match(self.repo or ""):
            raise ModelError(f"signal repo {self.repo!r} is not owner/name")
        if self.target_repo and not _REPO.match(self.target_repo):
            raise ModelError(f"signal target_repo {self.target_repo!r} is not owner/name")
        if not _IDENTITY.match(self.identity or ""):
            raise ModelError(f"signal identity {self.identity!r}: lower case, no spaces, at most 200 characters")
        if not str(self.title or "").strip() or len(self.title) > 200 or "\n" in self.title:
            raise ModelError("signal title: one line, 1 to 200 characters")
        if self.locked_class:
            try:
                LockedClass(self.locked_class)
            except ValueError as exc:
                raise ModelError(str(exc)) from None
        if len(self.evidence) > MAX_EVIDENCE_LINES:
            raise ModelError(f"signal evidence: at most {MAX_EVIDENCE_LINES} lines")
        return self

    def to_dict(self) -> dict:
        d = asdict(self)
        d["fingerprint"] = self.fingerprint
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Signal":
        d = dict(d)
        fp = d.pop("fingerprint", None)
        d["evidence"] = [Evidence(**e) for e in d.get("evidence") or []]
        s = cls(**d).validate()
        if fp is not None and fp != s.fingerprint:
            raise ModelError("signal fingerprint does not match its category, repo and identity")
        return s


@dataclass
class Usage:
    """What one AI call, attempt or task used. usd is measured where the provider reports it
    (estimated=False), else tokens times the list price (estimated=True)."""
    usd: float = 0.0
    estimated: bool = True
    tokens_in: int = 0
    tokens_out: int = 0
    minutes: float = 0.0     # Actions minutes

    def __add__(self, other: "Usage") -> "Usage":
        return Usage(self.usd + other.usd, self.estimated or other.estimated, self.tokens_in + other.tokens_in,
                     self.tokens_out + other.tokens_out, self.minutes + other.minutes)


@dataclass(frozen=True)
class RoleSpec:
    """Who does one role: settings roles.<role>, provider and engine resolved (config.Settings.role)."""
    role: str               # Role value
    provider: str           # PROVIDERS value
    model: str = "auto"     # a provider model id, or auto
    effort: str = "medium"  # EFFORTS value
    engine: str = ""        # code role only: ENGINES value
    copilot_code_review: str = "off"   # review role only


@dataclass(frozen=True)
class IssueLimits:
    """Per-issue limits after category overrides and raise labels (config.Settings.issue_limits)."""
    max_attempts: int
    budget_usd: float
    actions_minutes: int
    wall_hours: int
    review_rounds: int


@dataclass
class Task:
    """One issue the harness opened. Recomputed every run from facts GitHub records (ghfacts, C1);
    never stored by the harness as state of its own."""
    repo: str
    issue_number: int
    fingerprint: str
    category: str
    state: str = TaskState.WAITING.value
    started_by: str = ""        # "policy", or "go-ahead:<login>"
    pr_number: int | None = None
    branch: str = ""
    attempts: int = 0
    review_rounds: int = 0
    usage: Usage = field(default_factory=Usage)
    started_at: str = ""        # ISO 8601 UTC
    wall_from: str = ""         # ISO 8601 UTC: wall time counts from here (the start, or the resume on a
                                # person-approved new plan, SI-13); "" = started_at
    stop_reason: str = ""       # StopReason value
    wait_reason: str = ""       # WaitReason value

    @property
    def risk(self) -> str:
        return RISK[Category(self.category)].value

    def validate(self) -> "Task":
        if not _REPO.match(self.repo or ""):
            raise ModelError(f"task repo {self.repo!r} is not owner/name")
        if not _FP.match(self.fingerprint or ""):
            raise ModelError("task fingerprint: 24 lower-case hex characters")
        Category(self.category)
        TaskState(self.state)
        if self.stop_reason:
            StopReason(self.stop_reason)
        if self.wait_reason:
            WaitReason(self.wait_reason)
        return self

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Task":
        d = dict(d)
        d["usage"] = Usage(**(d.get("usage") or {}))
        return cls(**d).validate()


# ------------------------------------------------------------------ JSON schemas (AI outputs and artifacts)
# A small JSON-schema subset (type, required, properties, additionalProperties, enum, items,
# maxItems, maxLength, minimum, maximum). AI output that does not validate is refused, never repaired.

REVIEW_ISSUE_SCHEMA = {
    "type": "object", "additionalProperties": False, "required": ["ok", "concerns", "risk"],
    "properties": {
        "ok": {"type": "boolean"},
        "concerns": {"type": "array", "maxItems": 20, "items": {"type": "string", "maxLength": 500}},
        "risk": {"type": "string", "enum": ["low", "high"]},
        "revision": {"type": "string", "maxLength": 20000},
    },
}
REVIEW_SCHEMA = {
    "type": "object", "additionalProperties": False, "required": ["verdict", "findings"],
    "properties": {
        "verdict": {"type": "string", "enum": ["pass", "changes"]},
        "findings": {"type": "array", "maxItems": 50, "items": {
            "type": "object", "additionalProperties": False, "required": ["message"],
            "properties": {"file": {"type": "string", "maxLength": 300}, "line": {"type": "integer", "minimum": 0},
                           "message": {"type": "string", "maxLength": 1000}}}},
    },
}
SIGNALS_FILE_SCHEMA = {
    "type": "object", "additionalProperties": False, "required": ["version", "signals", "not_run"],
    "properties": {"version": {"type": "integer", "enum": [1]}, "signals": {"type": "array", "items": {"type": "object"}},
                   "not_run": {"type": "array", "items": {"type": "string", "maxLength": 300}},
                   # a detector, or a part of one, that had nothing to read (SI-6); optional
                   "no_input": {"type": "array", "items": {"type": "string", "maxLength": 300}},
                   # the detectors that ran cleanly (4.0.0-beta.6): what triage may close a resolved issue on; optional
                   "ran": {"type": "array", "items": {"type": "string", "maxLength": 60}}},
}
# The output schema each text role must meet (None: markdown text, sanitised before use).
ROLE_OUTPUT_SCHEMA = {Role.CREATE_ISSUE: None, Role.REVIEW_ISSUE: REVIEW_ISSUE_SCHEMA, Role.PLAN: None,
                      Role.REVIEW: REVIEW_SCHEMA}

_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "integer": int, "number": (int, float)}


def schema_errors(value, schema: dict, where: str = "$") -> list[str]:
    """Problems of value against schema (empty: valid)."""
    out: list[str] = []
    t = schema.get("type")
    if t:
        ok = isinstance(value, _TYPES[t]) and not (t in ("integer", "number") and isinstance(value, bool))
        if not ok:
            return [f"{where}: expected {t}"]
    if "enum" in schema and value not in schema["enum"]:
        out.append(f"{where}: {value!r} is not one of {schema['enum']}")
    if isinstance(value, str) and "maxLength" in schema and len(value) > schema["maxLength"]:
        out.append(f"{where}: longer than {schema['maxLength']}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            out.append(f"{where}: below {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            out.append(f"{where}: above {schema['maximum']}")
    if isinstance(value, dict):
        props = schema.get("properties", {})
        for k in schema.get("required", []):
            if k not in value:
                out.append(f"{where}: missing {k}")
        for k, v in value.items():
            if k in props:
                out += schema_errors(v, props[k], f"{where}.{k}")
            elif schema.get("additionalProperties") is False:
                out.append(f"{where}: unexpected key {k}")
    if isinstance(value, list):
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            out.append(f"{where}: more than {schema['maxItems']} items")
        if "items" in schema:
            for i, v in enumerate(value):
                out += schema_errors(v, schema["items"], f"{where}[{i}]")
    return out


def check_schema(value, schema: dict, what: str = "value"):
    errs = schema_errors(value, schema)
    if errs:
        raise ModelError(f"{what} does not match its schema: " + "; ".join(errs[:5]))
    return value
