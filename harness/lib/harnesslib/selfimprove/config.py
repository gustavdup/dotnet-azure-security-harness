"""Self-improvement settings, the master switch and the ignores file (4.0.0, group F0).

    harness/config/self-improve.yml           the defaults (and agent_editable_workflows, central only)
    .harness/self-improve.yml                 a repo's own overrides, read from the default branch only
    .harness/self-improve-ignores.yml         dismissed suggestions (Addendum A1), changed by a reviewed PR

The loader checks shape, enums and the ceilings that are fixed in code (MAX_ATTEMPTS_CEILING,
REVIEW_ROUNDS_CEILING, a category's risk class). Model ids are checked for shape only: they change
often; `self-improve doctor --live` proves them.

The switch (plan 3.9): on only when the repo variable HARNESS_SELF_IMPROVE is exactly "on" (spaces
around it ignored) AND `enabled: true` in the settings. Every group calls require_on() at the start
of a run and again before each AI call and each GitHub write (gh.GuardedGitHub does the writes).

Binding contract: scratchpad naming-400.md section 4.
"""
from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path

from ..policy import PolicyError, load_yaml, to_date
from . import names
from .model import (COPILOT_CODE_REVIEW, EFFORTS, ENGINES, PROVIDERS, RISK, START_POLICIES, Category, IssueLimits,
                    LockedClass, Risk, Role, RoleSpec)

# Ceilings in code, not config (plan 3.3).
MAX_ATTEMPTS_CEILING = 6
REVIEW_ROUNDS_CEILING = 2
RAISE_ATTEMPTS_BY = 2
ACCEPTED_GAP_MAX_DAYS = 180
# Addendum A1.
SNOOZE_DEFAULT_DAYS = 30
SNOOZE_MAX_DAYS = 180
LOCKED_SNOOZE_MAX_DAYS = 30
DISMISS_REVIEW_DAYS = 365

TOP_KEYS = ("version", "enabled", "provider", "code_engine", "start", "roles", "categories", "per_issue", "limits",
            "go_ahead_by", "handoff_to", "data", "accepted_gaps", "agent_editable_workflows", "missed_secrets", "egress")
# egress (4.0.0-beta.5): package registries the code role's container may reach besides the AI provider.
EGRESS_KEYS = ("package_mirrors",)
CENTRAL_ONLY_KEYS = ("agent_editable_workflows",)
ROLE_KEYS = ("model", "effort", "provider", "engine", "copilot_code_review")
PER_ISSUE_KEYS = ("max_attempts", "budget_usd", "actions_minutes", "wall_hours", "review_rounds")
# Files that hold credentials by their name alone: always withheld from the AI (deleted from its
# checkout, denied to its read tools where the provider can deny, and refused in a patch), on top of
# the repo's own data.never_send. The secrets scan covers only the prompt, the answer and the patch:
# a key-shaped value inside any other tracked file still reaches the provider when an agent reads it
# (SELF-IMPROVEMENT.md, "What is sent to the AI"). Certificates the build needs (*.snk, *.pem, *.cer)
# are not listed: list them in data.never_send when they hold a private key.
SECRET_FILES = ("**/.env", "**/.env.*", "**/*.pfx", "**/*.p12", "**/*.key", "**/*.jks", "**/*.keystore",
                "**/*.publishsettings", "**/secrets.json", "**/id_rsa*", "**/id_ecdsa*", "**/id_ed25519*",
                "**/.npmrc", "**/.pypirc", "**/.netrc", "**/.git-credentials", "**/*.kdbx")
LIMIT_KEYS = ("auto_starts_per_day", "auto_starts_per_week", "open_agent_prs", "spend_usd_per_day",
              "spend_usd_per_month", "issues_per_run", "reopen_cooldown_days", "plan_max_age_days")
EDITABLE_WORKFLOW_KINDS = ("code-scanning", "additive")
MISSED_SECRETS_DEFAULT = {"enabled": True, "issues_per_scan": 5}
MISSED_SECRETS_MAX_PER_SCAN = 20
_LOGIN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(\[bot\])?$")
_MODEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,99}$")
_FP = re.compile(r"^[0-9a-f]{24}$")



def central_path() -> Path:
    """harness/config/self-improve.yml of the harness in use (HARNESS_HOME)."""
    from .. import paths
    return paths.central_config() / names.SETTINGS_FILE


class SwitchedOff(Exception):
    """The switch is off (or went off during the run): stop before the next AI call or write."""
    what = "self-improvement is"


# ------------------------------------------------------------------ settings


@dataclass(frozen=True)
class Settings:
    enabled: bool
    provider: str
    code_engine: str
    start: str
    roles: dict                 # role -> {model, effort, provider?, engine?, copilot_code_review?}
    categories: dict            # category -> {enabled, per_issue}
    per_issue: dict
    limits: dict
    go_ahead_by: tuple
    handoff_to: tuple
    data: dict
    accepted_gaps: tuple
    agent_editable_workflows: tuple
    source: str = ""            # which files were read, for messages
    # The missed-secret detector (a security signal, not a work category): its own switch and its own cap
    # of new issues per scan. A category switched off never silences it; only this or the master switch.
    missed_secrets: dict = field(default_factory=lambda: dict(MISSED_SECRETS_DEFAULT))
    # Package mirror hosts the code role's agent container may reach (egress.package_mirrors). Each is an
    # exit: a registry whose push API is reachable with someone else's key (nuget.org) is a way out.
    egress_mirrors: tuple = ()

    # -- roles
    def role(self, role: str) -> RoleSpec:
        r = Role(role).value
        body = self.roles.get(r, {})
        provider = body.get("provider") or self.provider
        engine = (body.get("engine") or self.code_engine) if r == Role.CODE.value else ""
        return RoleSpec(role=r, provider=provider, model=str(body.get("model", "auto")),
                        effort=str(body.get("effort", "medium")), engine=engine,
                        copilot_code_review=str(body.get("copilot_code_review", "off")) if r == Role.REVIEW.value else "off")

    # -- categories and the start policy (plan 3.6)
    def category_enabled(self, category: str) -> bool:
        return bool(self.categories.get(Category(category).value, {}).get("enabled", True))

    def starts_on_its_own(self, category: str, touches_harness_pins: bool = False) -> bool:
        """The start policy table. A limit can still make it wait (limits.py, group C1)."""
        if self.start == "never":
            return False
        if self.start == "always":
            return True
        return RISK[Category(category)] is Risk.LOW and not touches_harness_pins

    def issue_limits(self, category: str, raise_attempts: bool = False, raise_budget: bool = False) -> IssueLimits:
        """per_issue with the category's overrides, then the raise labels (each counts once), then the ceilings."""
        merged = dict(self.per_issue)
        merged.update(self.categories.get(Category(category).value, {}).get("per_issue") or {})
        attempts = int(merged["max_attempts"]) + (RAISE_ATTEMPTS_BY if raise_attempts else 0)
        factor = 2 if raise_budget else 1
        return IssueLimits(max_attempts=min(attempts, MAX_ATTEMPTS_CEILING),
                           budget_usd=float(merged["budget_usd"]) * factor,
                           actions_minutes=int(merged["actions_minutes"]) * factor,
                           wall_hours=int(merged["wall_hours"]),
                           review_rounds=min(int(merged["review_rounds"]), REVIEW_ROUNDS_CEILING))

    # -- data governance (plan 3.11)
    @property
    def data_approved(self) -> bool:
        return bool(str(self.data.get("approved_by") or "").strip() and str(self.data.get("approved_on") or "").strip())

    def never_send_globs(self) -> tuple:
        """The repo's data.never_send globs plus the built-in secret file patterns (SECRET_FILES), which a
        repo cannot remove. Providers turn them into read deny rules where they can."""
        own = tuple(self.data.get("never_send") or ())
        return own + tuple(g for g in SECRET_FILES if g not in own)

    def never_send(self, path: str) -> bool:
        # Case ignored (SI-19): fnmatch follows the OS (case-sensitive on the Linux runners), and
        # certs/Site.PFX or .ENV is the same secret as certs/site.pfx or .env. Ignoring case only withholds more.
        p = str(path).replace("\\", "/").lower()
        while p.startswith(("./", "/")):
            p = p[2:] if p.startswith("./") else p[1:]
        return any(fnmatch.fnmatchcase(p, g) or fnmatch.fnmatchcase("/" + p, g) or fnmatch.fnmatchcase(p, g.removeprefix("**/"))
                   for g in (str(x).lower() for x in self.never_send_globs()))


def _merge(base: dict, over: dict) -> dict:
    out = dict(base)
    for k, v in over.items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def _err(where: str, msg: str) -> PolicyError:
    return PolicyError(f"{where}: {msg}")


def _num(where, v, lo, hi=None, integer=True):
    ok = isinstance(v, int) if integer else isinstance(v, (int, float))
    if not ok or isinstance(v, bool) or v < lo or (hi is not None and v > hi):
        rng = f"{lo} to {hi}" if hi is not None else f"at least {lo}"
        raise _err(where, f"must be {'a whole number' if integer else 'a number'} {rng}, not {v!r}")
    return v


def _per_issue(where: str, body) -> dict:
    if not isinstance(body, dict):
        raise _err(where, "must be a mapping")
    unknown = set(body) - set(PER_ISSUE_KEYS)
    if unknown:
        raise _err(where, f"unknown keys {sorted(unknown)}")
    lims = {"max_attempts": (1, MAX_ATTEMPTS_CEILING, True), "budget_usd": (0.01, 1000, False),
            "actions_minutes": (1, 1440, True), "wall_hours": (1, 168, True), "review_rounds": (0, REVIEW_ROUNDS_CEILING, True)}
    for k, v in body.items():
        lo, hi, integer = lims[k]
        _num(f"{where}.{k}", v, lo, hi, integer)
    return body


def _logins(where: str, v) -> tuple:
    if not isinstance(v, list) or not all(isinstance(x, str) and _LOGIN.match(x) for x in v):
        raise _err(where, "must be a list of GitHub logins")
    if any(x.endswith("[bot]") for x in v):
        raise _err(where, "a bot can never give a go-ahead or take a handoff")
    return tuple(v)


def validate(raw: dict, where: str, central: bool, today: date | None = None, allow_fake: bool = False) -> dict:
    """Shape check of one file (the central defaults or a repo's own). Returns it unchanged."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise _err(where, "top level must be a mapping")
    unknown = set(raw) - set(TOP_KEYS)
    if unknown:
        raise _err(where, f"unknown keys {sorted(unknown)}")
    if not central and set(raw) & set(CENTRAL_ONLY_KEYS):
        raise _err(where, f"{', '.join(CENTRAL_ONLY_KEYS)} is set in harness/config only, never in a repo's file")
    if "version" in raw and raw["version"] != 1:
        raise _err(where, "version must be 1")
    if "enabled" in raw and not isinstance(raw["enabled"], bool):
        raise _err(where, "enabled must be true or false")
    providers = PROVIDERS if allow_fake else tuple(p for p in PROVIDERS if p != "fake")
    if "provider" in raw and raw["provider"] not in providers:
        raise _err(where, f"provider must be one of {', '.join(providers)}")
    if "code_engine" in raw and raw["code_engine"] not in ENGINES:
        raise _err(where, f"code_engine must be one of {', '.join(ENGINES)}")
    if "start" in raw and raw["start"] not in START_POLICIES:
        raise _err(where, f"start must be one of {', '.join(START_POLICIES)}")
    for role, body in (raw.get("roles") or {}).items():
        if role not in [r.value for r in Role]:
            raise _err(where, f"roles: unknown role {role!r}")
        if not isinstance(body, dict) or set(body) - set(ROLE_KEYS):
            raise _err(where, f"roles.{role}: a mapping of {', '.join(ROLE_KEYS)}")
        if "model" in body and not (isinstance(body["model"], str) and _MODEL.match(body["model"])):
            raise _err(where, f"roles.{role}.model: a provider model id or auto")
        if "effort" in body and body["effort"] not in EFFORTS:
            raise _err(where, f"roles.{role}.effort must be one of {', '.join(EFFORTS)}")
        if "provider" in body and body["provider"] not in providers:
            raise _err(where, f"roles.{role}.provider must be one of {', '.join(providers)}")
        if "engine" in body and (role != Role.CODE.value or body["engine"] not in ENGINES):
            raise _err(where, f"roles.{role}.engine: only the code role has an engine ({', '.join(ENGINES)})")
        if "copilot_code_review" in body and (role != Role.REVIEW.value or body["copilot_code_review"] not in COPILOT_CODE_REVIEW):
            raise _err(where, f"roles.{role}.copilot_code_review: review role only, one of {', '.join(COPILOT_CODE_REVIEW)}")
    for cat, body in (raw.get("categories") or {}).items():
        if cat not in [c.value for c in Category]:
            raise _err(where, f"categories: unknown category {cat!r}")
        if not isinstance(body, dict):
            raise _err(where, f"categories.{cat} must be a mapping")
        if "risk" in body:
            raise _err(where, f"categories.{cat}.risk: a category's risk class is fixed in the harness and cannot be set")
        if set(body) - {"enabled", "per_issue"}:
            raise _err(where, f"categories.{cat}: only enabled and per_issue")
        if "enabled" in body and not isinstance(body["enabled"], bool):
            raise _err(where, f"categories.{cat}.enabled must be true or false")
        if "per_issue" in body:
            _per_issue(f"{where} categories.{cat}.per_issue", body["per_issue"])
    if "per_issue" in raw:
        _per_issue(f"{where} per_issue", raw["per_issue"])
    if "limits" in raw:
        lim = raw["limits"]
        if not isinstance(lim, dict) or set(lim) - set(LIMIT_KEYS):
            raise _err(where, f"limits: a mapping of {', '.join(LIMIT_KEYS)}")
        for k, v in lim.items():
            if k == "issues_per_run":
                _num(f"{where} limits.{k}", v, 1, 20)
            elif k == "reopen_cooldown_days":
                _num(f"{where} limits.{k}", v, 0, 365)
            elif k == "plan_max_age_days":
                _num(f"{where} limits.{k}", v, 1, 365)     # a go-ahead re-plans an older plan (SI-13)
            elif k.startswith("spend_"):
                _num(f"{where} limits.{k}", v, 0, 100000, integer=False)
            else:
                _num(f"{where} limits.{k}", v, 0, 1000)
    for k in ("go_ahead_by", "handoff_to"):
        if k in raw:
            _logins(f"{where} {k}", raw[k])
    if "data" in raw:
        d = raw["data"]
        if not isinstance(d, dict) or set(d) - {"approved_by", "approved_on", "never_send"}:
            raise _err(where, "data: approved_by, approved_on, never_send")
        if d.get("approved_on") not in (None, ""):
            to_date(d["approved_on"], f"{where} data.approved_on")
        if "never_send" in d and not (isinstance(d["never_send"], list) and all(isinstance(g, str) and g for g in d["never_send"])):
            raise _err(where, "data.never_send must be a list of globs")
    today = today or date.today()
    for i, g in enumerate(raw.get("accepted_gaps") or []):
        w = f"{where} accepted_gaps[{i}]"
        if not isinstance(g, dict) or set(g) != {"signal", "owner", "reason", "expires"}:
            raise _err(w, "needs exactly signal, owner, reason and expires")
        if not all(isinstance(g[k], str) and g[k].strip() for k in ("signal", "owner", "reason")):
            raise _err(w, "signal, owner and reason must be filled in")
        exp = to_date(g["expires"], w + ".expires")
        if exp > today + timedelta(days=ACCEPTED_GAP_MAX_DAYS):
            raise _err(w, f"expires at most {ACCEPTED_GAP_MAX_DAYS} days ahead")
    if "missed_secrets" in raw:
        ms = raw["missed_secrets"]
        if not isinstance(ms, dict) or set(ms) - set(MISSED_SECRETS_DEFAULT):
            raise _err(where, "missed_secrets: a mapping of enabled and issues_per_scan")
        if "enabled" in ms and not isinstance(ms["enabled"], bool):
            raise _err(where, "missed_secrets.enabled must be true or false")
        if "issues_per_scan" in ms:
            _num(f"{where} missed_secrets.issues_per_scan", ms["issues_per_scan"], 1, MISSED_SECRETS_MAX_PER_SCAN)
    if "egress" in raw:
        eg = raw["egress"]
        if not isinstance(eg, dict) or set(eg) - set(EGRESS_KEYS):
            raise _err(where, "egress: a mapping of package_mirrors")
        mirrors = eg.get("package_mirrors") or []
        if not isinstance(mirrors, list):
            raise _err(where, "egress.package_mirrors: a list of host names")
        from . import egress as eg_mod
        try:
            eg_mod.check_mirrors(mirrors, eg_mod.load()["never"])
        except eg_mod.EgressError as exc:
            raise _err(where, str(exc)) from None
    for i, w in enumerate(raw.get("agent_editable_workflows") or []):
        if not isinstance(w, dict) or set(w) != {"kind"} or w["kind"] not in EDITABLE_WORKFLOW_KINDS:
            raise _err(where, f"agent_editable_workflows[{i}]: {{kind: {' | '.join(EDITABLE_WORKFLOW_KINDS)}}} only")
    return raw


def load(repo_file: Path | None = None, central_file: Path | None = None, today: date | None = None,
         allow_fake: bool = False) -> Settings:
    """The central defaults merged with a repo's own file (when given and present)."""
    central = Path(central_file or central_path())
    base = validate(load_yaml(central), str(central.name), central=True, today=today, allow_fake=allow_fake)
    over: dict = {}
    sources = [str(central)]
    # Without a repo settings folder, paths.settings_dir() is harness/config itself: no repo file then.
    if repo_file is not None and Path(repo_file).exists() and Path(repo_file).resolve() != central.resolve():
        raw = {} if not Path(repo_file).read_text(encoding="utf-8").strip() else load_yaml(Path(repo_file))
        over = validate(raw, f".harness/{names.SETTINGS_FILE}", central=False, today=today, allow_fake=allow_fake)
        sources.append(str(repo_file))
    m = _merge(base, over)
    for k in ("per_issue", "limits"):
        missing = set(PER_ISSUE_KEYS if k == "per_issue" else LIMIT_KEYS) - set(m.get(k) or {})
        if missing:
            raise PolicyError(f"self-improve settings: {k} is missing {sorted(missing)}")
    if m.get("code_engine") == "cloud-agent" and m.get("provider") != "copilot" and not (m.get("roles", {}).get("code", {}).get("provider") == "copilot"):
        raise PolicyError("self-improve settings: code_engine cloud-agent needs provider copilot for the code role"
                          " (the Copilot cloud agent runs on GitHub with Copilot; claude, claude-subscription and foundry use code_engine runner)")
    code = m.get("roles", {}).get("code", {})
    if code.get("engine") == "cloud-agent" and (code.get("provider") or m.get("provider")) != "copilot":
        raise PolicyError("self-improve settings: roles.code.engine cloud-agent needs provider copilot"
                          " (the Copilot cloud agent runs on GitHub with Copilot; claude, claude-subscription and foundry use code_engine runner)")
    return Settings(
        enabled=bool(m.get("enabled", False)), provider=m.get("provider", "claude-subscription"), code_engine=m.get("code_engine", "runner"),
        start=m.get("start", "low-risk"), roles=m.get("roles") or {}, categories=m.get("categories") or {},
        per_issue=m["per_issue"], limits=m["limits"], go_ahead_by=tuple(m.get("go_ahead_by") or ()),
        handoff_to=tuple(m.get("handoff_to") or ()), data=m.get("data") or {},
        accepted_gaps=tuple(m.get("accepted_gaps") or ()),
        agent_editable_workflows=tuple(w["kind"] for w in base.get("agent_editable_workflows") or ()),
        source=" + ".join(sources), missed_secrets={**MISSED_SECRETS_DEFAULT, **(m.get("missed_secrets") or {})},
        egress_mirrors=tuple(str(h).strip().lower().rstrip(".") for h in (m.get("egress") or {}).get("package_mirrors") or ()))


def repo_settings_file(settings_dir: Path | None = None) -> Path:
    """.harness/self-improve.yml of the checkout (paths.settings_dir())."""
    from .. import paths
    return Path(settings_dir or paths.settings_dir()) / names.SETTINGS_FILE


# ------------------------------------------------------------------ the master switch (plan 3.9)


@dataclass(frozen=True)
class SwitchState:
    on: bool
    reason: str     # on | variable_not_on | settings_disabled | switch_unreadable


def variable_on(value) -> bool:
    """Exactly "on" (surrounding spaces ignored). "On", "true", "1" and unset are off."""
    return str(value if value is not None else "").strip() == "on"


def switch_state(env: dict | None = None, settings: Settings | None = None, live_value=None,
                 live_error: bool = False) -> SwitchState:
    """env: the run's environment (HARNESS_SELF_IMPROVE copied from vars by the workflow). live_value:
    the variable as just re-read through the API (gh.read_variable), when the caller re-checks mid-run;
    live_error: that read failed, which counts as off (fail closed)."""
    env = os.environ if env is None else env
    if live_error:
        return SwitchState(False, "switch_unreadable")
    value = live_value if live_value is not None else env.get(names.VAR_SWITCH)
    if not variable_on(value):
        return SwitchState(False, "variable_not_on")
    if settings is not None and not settings.enabled:
        return SwitchState(False, "settings_disabled")
    return SwitchState(True, "on")


def _unreadable(var: str, detail: str = ""):
    from .gh import SwitchUnreadable
    return SwitchUnreadable(0, f"{var} could not be read live{(' (' + detail + ')') if detail else ''}: nothing was "
                               "written; give the reader token (HARNESS_SI_VARS_TOKEN) Variables: read, or remove it so "
                               "the job uses the value it started with", var)


def require_on(env: dict | None = None, settings: Settings | None = None, live_value=None, live_error: bool = False) -> None:
    """Raises SwitchedOff when off, and gh.SwitchUnreadable (a GitHubError: exit 2, red) when the live
    read failed: an unreadable switch stops every write but is never reported as "off and green"."""
    if live_error:
        raise _unreadable(names.VAR_SWITCH)
    s = switch_state(env, settings, live_value, live_error)
    if not s.on:
        raise SwitchedOff(s.reason)


def require_live(reader, repo: str, env: dict | None = None, settings: Settings | None = None,
                 finding_issues: bool = False) -> None:
    """Before a write: the switch as fresh as this job can read it (gh.live_variable), then the
    settings. finding_issues: HARNESS_FINDING_ISSUES instead of the self-improvement switch."""
    from . import gh as ghmod
    env = os.environ if env is None else env
    var = names.VAR_FINDING_ISSUES if finding_issues else names.VAR_SWITCH
    try:
        live = ghmod.live_variable(reader, repo, var, env)
    except ghmod.GitHubError as exc:
        raise _unreadable(var, f"GitHub {exc.status}") from exc
    if finding_issues:
        require_finding_issues_on(env, live_value="" if live is None else live)
    else:
        require_on(env, settings, live_value="" if live is None else live)


class FindingIssuesOff(SwitchedOff):
    """The finding issues and backlog report switch is off (not the self-improvement switch)."""
    what = "finding issues and the backlog report are"


def finding_issues_state(env: dict | None = None, live_value=None, live_error: bool = False) -> SwitchState:
    """Rows 16 and 20: on only when HARNESS_FINDING_ISSUES is exactly `on` (re-read live before every
    write, like the master switch; unreadable is off). The self-improvement settings play no part."""
    env = os.environ if env is None else env
    if live_error:
        return SwitchState(False, "switch_unreadable")
    value = live_value if live_value is not None else env.get(names.VAR_FINDING_ISSUES)
    return SwitchState(True, "on") if variable_on(value) else SwitchState(False, "variable_not_on")


def require_finding_issues_on(env: dict | None = None, live_value=None, live_error: bool = False) -> None:
    if live_error:
        raise _unreadable(names.VAR_FINDING_ISSUES)
    s = finding_issues_state(env, live_value, live_error)
    if not s.on:
        raise FindingIssuesOff(s.reason)


# ------------------------------------------------------------------ the ignores file (Addendum A1)


@dataclass(frozen=True)
class Dismissal:
    fingerprint: str
    reason: str
    by: str
    date: date
    review_by: date
    signal: str = ""     # what it was, for people (the signal identity)
    repo: str = ""


@dataclass
class Ignores:
    active: dict = field(default_factory=dict)     # fingerprint -> Dismissal (review_by today or later)
    expired: list = field(default_factory=list)    # Dismissal: past review_by, surfaces again as a suggestion

    def dismissed(self, fingerprint: str, locked_class: str = "") -> bool:
        """True when the detector must not raise this fingerprint. A locked class is never dismissed."""
        if locked_class:
            LockedClass(locked_class)
            return False
        return fingerprint in self.active


IGNORE_KEYS = {"fingerprint", "reason", "by", "date", "review_by", "signal", "repo"}


def load_ignores(path: Path, today: date | None = None) -> Ignores:
    """.harness/self-improve-ignores.yml. A missing file is an empty one; a malformed one is a
    configuration error (never silently ignored)."""
    today = today or date.today()
    out = Ignores()
    path = Path(path)
    if not path.exists():
        return out
    raw = load_yaml(path) or {}
    if not isinstance(raw, dict) or set(raw) - {"version", "dismissed"}:
        raise PolicyError(f"{names.IGNORES_FILE}: top level holds version and dismissed only")
    if raw.get("version", 1) != 1:
        raise PolicyError(f"{names.IGNORES_FILE}: version must be 1")
    seen = set()
    for i, e in enumerate(raw.get("dismissed") or []):
        w = f"{names.IGNORES_FILE} dismissed[{i}]"
        if not isinstance(e, dict) or set(e) - IGNORE_KEYS or not {"fingerprint", "reason", "by", "date"} <= set(e):
            raise PolicyError(f"{w}: needs fingerprint, reason, by and date (review_by, signal, repo optional)")
        fp = str(e["fingerprint"])
        if not _FP.match(fp):
            raise PolicyError(f"{w}: fingerprint is the 24-character id from the suggestion's issue")
        if fp in seen:
            raise PolicyError(f"{w}: {fp} is listed twice")
        seen.add(fp)
        if not str(e["reason"] or "").strip():
            raise PolicyError(f"{w}: a dismissal needs a reason")
        if not (isinstance(e["by"], str) and _LOGIN.match(e["by"])) or e["by"].endswith("[bot]"):
            raise PolicyError(f"{w}: by is the login of the person who dismissed it (never a bot)")
        d = to_date(e["date"], w + ".date")
        rb = to_date(e["review_by"], w + ".review_by") if e.get("review_by") else d + timedelta(days=DISMISS_REVIEW_DAYS)
        if rb > d + timedelta(days=DISMISS_REVIEW_DAYS):
            raise PolicyError(f"{w}: review_by at most {DISMISS_REVIEW_DAYS} days after date")
        dis = Dismissal(fp, str(e["reason"]).strip(), e["by"], d, rb, str(e.get("signal") or ""), str(e.get("repo") or ""))
        if rb >= today:
            out.active[fp] = dis
        else:
            out.expired.append(dis)
    return out


def snooze_days(requested: int | None, locked_class: str = "") -> int:
    """The snooze length to apply: default 30 days, at most 180 (30 for a locked class)."""
    cap = LOCKED_SNOOZE_MAX_DAYS if locked_class else SNOOZE_MAX_DAYS
    days = SNOOZE_DEFAULT_DAYS if requested is None else int(requested)
    if days < 1:
        raise PolicyError("a snooze is at least 1 day")
    return min(days, cap)
