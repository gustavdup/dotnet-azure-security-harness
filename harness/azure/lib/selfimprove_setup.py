#!/usr/bin/env python3
"""setup.sh self-improve (4.0.0, group Z2): the parts that need harnesslib. Called by
harness/azure/steps/self-improve.sh with PYTHONPATH=harness/lib; never reads setup.env (the shell
passes the answers as SI_* environment variables) and never writes to GitHub.

  selfimprove_setup.py render --repo OWNER/REPO --out DIR
      DIR/.harness/self-improve.yml from the answers, checked with the harness's own loader; with engine
      cloud-agent also DIR/.github/workflows/copilot-setup-steps.yml and
      DIR/.github/agents/harness-self-improve.agent.md (harness/templates/copilot/). Prints the
      .harness/app.yml startup_smoke lines. Exit 0 written, 3 the answers give an invalid file.
  selfimprove_setup.py gate --settings FILE [--baseline FILE]
      Whether `self-improve on` may set the switch for a repo whose default-branch file is FILE (absent:
      the harness defaults). Exit 0 yes, 1 refused (the reason on stdout), 3 the file is not valid.
      --baseline (beta.5, Q17): the default branch's .harness/baseline.toml ('' when absent); engine
      cloud-agent is refused unless it records two code owners.
  selfimprove_setup.py identity --repo OWNER/REPO
      beta.5 (B5E): the agent identity floor, read with gh (read only). FAIL when the self-improvement App
      has the Workflows or Administration permission, is a code owner or a ruleset bypass actor, or the
      Copilot engine is chosen with one code owner; WARN when HARNESS_AGENT_LOGINS lacks the App's bot;
      ERROR when something cannot be read (never a pass). Exit 0, 1 a FAIL, 2 an ERROR.
  selfimprove_setup.py report --dir DIR --repo OWNER/REPO [--wanted-channel C]
      The status and doctor rows of one repo from what the shell read from GitHub into DIR (names
      only, never a secret value):
        self-improve.yml, self-improve-ignores.yml, updates.yml, app.yml   default-branch copies (absent: not in the repo)
        switch          the value of the repo variable HARNESS_SELF_IMPROVE; absent: not set
        switch.unreadable   present: the variable could not be read
        env-secrets     names of the environment harness-self-improve's secrets, one per line
        env-variables   names of that environment's variables, one per line
        env.unreadable  present: the environment's secrets could not be listed
        env.missing     present: the environment does not exist
        <file>.unreadable   present: that default-branch file could not be read (not a 404)
        repo-secrets    names of the repo-level secrets, one per line
        repo-variables  names of the repo variables, one per line
        copilot/<path>  the two Copilot files of the default branch, when present
        owner-type      Organization or User (an organization's repo needs no Copilot token)
      Exit 0, or 1 when doctor would count a problem (only while the switch or enabled is on).
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent.parent
TEMPLATES = ROOT / "harness" / "templates"
COPILOT_FILES = {  # template -> where it goes in the product repo (agent-locked: a person's pull request)
    "copilot/copilot-setup-steps.yml": ".github/workflows/copilot-setup-steps.yml",
    "copilot/harness-self-improve.agent.md": ".github/agents/harness-self-improve.agent.md",
}
ROLES = (("CREATE_ISSUE", "create_issue"), ("REVIEW_ISSUE", "review_issue"), ("PLAN", "plan"), ("CODE", "code"),
         ("REVIEW", "review"))
PER_ISSUE = (("SI_MAX_ATTEMPTS", "max_attempts"), ("SI_BUDGET_USD", "budget_usd"), ("SI_ACTIONS_MINUTES", "actions_minutes"),
             ("SI_WALL_HOURS", "wall_hours"), ("SI_REVIEW_ROUNDS", "review_rounds"))
LIMITS = (("SI_AUTO_STARTS_PER_DAY", "auto_starts_per_day"), ("SI_AUTO_STARTS_PER_WEEK", "auto_starts_per_week"),
          ("SI_OPEN_AGENT_PRS", "open_agent_prs"), ("SI_SPEND_USD_PER_DAY", "spend_usd_per_day"),
          ("SI_SPEND_USD_PER_MONTH", "spend_usd_per_month"), ("SI_ISSUES_PER_RUN", "issues_per_run"),
          ("SI_REOPEN_COOLDOWN_DAYS", "reopen_cooldown_days"))
DEFAULT_EFFORT = {"create_issue": "medium"}
_APPROVAL = re.compile(r"^([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)=([A-Za-z0-9][A-Za-z0-9-]{0,38})@(\d{4}-\d{2}-\d{2})$")


def _lib():
    sys.path.insert(0, str(ROOT / "harness" / "lib"))
    try:
        from harnesslib.selfimprove import config, health, names  # noqa: F401
    except ImportError as exc:  # pyyaml missing, or not a harness checkout
        print(f"error: the harness library cannot be loaded ({exc}): pip install -r harness/requirements.txt", file=sys.stderr)
        raise SystemExit(2)
    return config, health, names


def _v(env: dict, key: str, default: str = "") -> str:
    return str(env.get(key, "") or default).strip()


def approval(value: str, repo: str) -> tuple[str, str]:
    """(approved_by, approved_on) for repo from SI_DATA_APPROVALS, or ("", "")."""
    for part in (x.strip() for x in str(value or "").split(",")):
        m = _APPROVAL.match(part)
        if m and m.group(1).lower() == repo.lower():
            return m.group(2), m.group(3)
    return "", ""


def _q(s: str) -> str:
    return json.dumps(str(s))


def _num(s: str) -> str:
    return s if re.fullmatch(r"\d+(\.\d+)?", s) else _q(s)


def render_text(env: dict, repo: str) -> str:
    provider = _v(env, "SI_PROVIDER", "claude-subscription")
    by, on = approval(_v(env, "SI_DATA_APPROVALS"), repo)
    logins = [x.strip() for x in _v(env, "SI_GO_AHEAD_BY").split(",") if x.strip()]
    lines = [
        f"# Self-improvement settings for {repo} (4.0.0), written by harness/azure/setup.sh self-improve settings.",
        "# Goes to .harness/self-improve.yml on the default branch through a pull request (read from there only).",
        "# Off until BOTH are on: enabled below and the repo variable HARNESS_SELF_IMPROVE (setup.sh self-improve on).",
        "# The harness never merges or approves a pull request; a person always reviews and merges.",
        "version: 1",
        f"enabled: {'true' if _v(env, 'SI_SWITCH', 'off') == 'on' else 'false'}",
        f"provider: {provider}",
        f"code_engine: {_v(env, 'SI_CODE_ENGINE', 'runner')}",
        f"start: {_v(env, 'SI_START', 'never')}",
        "roles:",
    ]
    for up, role in ROLES:
        parts = []
        p = _v(env, f"SI_{up}_PROVIDER")
        if p:
            parts.append(f"provider: {p}")
        parts += [f"model: {_q(_v(env, f'SI_{up}_MODEL', 'auto'))}", f"effort: {_v(env, f'SI_{up}_EFFORT', DEFAULT_EFFORT.get(role, 'high'))}"]
        if role == "review":
            parts.append(f"copilot_code_review: {_q(_v(env, 'SI_COPILOT_CODE_REVIEW', 'off'))}")
        lines.append(f"  {role}: {{ {', '.join(parts)} }}")
    for head, keys in (("per_issue:", PER_ISSUE), ("limits:", LIMITS)):
        body = [f"  {k}: {_num(_v(env, e))}" for e, k in keys if _v(env, e)]
        lines += [head] + body if body else []   # none answered: the harness defaults
    lines += [f"go_ahead_by: [{', '.join(_q(x) for x in logins)}]",
              "data:",
              f"  approved_by: {_q(by)}" + ("" if by else "   # who decided this repo's code may go to the provider (empty: no AI call)"),
              f"  approved_on: {_q(on)}" + ("" if on else "   # YYYY-MM-DD"),
              '  never_send: ["**/appsettings.Production.json", "**/*.pfx", "**/*.p12", "**/*.snk", "**/*.key"]']
    return "\n".join(lines) + "\n"


def cmd_render(a, env=None) -> int:
    env = dict(os.environ if env is None else env)
    config, _health, names = _lib()
    out = Path(a.out)
    target = out / ".harness" / names.SETTINGS_FILE
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_text(env, a.repo), encoding="utf-8")
    try:
        s = config.load(target)
    except config.PolicyError as exc:
        print(f"refused: the answers give an invalid {names.SETTINGS_FILE} for {a.repo}: {exc}")
        target.unlink()
        return 3
    print(f"   {a.repo}: {target}")
    print(f"      enabled {'true' if s.enabled else 'false'}, provider {s.provider}, code engine {s.code_engine}, start {s.start}, "
          f"data approved: {'yes' if s.data_approved else 'no (no AI call until the team approves)'}")
    if any(s.role(r).provider == "claude-subscription" for _up, r in ROLES):
        from harnesslib.selfimprove.providers import claude_subscription as sub
        print(f"      provider claude-subscription: run claude setup-token (one person's Claude plan), put the token in "
              f"secret {sub.STORED_AS} of environment {names.ENVIRONMENT} and the day it was made "
              f"in repo variable {sub.MADE_ON_VAR} (YYYY-MM-DD); it lasts one year")
    if s.role("code").engine == "cloud-agent":
        for src, dst in COPILOT_FILES.items():
            d = out / dst
            d.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(TEMPLATES / src, d)
            print(f"      engine cloud-agent: {d}")
    else:
        # SETUP-11: an earlier cloud-agent run staged the Copilot files; the staged folder now matches the engine.
        for dst in COPILOT_FILES.values():
            d = out / dst
            if d.is_file():
                d.unlink()
                print(f"      removed from the staged folder (code engine is not cloud-agent): {d}")
    print("      .harness/app.yml (add or change in the same pull request):")
    print("        startup_smoke:")
    print(f"          run_on: {_v(env, 'SI_STARTUP_SMOKE', 'dependency-and-agent')}")
    return 0


def gate(settings_file: Path) -> tuple[int, str]:
    config, _h, names = _lib()
    try:
        s = config.load(settings_file if settings_file.exists() else None)
    except config.PolicyError as exc:
        return 3, f"its .harness/{names.SETTINGS_FILE} is not valid: {exc}"
    if not settings_file.exists():
        return 1, f"it has no .harness/{names.SETTINGS_FILE} on the default branch (setup.sh self-improve settings writes one; merge it first)"
    if not s.enabled:
        return 1, f"its .harness/{names.SETTINGS_FILE} on the default branch says enabled: false"
    if not s.data_approved:
        return 1, "data.approved_by and data.approved_on are empty: the team has not approved sending its code to the provider"
    return 0, "ok"


def cmd_gate(a) -> int:
    rc, why = gate(Path(a.settings))
    if rc == 0 and getattr(a, "baseline", None) is not None:
        # Q17 (B5E): the Copilot cloud-agent engine needs two code owners. --baseline "" : not on the default branch.
        if uses_copilot_engine(Path(a.settings)):
            bp = Path(a.baseline) if a.baseline else None
            refusal = copilot_engine_refusal(recorded_owners(bp.read_text(encoding="utf-8") if bp and bp.is_file() else None))
            if refusal:
                rc, why = 1, f"engine cloud-agent refused: {refusal}"
    print(why)
    return rc


def _lines(p: Path) -> list[str]:
    return [x.strip() for x in p.read_text(encoding="utf-8").splitlines() if x.strip()] if p.exists() else []


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def report(d: Path, repo: str, wanted_channel: str = "", live: bool = False) -> tuple[list[str], list[str], bool]:
    """(text lines, problems, counted): problems count only while the switch or enabled is on (or the file is invalid)."""
    config, health, names = _lib()
    text: list[str] = []
    problems: list[str] = []
    settings_file = d / names.SETTINGS_FILE
    try:
        settings = config.load(settings_file if settings_file.exists() else None)
    except config.PolicyError as exc:
        return ([f"Self-improvement for {repo}: its .harness/{names.SETTINGS_FILE} on the default branch is NOT valid"],
                [f"{names.SETTINGS_FILE}: {str(exc)[:300]}"], True)
    env_names = _lines(d / "env-secrets") + _lines(d / "env-variables")
    var_names = _lines(d / "repo-variables")
    switch_unreadable = (d / "switch.unreadable").exists()
    switch_value = (d / "switch").read_text(encoding="utf-8").strip() if (d / "switch").exists() else ""
    org = (d / "owner-type").exists() and (d / "owner-type").read_text(encoding="utf-8").strip() == "Organization"
    env = {"GITHUB_REPOSITORY": "", names.VAR_SWITCH: switch_value, health.ghmod.FAKE_ENV: "",
           health.OWNER_TYPE_ENV: "Organization" if org else "User"}
    env.update({n: "1" for n in env_names + var_names})   # present, never a value
    env[names.VAR_SWITCH] = switch_value                  # the values read: the switch itself
    # The token date is a value, not a presence flag (FX-R1a, SETUP-1): its real value when gh read it,
    # else left out (no date recorded: information), never "1".
    created = _lines(d / f"var-{names.VAR_CLAUDE_OAUTH_TOKEN_CREATED}")
    env.pop(names.VAR_CLAUDE_OAUTH_TOKEN_CREATED, None)
    if created:
        env[names.VAR_CLAUDE_OAUTH_TOKEN_CREATED] = created[0]
    old = os.environ.get("HARNESS_SETTINGS_DIR")
    os.environ["HARNESS_SETTINGS_DIR"] = str(d)
    try:
        s = health.gather(env, settings, client=None)
    finally:
        if old is None:
            os.environ.pop("HARNESS_SETTINGS_DIR", None)
        else:
            os.environ["HARNESS_SETTINGS_DIR"] = old
    s["repo"] = repo
    # Defaults shown because the file could not be fetched: not known to be off (C7 stays loud).
    s["settings_unreadable"] = (d / f"{names.SETTINGS_FILE}.unreadable").exists()
    if switch_unreadable:
        s["switch"], s["switch_reason"] = "off", "switch_unreadable"
    with contextlib.redirect_stdout(io.StringIO()):
        found = health.problems(s, settings, env, live=False)
    if org:
        found = [p for p in found if names.SECRET_COPILOT_TOKEN not in p]
        found = [p.replace("credentials not set for this run: ,", "credentials not set for this run:") for p in found]
    # Locally the environment's secrets are not in the shell: C1's credential lines are built from the names
    # GitHub listed, so "MISSING" means "not in environment harness-self-improve".
    text += health.text(s).splitlines()
    # setup reads no issues (no GitHub client): the counts of open tasks and snoozed suggestions are not
    # known here, so they are not shown (SETUP-9 a); the repo's own nightly and HX-SELFIMPROVE report them.
    text = [ln for ln in text if "GitHub not read" not in ln and not ln.lstrip().startswith("snoozed ")]
    text.append("  open tasks and snoozed suggestions: not read by setup")
    text.insert(1, f"  repo variable {names.VAR_SWITCH}: "
                + ("could not be read (gh needs a repo admin)" if switch_unreadable else (repr(switch_value) if switch_value else "not set")))
    if not settings_file.exists():
        text.insert(2, f"  no .harness/{names.SETTINGS_FILE} on the default branch: the harness defaults (enabled: false)")
    lim, pi = settings.limits, settings.per_issue
    text.append(f"  limits per issue: {pi['max_attempts']} attempts, USD {pi['budget_usd']}, {pi['actions_minutes']} Actions minutes, "
                f"{pi['wall_hours']} hours, {pi['review_rounds']} review rounds")
    text.append(f"  global limits: {lim['auto_starts_per_day']} automatic starts a day, {lim['auto_starts_per_week']} a week, "
                f"{lim['open_agent_prs']} open agent PRs, USD {lim['spend_usd_per_day']} a day, USD {lim['spend_usd_per_month']} a month, "
                f"{lim['issues_per_run']} issues a run")
    if (d / f"{names.SETTINGS_FILE}.unreadable").exists():
        problems.append(f".harness/{names.SETTINGS_FILE} could not be read from the default branch: the defaults are shown")
    if (d / "env.missing").exists():
        problems.append(f"environment {names.ENVIRONMENT} does not exist (repo-baseline creates it; the credentials go there)")
    branch_state = (_lines(d / "env-branch-state") or [""])[0]
    if branch_state == "ok":
        text.append(f"  environment {names.ENVIRONMENT}: limited to the default branch")
    elif branch_state and branch_state != "new" and not (d / "env.missing").exists():
        # FX-R1a SETUP-4: the environment holds every self-improvement secret; only the default branch may use it.
        why = {"empty": "it allows selected branches but lists none"}.get(branch_state, branch_state.split(": ", 1)[-1])
        problems.append(f"environment {names.ENVIRONMENT} is not limited to the default branch: {why} "
                        "(repo-baseline plan --apply, or Settings > Environments > Deployment branches: the default branch only)")
    if (d / "env.unreadable").exists():
        problems.append(f"the secrets of environment {names.ENVIRONMENT} could not be listed (gh needs a repo admin): credentials unknown")
        found = [p for p in found if not p.startswith("credentials not set")]
    repo_level = sorted(set(_lines(d / "repo-secrets")) & set(names.SECRETS))
    for n in repo_level:
        problems.append(f"secret {n} is set at repo level: self-improvement secrets belong in environment {names.ENVIRONMENT} only; delete the repo-level one")
    for v in (names.VAR_FULL_DRAFT_AUTHORS, names.VAR_AGENT_LOGINS):
        text.append(f"  repo variable {v}: {'set' if v in var_names else 'not set (repo-baseline sets it)'}")
    if settings.role("code").engine == "cloud-agent":
        for src, dst in COPILOT_FILES.items():
            have = d / "copilot" / dst
            if not have.exists():
                problems.append(f"engine cloud-agent: {dst} is not on the default branch (setup.sh self-improve settings stages it; merge it by pull request)")
            elif _sha(have) != _sha(TEMPLATES / src):
                text.append(f"  {dst}: differs from the harness template (fine when the team changed it on purpose)")
            else:
                text.append(f"  {dst}: present, as the harness template")
    smoke = ""
    if (d / "app.yml").exists():
        try:
            import yaml
            smoke = str(((yaml.safe_load((d / "app.yml").read_text(encoding="utf-8")) or {}).get("startup_smoke") or {}).get("run_on") or "")
        except Exception:  # noqa: BLE001 - shown, not judged here (the gate's app.yml check does that)
            smoke = "unreadable"
    text.append(f"  startup smoke (PR-10) run_on: {smoke or 'dependency-and-agent (default)'}")
    channel = "stable"
    if (d / "updates.yml").exists():
        try:
            sys.path.insert(0, str(ROOT / "harness" / "lib"))
            from harnesslib import updates
            channel = updates.load_updates(d / "updates.yml").harness_channel
        except Exception as exc:  # noqa: BLE001
            channel = f"not valid ({str(exc)[:120]})"
    line = f"  harness channel: {channel}"
    if wanted_channel and wanted_channel != channel:
        sys.path.insert(0, str(ROOT / "harness" / "lib"))
        from harnesslib import versions
        line += (f" (HARNESS_CHANNEL in setup.env is {wanted_channel}: with a clone of {repo} at /path/to/APP, run "
                 f"{versions.CHANNEL_SET_COMMAND} {wanted_channel}, then open a pull request)")
    text.append(line)
    if live:
        # doctor --live: one tiny call per role, with the credentials in this shell (the repo's own secrets
        # never leave GitHub; the names above are all setup can see of them).
        live_env = dict(os.environ)
        live_env[names.VAR_SWITCH] = switch_value
        if created:
            live_env[names.VAR_CLAUDE_OAUTH_TOKEN_CREATED] = created[0]   # the expiry is checked live too (SETUP-1)
        try:
            live_found = health.problems(s, settings, live_env, live=True)
        except Exception as exc:  # noqa: BLE001 - reported, never a crash of the report
            live_found = [f"the live check could not run: {type(exc).__name__}: {str(exc)[:200]}"]
        # A credential missing from this shell is not missing from the repo (its secret is checked above by
        # name): information, never a problem (SETUP-9 c).
        found += [f"live: {p} (not in this shell, so not tested) (information)" if "set the secret" in p else f"live: {p}"
                  for p in live_found if p not in found]
        text.append("  live check: one call per role made with the credentials in this shell")
    counted = s["switch"] == "on" or bool(settings.enabled)
    return text, problems + [_soft(p) for p in found], counted


# ------------------------------------------------------------------------------- identity floor (beta.5, B5E, S7)
# The self-improvement App and the Copilot cloud agent are agents: never a code owner, never a ruleset bypass actor,
# and the App holds neither the Workflows nor the Administration permission (Q12). Read only: nothing is written.

ID_OK, ID_WARN, ID_FAIL, ID_ERROR = "OK", "WARN", "FAIL", "ERROR"
FORBIDDEN_APP_PERMISSIONS = ("workflows", "administration")
COPILOT_PREFIX = "copilot"               # copilot-swe-agent, Copilot: the Copilot cloud agent's logins
KEY_FILE_ENV = "HARNESS_SI_APP_KEY_FILE"  # the owner's local copy of the App's private key (never read by the harness)
_OWNER_TOKEN = re.compile(r"^@?([A-Za-z0-9][A-Za-z0-9._/-]*(?:\[bot\])?)$")


def _login(x: str) -> str:
    return str(x or "").strip().lstrip("@").lower()


def codeowners_logins(text: str | None) -> set[str]:
    """Every owner named in a CODEOWNERS text, lower case, `@` dropped (teams as org/team; emails left out)."""
    out: set[str] = set()
    for line in (text or "").splitlines():
        body = line.split("#", 1)[0].split()
        for tok in body[1:]:
            m = _OWNER_TOKEN.match(tok)
            if m and tok.startswith("@"):
                out.add(_login(m.group(1)))
    return out


def recorded_owners(baseline_text: str | None) -> list[str] | None:
    """[code_owners] owners of a baseline.toml text (lower case); None when the file or the key is absent or unreadable."""
    if not baseline_text:
        return None
    import tomllib
    try:
        data = tomllib.loads(baseline_text)
    except tomllib.TOMLDecodeError:
        return None
    owners = (data.get("code_owners") or {}).get("owners")
    if not isinstance(owners, list):
        return None
    out: list[str] = []
    for x in owners:   # distinct people only (GitHub logins are case-insensitive); a placeholder is nobody
        n = _login(x)
        if n and "change-me" not in n and n not in out:
            out.append(n)
    return out


def is_agent_login(login: str, agent_logins) -> bool:
    """A bot, the App, the Copilot cloud agent or a configured agent login (with or without [bot])."""
    x = _login(login)
    bare = x[:-5] if x.endswith("[bot]") else x
    agents = {_login(a) for a in agent_logins or () if str(a).strip()}
    agents |= {a[:-5] for a in list(agents) if a.endswith("[bot]")}
    return (x.endswith("[bot]") or bare.startswith(COPILOT_PREFIX) or bare == "github-actions"
            or x in agents or bare in agents)


def identity_floor(app: dict | None, codeowners_text: str | None, owners: list[str] | None,
                   rulesets: list[dict] | None, agent_logins) -> list[tuple[str, str]]:
    """The identity floor as (level, line). app: {"slug", "id", "permissions"} read from GitHub, or {"error": why}
    when it could not be read, or None when no self-improvement App is configured. rulesets: each ruleset with its
    bypass_actors, or None when they could not be read. Never OK when anything could not be read."""
    out: list[tuple[str, str]] = []
    co = codeowners_logins(codeowners_text)
    named = co | set(owners or ())
    copilot = sorted(x for x in named if x.startswith(COPILOT_PREFIX))
    if copilot:
        out.append((ID_FAIL, f"the Copilot cloud agent is a code owner ({', '.join(copilot)}): remove it from CODEOWNERS "
                             "and [code_owners] (an agent never approves a change to the integrity paths)"))
    if app is None:
        out.append((ID_OK, "no self-improvement App configured (HARNESS_SI_APP_ID not set): App floor not applicable"))
        return out
    if app.get("error"):
        out.append((ID_ERROR, f"the self-improvement App's permissions could not be read: {app['error']}. Set "
                              f"{KEY_FILE_ENV} to your local copy of the App's private key, or read them in the App's "
                              "settings (Permissions): Workflows and Administration must be absent"))
        return out
    perms = app.get("permissions")
    slug = str(app.get("slug") or "")
    bot = f"{slug}[bot]".lower() if slug else ""
    if not isinstance(perms, dict):
        out.append((ID_ERROR, "the self-improvement App's permissions were not returned"))
    else:
        for p in FORBIDDEN_APP_PERMISSIONS:
            if p in perms:
                out.append((ID_FAIL, f"the self-improvement App {bot or slug} has the {p.capitalize()} permission "
                                     f"({perms[p]}): remove it in the App's settings (Permissions), then accept the change "
                                     "on the installation"))
        if not any(p in perms for p in FORBIDDEN_APP_PERMISSIONS):
            out.append((ID_OK, f"the self-improvement App {bot or slug} has neither the Workflows nor the Administration permission"))
    if bot:
        if bot in named or slug.lower() in named:
            out.append((ID_FAIL, f"the self-improvement App {bot} is a code owner: remove it from CODEOWNERS and [code_owners]"))
        agents = {_login(a) for a in agent_logins or ()}
        if bot not in agents:
            out.append((ID_WARN, f"HARNESS_AGENT_LOGINS does not list {bot}: HX-BOTPR and the Integrity checks would not "
                                 "judge its pull requests as an agent's (repo-baseline sets it)"))
    if rulesets is None:
        out.append((ID_ERROR, "the rulesets could not be read (gh needs a repo admin): cannot tell whether the App can bypass one"))
    else:
        app_id = app.get("id")
        for rs in rulesets:
            for a in rs.get("bypass_actors") or []:
                if a.get("actor_type") == "Integration" and app_id is not None and str(a.get("actor_id")) == str(app_id):
                    out.append((ID_FAIL, f"the self-improvement App is a bypass actor of ruleset '{rs.get('name')}': remove it"))
    return out


def identity_problems(found: list[tuple[str, str]]) -> list[str]:
    """Doctor problem lines from identity_floor: FAIL and ERROR count, WARN is a warning."""
    out = []
    for level, line in found:
        if level in (ID_FAIL, ID_ERROR):
            out.append(f"identity floor {level}: {line}")
        elif level == ID_WARN:
            out.append(f"identity floor: {line} {WARNING}")
    return out


def _b64url(b: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def app_jwt(app_ref: str, key_file: str, now: int | None = None, openssl: str = "openssl") -> str:
    """A GitHub App JWT (RS256, 9 minutes) signed with openssl from the owner's local key file. The key never
    leaves openssl; the JWT is used for one read (GET repos/{repo}/installation) and is not stored."""
    import subprocess
    import time
    t = int(time.time() if now is None else now)
    head = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = _b64url(json.dumps({"iat": t - 60, "exp": t + 540, "iss": str(app_ref)}, separators=(",", ":")).encode())
    msg = f"{head}.{body}".encode()
    p = subprocess.run([openssl, "dgst", "-sha256", "-sign", key_file], input=msg, capture_output=True, timeout=30)
    if p.returncode != 0 or not p.stdout:
        raise RuntimeError("openssl could not sign with the key file")
    return f"{head}.{body}.{_b64url(p.stdout)}"


def _gh(args: list[str]) -> tuple[int, str]:
    import subprocess
    try:
        p = subprocess.run(["gh", *args], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, str(exc)
    return p.returncode, p.stdout if p.returncode == 0 else (p.stderr or p.stdout)


class Unreadable(Exception):
    """A file or variable gh could not read (not a 404): the identity floor reports ERROR, never treats it as absent."""


def _absent(out: str) -> bool:
    low = (out or "").lower()
    return "404" in low or "not found" in low


def _gh_file(repo: str, path: str, gh=_gh) -> str | None:
    """The default branch's file; None when absent (404); Unreadable on any other failure."""
    rc, out = gh(["api", f"repos/{repo}/contents/{path}", "-H", "Accept: application/vnd.github.raw"])
    if rc == 0:
        return out
    if _absent(out):
        return None
    raise Unreadable(f"{path}: {out.strip()[:120] or 'gh failed'}")


def _gh_var(repo: str, name: str, gh=_gh) -> str:
    """The variable (environment harness-self-improve first, then the repo); "" when not set; Unreadable otherwise."""
    for extra in (["--env", names_env()], []):
        rc, out = gh(["variable", "get", name, "--repo", repo, *extra])
        if rc == 0 and out.strip():
            return out.strip()
        if rc != 0 and not _absent(out):
            raise Unreadable(f"variable {name}: {out.strip()[:120] or 'gh failed'}")
    return ""


def names_env() -> str:
    _c, _h, names = _lib()
    return names.ENVIRONMENT


def read_app(repo: str, app_ref: str, owner_type: str, gh=_gh, env=None, fetch=None) -> dict:
    """{"slug", "id", "permissions"} of the App's installation on repo, or {"error": why}. With the owner's key file
    (HARNESS_SI_APP_KEY_FILE): GET repos/{repo}/installation with an App JWT. An organization's repo: the
    organization's installations with the owner's gh token (organization admin). Otherwise unreadable: GitHub
    answers GET /user/installations only to an App's user token, and GET /apps/{slug} 404s for a private App."""
    env = os.environ if env is None else env
    key = str(env.get(KEY_FILE_ENV) or "").strip()
    if key:
        try:
            jwt = app_jwt(app_ref, key)
            if fetch is None:
                import urllib.request
                req = urllib.request.Request(f"https://api.github.com/repos/{repo}/installation", headers={
                    "Authorization": f"Bearer {jwt}", "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "harness-self-improve-doctor"})
                with urllib.request.urlopen(req, timeout=30) as r:   # noqa: S310 - fixed https host
                    d = json.loads(r.read().decode())
            else:
                d = fetch(repo, jwt)
        except Exception as exc:  # noqa: BLE001 - reported as ERROR, never a pass
            return {"error": f"the installation could not be read with the key file ({type(exc).__name__})"}
        return {"slug": d.get("app_slug"), "id": d.get("app_id"), "permissions": d.get("permissions")}
    if owner_type == "Organization":
        org = repo.split("/", 1)[0]
        rc, out = gh(["api", f"orgs/{org}/installations?per_page=100"])
        if rc != 0:
            return {"error": f"the organization's installations could not be listed ({out.strip()[:120]})"}
        try:
            inst = json.loads(out).get("installations") or []
        except (ValueError, AttributeError):
            return {"error": "the organization's installations were not readable"}
        ref = str(app_ref).strip().lower()
        for i in inst:
            if ref in (str(i.get("app_id")), str(i.get("client_id") or "").lower(), str(i.get("app_slug") or "").lower()):
                return {"slug": i.get("app_slug"), "id": i.get("app_id"), "permissions": i.get("permissions")}
        return {"error": f"no installation of App {app_ref} on organization {org}"}
    return {"error": f"{KEY_FILE_ENV} is not set (a personal account's App installations are readable only with the "
                     "App's key)"}


def read_rulesets(repo: str, gh=_gh) -> list[dict] | None:
    rc, out = gh(["api", f"repos/{repo}/rulesets?includes_parents=true&per_page=100"])
    if rc != 0:
        return None
    try:
        listing = json.loads(out)
    except ValueError:
        return None
    full = []
    for x in listing if isinstance(listing, list) else []:
        rc, d = gh(["api", f"repos/{repo}/rulesets/{x.get('id')}"])
        try:
            dd = json.loads(d) if rc == 0 else None
        except ValueError:
            dd = None
        if not isinstance(dd, dict) or "bypass_actors" not in dd:
            return None
        full.append(dd)
    return full


def gather_identity(repo: str, gh=_gh, env=None, fetch=None) -> list[tuple[str, str]]:
    """Read what identity_floor needs (read only) and judge it. Anything unreadable is ERROR."""
    try:
        return _gather_identity(repo, gh, env, fetch)
    except Unreadable as exc:
        return [(ID_ERROR, f"could not read {exc} (gh signed in as a repo admin?): the identity floor cannot be judged")]


def _gather_identity(repo: str, gh=_gh, env=None, fetch=None) -> list[tuple[str, str]]:
    _c, _h, names = _lib()
    app_ref = _gh_var(repo, names.VAR_APP_ID, gh)
    agents = [x.strip() for x in (_gh_var(repo, names.VAR_AGENT_LOGINS, gh) + "," +
                                  _gh_var(repo, names.VAR_WRITER_LOGINS, gh)).split(",") if x.strip()]
    co = None
    for loc in (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"):
        co = _gh_file(repo, loc, gh)
        if co is not None:
            break
    owners = recorded_owners(_gh_file(repo, ".harness/baseline.toml", gh))
    app = None
    rulesets: list[dict] | None = []
    if app_ref:
        rc, otype = gh(["api", f"repos/{repo}", "-q", ".owner.type"])
        app = read_app(repo, app_ref, otype.strip() if rc == 0 else "", gh, env, fetch)
        rulesets = read_rulesets(repo, gh)
    return identity_floor(app, co, owners, rulesets, agents)


def uses_copilot_engine(settings_file: Path | None) -> bool:
    """Whether the code role runs on the Copilot cloud agent, read with the harness's own loader (code_engine,
    roles.code.engine and the central defaults alike). Raises the loader's PolicyError on an invalid file."""
    config, _h, _n = _lib()
    return config.load(settings_file if settings_file and settings_file.is_file() else None).role("code").engine == "cloud-agent"


def copilot_engine_refusal(owners: list[str] | None) -> str:
    """Q17: the Copilot cloud-agent engine needs two code owners (one owner cannot approve the agent's pull requests
    and the single-owner bypass would let them merge unreviewed). "" when allowed."""
    if owners is None:
        return ("the Copilot engine needs a second owner to approve its pull requests: no [code_owners] owners are "
                "recorded in .harness/baseline.toml on the default branch (run repo-baseline code-owners)")
    if len(owners) < 2:
        return "the Copilot engine needs a second owner to approve its pull requests"
    return ""


# FXR2 SETUPREL2-6: the subscription token's 30-day notice is a warning (the token still works), never a
# problem that fails doctor; "expired" and "not a date" still count.
_TOKEN_WARNING = re.compile(r"the Claude subscription token \(made [0-9-]+\) expires on [0-9-]+ \([0-9]+ days\)")
WARNING = "(warning, it still works)"


def _soft(p: str) -> str:
    return f"{p} {WARNING}" if _TOKEN_WARNING.search(p) and not p.endswith(WARNING) else p


def counts(p: str) -> bool:
    """A problem line that makes doctor fail: not information, not a warning."""
    return not (p.endswith("(information)") or p.endswith(WARNING))


def cmd_report(a) -> int:
    text, problems, counted = report(Path(a.dir), a.repo, a.wanted_channel or "", live=bool(a.live))
    print("\n".join(text))
    real = [p for p in problems if counts(p)]
    if problems:
        print("  problems:" if counted else "  notes (self-improvement is off here, so none counts as a problem):")
        for p in problems:
            print(f"    - {p}")
    return 1 if counted and real else 0


def cmd_identity(a, gh=_gh, env=None, fetch=None) -> int:
    """beta.5 (B5E, S7, Q17): the identity floor of one repo, read only. Exit 0 pass, 1 a FAIL, 2 an ERROR."""
    found = gather_identity(a.repo, gh, env, fetch)
    config, _h, names = _lib()
    import tempfile
    try:
        settings_text = _gh_file(a.repo, f".harness/{names.SETTINGS_FILE}", gh)
        with tempfile.TemporaryDirectory() as t:
            f = None
            if settings_text is not None:
                f = Path(t) / names.SETTINGS_FILE
                f.write_text(settings_text, encoding="utf-8")
            copilot = uses_copilot_engine(f)
        if copilot:
            why = copilot_engine_refusal(recorded_owners(_gh_file(a.repo, ".harness/baseline.toml", gh)))
            if why:
                found.append((ID_FAIL, f"engine cloud-agent refused: {why}"))
    except Unreadable as exc:
        found.append((ID_ERROR, f"could not read {exc}: the Copilot engine rule (Q17) cannot be judged"))
    except config.PolicyError as exc:
        found.append((ID_ERROR, f".harness/{names.SETTINGS_FILE} is not valid ({str(exc)[:160]}): Q17 cannot be judged"))
    print(f"  identity floor for {a.repo}:")
    for level, line in found:
        print(f"    {level}: {line}")
    if any(lvl == ID_ERROR for lvl, _ in found):
        return 2
    return 1 if any(lvl == ID_FAIL for lvl, _ in found) else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("render")
    r.add_argument("--repo", required=True)
    r.add_argument("--out", required=True)
    g = sub.add_parser("gate")
    g.add_argument("--settings", required=True)
    g.add_argument("--baseline", default=None, help="the default branch's .harness/baseline.toml ('' when absent): Q17")
    p = sub.add_parser("report")
    p.add_argument("--dir", required=True)
    p.add_argument("--repo", required=True)
    p.add_argument("--wanted-channel", default="")
    p.add_argument("--live", action="store_true", help="doctor --live: one tiny call per role (credentials from this shell)")
    i = sub.add_parser("identity")
    i.add_argument("--repo", required=True)
    a = ap.parse_args(argv)
    return {"render": cmd_render, "gate": cmd_gate, "report": cmd_report, "identity": cmd_identity}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
