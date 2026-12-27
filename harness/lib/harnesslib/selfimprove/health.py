"""HX-SELFIMPROVE (the feature's own health: misuse, stale instructions, credentials missing while
on, caps), and the status and doctor commands (setup.sh self-improve status and doctor, group Z2,
call these). All three only read; they run whatever the switch says (cli.SWITCH_EXEMPT).

    status [--json] [--out F]   switch, provider, engine, start policy, roles (model, effort, honoured),
                                credentials (names and present or not, never values), open tasks by
                                state, snoozed and dismissed suggestions, the global counters and limits;
                                plus the nightly self_improve_status row (collect.si_row)
    doctor [--live]             everything status shows, plus the problems in plain words; exit 1 when any
    health                      HX-SELFIMPROVE result file: FAIL on a merge by a harness or agent identity,
                                harness activity while switched off, stale agent instructions or missing
                                credentials while on; caps reached are reported in DETAIL
"""
from __future__ import annotations

import json
import os
import re
from datetime import timedelta
from pathlib import Path

from .. import collect, paths, result
from . import config, ghfacts, limits, names
from . import gh as ghmod
from .model import Role

CHECK_ID = "HX-SELFIMPROVE"
RESULTS = Path(os.environ.get("HARNESS_RESULTS_DIR", "harness-out/results"))
ACTIVITY_WINDOW_HOURS = 24
# merge_by_harness looks back this many days (B6): a missed nightly or two still sees a merge, and one
# old merge does not fail every nightly for ever.
MERGE_WINDOW_DAYS = 8

# Names (never values) each provider and engine needs, used when the adapter does not list its own.
PROVIDER_CREDENTIALS = {
    "copilot": (names.SECRET_COPILOT_TOKEN,),
    "claude": (names.SECRET_ANTHROPIC_API_KEY,),
    "claude-subscription": (names.SECRET_CLAUDE_OAUTH_TOKEN,),
    "foundry": (names.VAR_AZURE_CLIENT_ID, names.VAR_AZURE_TENANT_ID, names.VAR_AZURE_SUBSCRIPTION_ID,
                names.VAR_FOUNDRY_RESOURCE),
    "fake": (),
}
ENGINE_CREDENTIALS = {"runner": (names.VAR_APP_ID, names.SECRET_APP_PRIVATE_KEY),
                      "cloud-agent": (names.SECRET_AGENT_TOKEN,)}


def _settings(env):
    return config.load(config.repo_settings_file(), allow_fake=bool(env.get(ghmod.FAKE_ENV)))


def _provider(name: str):
    try:
        from . import providers
        return providers.get(name)
    except Exception:  # noqa: BLE001 - an adapter not built yet (A1) or failing to load is reported, not fatal
        return None


OWNER_TYPE_ENV = "HARNESS_REPO_OWNER_TYPE"      # Organization or User, when the caller knows it (setup)
# The self-improvement caller's file name: its newest scheduled run is the status row's last_run (SI-4).
SI_WORKFLOW_FILES = ("self-improve.yml",)
SI_PR_WORKFLOW = "self-improve-pr.yml"        # the pull_request_target routes, apart (GitHub may block them)
STOPS_WINDOW_DAYS = 7
# The "Issues" row of Harness health (beta.4): a closed task issue keeps one row a night for this many
# days, so the dashboard sees when it closed (the first night it shows closed) even after a missed night.
ISSUE_CLOSED_DAYS = 8


def owner_type(env: dict, client=None, repo: str = "") -> str:
    """Organization or User for the repo's owner: from the caller (env), the event payload, or the API."""
    v = str(env.get(OWNER_TYPE_ENV, "")).strip()
    if v:
        return v
    try:
        ev = json.loads(Path(env["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8")) if env.get("GITHUB_EVENT_PATH") else {}
        v = str((((ev or {}).get("repository") or {}).get("owner") or {}).get("type") or "")
    except (OSError, ValueError, AttributeError):
        v = ""
    if v or client is None or not repo:
        return v
    try:
        return str(((client.request("GET", f"/repos/{repo}") or {}).get("owner") or {}).get("type") or "")
    except ghmod.GitHubError:
        return ""


def credentials(settings, env: dict, org: bool = False) -> dict:
    """name -> present (bool). Names only; a value is never read beyond "is it set". An organization's
    repo needs no Copilot token: the job token with copilot-requests: write bills the organization (plan 3.2)."""
    need: list = []
    for role in Role:
        spec = settings.role(role.value)
        p = _provider(spec.provider)
        creds = tuple(getattr(p, "credentials", ()) or ()) if p is not None else PROVIDER_CREDENTIALS.get(spec.provider, ())
        if org:
            creds = tuple(c for c in creds if c != names.SECRET_COPILOT_TOKEN)
        need += [c for c in creds if c not in need]
        if role is Role.CODE:
            need += [c for c in ENGINE_CREDENTIALS.get(spec.engine, ()) if c not in need]
    return {n: bool(str(env.get(n, "")).strip()) for n in need}


def uses_provider(settings, name: str) -> bool:
    return any(settings.role(r.value).provider == name for r in Role)


def claude_token(settings, env: dict, client=None, repo: str = "", today=None) -> dict:
    """Provider claude-subscription only: the token's age from HARNESS_SI_CLAUDE_OAUTH_TOKEN_CREATED
    (the job's env, else the repo variable read live). {} when no role uses that provider, else
    {created, level, message}; level "" fine, info (no date), warn (30 days or less), expired, bad."""
    if not uses_provider(settings, "claude-subscription"):
        return {}
    from .providers.claude_subscription import token_expiry
    created = str(env.get(names.VAR_CLAUDE_OAUTH_TOKEN_CREATED, "") or "").strip()
    if not created and client is not None and repo:
        try:
            created = str(ghmod.live_variable(client, repo, names.VAR_CLAUDE_OAUTH_TOKEN_CREATED, env) or "").strip()
        except ghmod.GitHubError:
            created = ""
    level, message = token_expiry(created, today or ghfacts.utcnow().date())
    return {"created": created, "level": level, "message": message}


def _roles(settings) -> dict:
    out = {}
    for role in Role:
        spec = settings.role(role.value)
        p = _provider(spec.provider)
        try:
            honoured = p.honours(spec) if p else None
        except NotImplementedError:
            honoured = None
        out[role.value] = {"provider": spec.provider, "model": spec.model, "effort": spec.effort,
                           "engine": spec.engine, "honoured": honoured if honoured is not None else "unknown"}
    return out


def _client(env):
    try:
        return ghmod.client(env, read_only=True)
    except ghmod.GitHubError:
        return None


def gather(env: dict | None = None, settings=None, client=None, now=None) -> dict:
    env = dict(os.environ if env is None else env)
    settings = settings or _settings(env)
    repo = str(env.get("GITHUB_REPOSITORY", "")).strip()
    client = client if client is not None else (_client(env) if repo else None)
    live, live_error = None, False
    if client is not None and repo:
        try:
            live = ghmod.live_variable(client, repo, names.VAR_SWITCH, env) or ""
        except ghmod.GitHubError:
            live_error = True
    sw = config.switch_state(env, settings, live_value=live, live_error=live_error)
    if now is None:
        clock = getattr(client, "now", None)
        now = ghfacts.parse_time(clock()) if callable(clock) else ghfacts.utcnow()
    ignores = config.load_ignores(paths.settings_dir() / names.IGNORES_FILE, now.date())
    org = owner_type(env, client, repo) == "Organization"
    out = {"repo": repo, "switch": "on" if sw.on else "off", "switch_reason": sw.reason, "enabled": settings.enabled,
           "provider": settings.provider, "code_engine": settings.code_engine, "start_policy": settings.start,
           "roles": _roles(settings), "credentials": credentials(settings, env, org), "organization": org,
           "data_approved": settings.data_approved, "go_ahead_by": list(settings.go_ahead_by),
           "handoff_to": list(settings.handoff_to), "per_issue": dict(settings.per_issue), "limits": dict(settings.limits),
           "categories": {c: settings.category_enabled(c) for c in names.CATEGORIES},
           "dismissed": len(ignores.active), "dismissals_due": len(ignores.expired), "github": client is not None,
           "tasks": {}, "counters": {}, "snoozed": 0, "stops_7d": 0, "last_run": "", "settings_source": settings.source,
           "claude_token": claude_token(settings, env, client, repo, now.date()),
           "callers_missing_secrets": callers_missing_names(paths.home(), paths.repo())}
    if client is None or not repo:
        return out
    try:
        writers = ghfacts.writer_logins(env)
        counts = {"waiting": 0, "working": 0, "needs_human": 0, "open": 0}
        week = now - timedelta(days=STOPS_WINDOW_DAYS)
        rows = []
        for issue in client.paginate(f"/repos/{repo}/issues", {"state": "all", "labels": names.LABEL_TASK}):
            if not ghfacts.is_task_issue(issue, writers):
                continue
            labels = ghfacts.labels_of(issue)
            r = issue_row(repo, issue, labels, now, env)
            if r is not None:
                rows.append(r)
            updated = ghfacts.parse_time(issue.get("updated_at"))
            if updated is None or updated >= week:
                out["stops_7d"] += sum(1 for r in ghfacts.records(client, repo, int(issue["number"]), writers)
                                       if r.kind == "stop" and r.at >= week)
            if names.LABEL_SNOOZE in labels:
                out["snoozed"] += 1
            if issue.get("state") != "open":
                continue
            counts["open"] += 1
            if names.LABEL_NEEDS_HUMAN in labels:
                counts["needs_human"] += 1
            elif names.LABEL_WORKING in labels:
                counts["working"] += 1
            else:
                counts["waiting"] += 1
        # The listing was read in full: the marker row says so, also with no issue open (a repo whose last
        # issue closed then shows none, never its old rows).
        out["issue_rows"] = rows + [collect.si_row(names.RECORD_ISSUE, **_row_base(repo, env), stage="snapshot",
                                                   row_count=counts["open"])]
        out["tasks"], out["last_run"] = counts, last_run(client, repo)
        out["pr_trigger_blocked"] = pr_trigger_blocked(client, repo)
        out["pr_workflow_missing"] = pr_workflow_missing(client, repo)
        out["labels_missing"] = labels_missing(client, repo)
        out["counters"] = limits.counters(client, repo, now, writers).__dict__
        out["waits_now"] = limits.global_wait(settings, limits.GlobalCounters(**out["counters"])) or ""
    except ghmod.GitHubError as exc:
        out["github_error"] = str(exc)[:200]
    return out


def callers_missing_names(home: Path, root: Path) -> dict:
    """{caller file: [secret names]} for the self-improvement callers in this checkout that do not pass a
    secret their template passes by name (FIX5-4). GitHub gives a called job in an environment that
    environment's secret only when the caller names it too; a name not passed is an empty string, with
    no error, so a reader token stored in the environment would never reach the jobs. {} when the
    callers or the templates are not there."""
    from .. import install
    out = {}
    for name in install.OPTIONAL:
        caller, tpl = Path(root) / ".github" / "workflows" / name, Path(home) / "templates" / "caller" / name
        try:
            text, want = caller.read_text(encoding="utf-8"), tpl.read_text(encoding="utf-8")
        except OSError:
            continue
        missing = install.add_by_name(text, want)[1]
        if missing:
            out[f".github/workflows/{name}"] = missing
    return out


def callers_text(missing: dict) -> str:
    parts = [f"{f} does not pass {', '.join(n)}" for f, n in sorted(missing.items())]
    return ("; ".join(parts) + ": a secret of the environment " + names.ENVIRONMENT + " that the caller does not "
            "name never reaches the harness jobs (for the reader token: switching off acts only from the next run). "
            "Add the lines under secrets: as the caller template does (install-callers adds them)")


def labels_missing(client, repo: str) -> list:
    """The self-improvement labels the repo does not have (names.LABELS, the finding label aside).
    GitHub creates a label the harness adds to an issue, but a person can only pick one that exists:
    without harness-go-ahead nobody can give a go-ahead. The first scan with a finding creates them
    (triage), as does `repo-baseline plan --apply`. [] when the labels cannot be read."""
    try:
        have = {str(x.get("name", "")) for x in client.paginate(f"/repos/{repo}/labels")}
    except ghmod.GitHubError:
        return []
    return [n for n in names.LABELS if si_label(n) and n not in have]


def pr_trigger_blocked(client, repo: str) -> str:
    """The newest run of self-improve-pr.yml when it failed to start (startup_failure): GitHub blocks
    pull_request_target in public repositories unless an owner's Actions policy allows it. "" when
    the newest run started, there is none, or the runs cannot be read."""
    try:
        data = client.request("GET", f"/repos/{repo}/actions/workflows/{SI_PR_WORKFLOW}/runs", params={"per_page": 5}) or {}
    except ghmod.GitHubError:
        return ""
    runs = sorted(data.get("workflow_runs") or [], key=lambda r: str(r.get("created_at") or ""))
    if runs and runs[-1].get("conclusion") == "startup_failure":
        return str(runs[-1].get("created_at") or "") or "yes"
    return ""


def pr_workflow_missing(client, repo: str) -> bool:
    """True when GitHub knows no workflow file self-improve-pr.yml in the repo (404), SI3-7. Any other
    answer (found, or an error) is False: only a sure "not there" is reported."""
    try:
        client.request("GET", f"/repos/{repo}/actions/workflows/{SI_PR_WORKFLOW}")
    except ghmod.GitHubError as exc:
        return getattr(exc, "status", None) == 404
    return False


def last_run(client, repo: str) -> str:
    """When self-improvement last ran on its schedule: the newest completed scheduled run of the
    caller (SI_WORKFLOW_FILES) that succeeded; without one, when the switch variable was last set (turned on). ""
    when neither is known. SI-4 fires when the switch is on and this is empty or older than 8 days."""
    newest = ""
    for wf in SI_WORKFLOW_FILES:
        try:
            data = client.request("GET", f"/repos/{repo}/actions/workflows/{wf}/runs",
                                  params={"event": "schedule", "status": "completed", "per_page": 20}) or {}
        except ghmod.GitHubError:
            continue
        for run in data.get("workflow_runs") or []:
            if run.get("event") not in (None, "schedule") or (run.get("status") not in (None, "completed")):
                continue
            if run.get("conclusion") not in (None, "success"):
                continue          # a weekly run that always fails is no "last run" (SETUP-8)
            newest = max(newest, str(run.get("updated_at") or run.get("created_at") or ""))
    if newest:
        return newest
    try:
        v = client.request("GET", f"/repos/{repo}/actions/variables/{names.VAR_SWITCH}") or {}
    except ghmod.GitHubError:
        return ""
    return str(v.get("updated_at") or v.get("created_at") or "")


def _row_base(repo: str, env: dict) -> dict:
    return {"repo": repo, "workflow": env.get("GITHUB_WORKFLOW", ""), "run_id": env.get("GITHUB_RUN_ID", "")}


def issue_state(issue: dict, labels: list) -> str:
    """The state of a task issue from its labels and GitHub state (collect.SI_ISSUE_STATES). Open: stopped
    (handed to a person with a stop reason) and needs-person (issue only: a person makes the change by
    design) both carry harness-needs-human; new has no state label yet."""
    if issue.get("state") != "open":
        if names.LABEL_SNOOZE in labels:
            return "snoozed"
        return "dismissed" if names.LABEL_WONTFIX in labels else "closed"
    if names.LABEL_NEEDS_HUMAN in labels:
        from .issues import is_issue_only
        return "needs-person" if is_issue_only(issue.get("body") or "") else "stopped"
    if names.LABEL_WORKING in labels:
        return "working"
    return "waiting" if names.LABEL_WAITING in labels else "new"


def issue_row(repo: str, issue: dict, labels: list, now, env: dict) -> dict | None:
    """One self_improve_issue row for an open task issue, or one closed in the last ISSUE_CLOSED_DAYS; None
    for an older closed one. From the issue listing only (no call per issue)."""
    from .issues import is_issue_only
    state = issue_state(issue, labels)
    if state in ("closed", "snoozed", "dismissed"):
        closed = ghfacts.parse_time(issue.get("closed_at"))
        if closed is None or closed < now - timedelta(days=ISSUE_CLOSED_DAYS):
            return None
    opened = ghfacts.parse_time(issue.get("created_at"))
    cats = [x[len(names.CATEGORY_LABEL_PREFIX):] for x in labels if x.startswith(names.CATEGORY_LABEL_PREFIX)
            and x[len(names.CATEGORY_LABEL_PREFIX):] in names.CATEGORIES]
    return collect.si_row(
        names.RECORD_ISSUE, **_row_base(repo, env), issue_number=int(issue["number"]),
        dedup_key=names.fingerprint_from_body(issue.get("body") or ""), category=cats[0] if cats else None,
        stage=state, reason=str(issue.get("state_reason") or "") if issue.get("state") != "open" else "",
        mode="issue-only" if is_issue_only(issue.get("body") or "") else "agent", title=str(issue.get("title") or ""),
        opened_at=ghfacts.iso(opened) if opened else None, age_days=max(0, (now - opened).days) if opened else None)


def status_row(s: dict, env: dict | None = None) -> dict:
    env = os.environ if env is None else env
    c, t = s.get("counters") or {}, s.get("tasks") or {}
    return collect.si_row(names.RECORD_STATUS, repo=s["repo"], workflow=env.get("GITHUB_WORKFLOW", ""),
                          run_id=env.get("GITHUB_RUN_ID", ""), switch=s["switch"], switch_reason=s["switch_reason"],
                          provider=s["provider"], code_engine=s["code_engine"], start_policy=s["start_policy"],
                          open_tasks=int(t.get("open", 0)), waiting=int(t.get("waiting", 0)), working=int(t.get("working", 0)),
                          needs_human=int(t.get("needs_human", 0)), snoozed=int(s.get("snoozed", 0)),
                          stops_7d=int(s.get("stops_7d", 0)),
                          dismissed=int(s.get("dismissed", 0)), auto_starts_today=int(c.get("auto_starts_today", 0)),
                          open_agent_prs=int(c.get("open_agent_prs", 0)), spend_day_usd=float(c.get("spend_today_usd", 0)),
                          spend_month_usd=float(c.get("spend_month_usd", 0)), last_run=s.get("last_run", ""),
                          outcome="error" if s.get("github_error") else "ok")


def labels_text(missing: list) -> str:
    shown = ", ".join(missing[:6]) + (f" and {len(missing) - 6} more" if len(missing) > 6 else "")
    return (f"{len(missing)} self-improvement label(s) missing ({shown}): a person cannot add one that does not "
            f"exist (such as {names.LABEL_GO_AHEAD}). The next scan that finds something creates them, or run "
            f"`repo-baseline plan --apply`")


def off_notes(s: dict) -> list:
    """While switched off (B8): what self-improvement left open, which nothing moves until it is on
    again. [] when on, or when the issues were not read."""
    t = s.get("tasks") or {}
    if s.get("switch") == "on" or not t:
        return []
    out = []
    if t.get("working"):
        out.append(f"{t['working']} task(s) still labelled {names.LABEL_WORKING}: while off nothing resumes or "
                   "stops them (the stop is written when the switch is back on); close them, or leave them for "
                   "then (SELF-IMPROVEMENT.md, Switching off)")
    if t.get("open"):
        out.append(f"{t['open']} task issue(s) open: they never close by themselves while off, and a "
                   f"{names.LABEL_GO_AHEAD} label does nothing until the switch is on again")
    return out


def quiet_off(s: dict) -> bool:
    """Switched off, known to be off, and not enabled in settings that were read (C7): nothing runs, so
    the credentials are not needed and the token date is no reminder. status shows one line, doctor
    keeps the provider's secret name in its notes. A switch that could not be read, or settings that
    could not be read (setup's report sets settings_unreadable and shows the defaults), keep the full
    output: the tool does not know it is off."""
    return (s.get("switch") != "on" and not s.get("enabled") and s.get("switch_reason") != "switch_unreadable"
            and not s.get("settings_unreadable"))


def text(s: dict) -> str:
    """The status in plain lines (status, doctor, and setup.sh self-improve status)."""
    lines = [f"Self-improvement for {s['repo'] or '(no repo)'}: {s['switch'].upper()} ({s['switch_reason']})",
             f"  provider {s['provider']}, code engine {s['code_engine']}, start policy {s['start_policy']}, "
             f"data approved: {'yes' if s['data_approved'] else 'no'}"]
    for role, r in s["roles"].items():
        h = r["honoured"]
        hon = "unknown" if h == "unknown" else ", ".join(f"{k} {'yes' if v else 'NOT honoured'}" for k, v in h.items())
        lines.append(f"  role {role}: {r['provider']} model {r['model']} effort {r['effort']}"
                     + (f" engine {r['engine']}" if r["engine"] else "") + f" ({hon})")
    quiet = quiet_off(s)
    if quiet:
        lines.append("  credentials: not needed while off")
    elif s.get("credentials_checked", True) is False and s["credentials"]:
        lines.append(f"  credentials ({', '.join(s['credentials'])}): {NOT_HERE}")
    else:
        lines.append("  credentials: " + (", ".join(f"{k} {'set' if v else 'MISSING'}" for k, v in s["credentials"].items()) or "none needed"))
    tok = s.get("claude_token") or {}
    if tok and not quiet:
        lines.append("  Claude subscription token: " + (tok["message"] if tok.get("level") else
                                                        f"made {tok['created']}, more than 30 days left"))
    lim, c = s["limits"], s.get("counters") or {}
    if c:
        lines.append(f"  today: {c['auto_starts_today']} of {lim['auto_starts_per_day']} automatic starts, "
                     f"week {c['auto_starts_week']} of {lim['auto_starts_per_week']}, open agent PRs "
                     f"{c['open_agent_prs']} of {lim['open_agent_prs']}, spend USD {c['spend_today_usd']:.2f} of "
                     f"{lim['spend_usd_per_day']} today and {c['spend_month_usd']:.2f} of {lim['spend_usd_per_month']} this month")
    t = s.get("tasks") or {}
    if t:
        lines.append(f"  open tasks {t['open']}: waiting {t['waiting']}, working {t['working']}, needs a person {t['needs_human']}")
    lines += [f"  note: {n}" for n in off_notes(s)]
    lines.append(f"  snoozed {s['snoozed']}, dismissed {s['dismissed']} ({s['dismissals_due']} due for review)")
    if s.get("github_error"):
        lines.append(f"  GitHub could not be read: {s['github_error']}")
    elif not s.get("github"):
        lines.append("  GitHub not read (no token or no GITHUB_REPOSITORY): tasks and counters not shown")
    return "\n".join(lines)


def _emit(a, data: dict) -> None:
    if getattr(a, "out", ""):
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps(data, indent=1, sort_keys=True, default=str))


def cmd_status(a) -> int:
    s = gather()
    if getattr(a, "no_credentials", False):
        s = unchecked(s)
    s["row"] = status_row(s)
    # collect si-send reads "row" and "rows": the per-issue rows go with the status row (beta.4).
    s["rows"] = s.pop("issue_rows", [])
    _emit(a, s)
    print(json.dumps(s, indent=1, sort_keys=True, default=str) if getattr(a, "json", False) else text(s))
    return 0


def problems(s: dict, settings, env: dict, live: bool = False) -> list:
    out = []
    on = s["switch"] == "on"
    if s["enabled"] and s["switch_reason"] == "variable_not_on":
        out.append(f"enabled: true in the settings, but the repo variable {names.VAR_SWITCH} is not exactly on")
    if s["switch_reason"] == "switch_unreadable":
        out.append(f"the repo variable {names.VAR_SWITCH} could not be read live (a job token cannot read the variables "
                   f"API; the job passes it from vars, or {ghmod.VARS_TOKEN_ENV} needs Variables: read); it counts as off")
    if (on or s["enabled"]) and not s["data_approved"]:
        out.append("data.approved_by and data.approved_on are empty: no AI call is made until the team approves "
                   "sending this repo's code to the provider")
    missing = [k for k, v in s["credentials"].items() if not v]
    if (on or s["enabled"]) and missing:
        out.append("credentials not set for this run: " + ", ".join(missing)
                   + f" (environment {names.ENVIRONMENT}; a repo-level secret is never used)")
    tok = s.get("claude_token") or {}
    if tok.get("created") and not str(env.get(names.VAR_CLAUDE_OAUTH_TOKEN_CREATED, "")).strip():
        env = {**env, names.VAR_CLAUDE_OAUTH_TOKEN_CREATED: tok["created"]}   # read from GitHub, for doctor
    for role in Role:
        spec = settings.role(role.value)
        p = _provider(spec.provider)
        if p is None:
            out.append(f"role {role.value}: provider {spec.provider} is not available in this harness")
            continue
        try:
            found = p.doctor(spec, env, live=live)
            if quiet_off(s):     # C7: no token date reminder while off and not enabled
                found = [x for x in found if names.VAR_CLAUDE_OAUTH_TOKEN_CREATED not in x]
            out += [f"role {role.value}: {x}" for x in found if f": {x}" not in " ".join(out)]
        except NotImplementedError:
            out.append(f"role {role.value}: provider {spec.provider} adapter is not built yet")
        h = s["roles"][role.value]["honoured"]
        if isinstance(h, dict) and not h.get("effort", True):
            out.append(f"role {role.value}: {spec.provider} cannot honour effort {spec.effort}")
    out += not_built_problems(settings, env)
    if s.get("github_error"):
        out.append(f"GitHub could not be read: {s['github_error']}")
    if s.get("pr_trigger_blocked"):
        # Every pull request starts self-improve-pr.yml (its routes filter later), so a public repo
        # shows the block with self-improvement off too: a problem only when it is on or enabled.
        out.append(f"{SI_PR_WORKFLOW} did not start (startup_failure, {s['pr_trigger_blocked']}): GitHub blocks "
                   "pull_request_target in public repositories by default, so the cloud agent's held runs are not "
                   "approved and closed agent pull requests are not recorded. An owner allows the event with an "
                   "Actions policy (Settings > Actions > Policies: a restrict-events rule allowing "
                   f"pull_request_target, target the workflow .github/workflows/{SI_PR_WORKFLOW} only, never the "
                   "whole repository), or keeps the repository private"
                   + ("" if (on or s["enabled"]) else " (information)"))
    if s.get("pr_workflow_missing") and (on or s["enabled"]):
        out.append(f".github/workflows/{SI_PR_WORKFLOW} is not in the repo: without it closed agent pull requests "
                   "are not recorded (their tasks stay working and fill open_agent_prs), the rollback label does "
                   "nothing and the cloud agent's held runs are never approved. Copy the caller template "
                   f"harness/templates/caller/{SI_PR_WORKFLOW} (install-callers adds it) and keep "
                   "pull_request_target out of self-improve.yml. A copy under another file name is not seen "
                   "by this check: ignore this line then")
    if s.get("labels_missing") and (on or s["enabled"]):
        out.append(labels_text(s["labels_missing"]) + " (warning, it still works)")
    if s.get("callers_missing_secrets") and (on or s["enabled"]):
        out.append(callers_text(s["callers_missing_secrets"]) + " (warning, it still works)")
    if not settings.go_ahead_by:
        out.append("go_ahead_by is empty: only repo admins can give a go-ahead (information)")
    return list(dict.fromkeys(out))


# Options that have names but are not built in this release: setting them must never look like a
# working setup (decision in DECISIONS-4.0, owner to confirm).
NOT_BUILT_VARIABLES = (names.VAR_ANTHROPIC_FEDERATION_RULE_ID, names.VAR_ANTHROPIC_ORGANIZATION_ID)


def not_built_problems(settings, env: dict) -> list:
    """Key-less federation for provider claude is not built: the workflow has no step that exchanges
    the GitHub token for an Anthropic credential, and never passes these variables to an AI job. A
    run that relies on them fails at the first AI call, so doctor says so instead of counting them."""
    set_now = [n for n in NOT_BUILT_VARIABLES if str(env.get(n, "")).strip()]
    out = []
    if set_now:
        out.append(f"{', '.join(set_now)} set, but key-less federation for provider claude is not built in this "
                   f"release (the workflow never exchanges a token): set {names.SECRET_ANTHROPIC_API_KEY} in the "
                   f"environment {names.ENVIRONMENT} instead, and delete these variables")
    return out


def cmd_doctor(a) -> int:
    env = dict(os.environ)
    settings = _settings(env)
    s = gather(env, settings)
    found = problems(s, settings, env, live=bool(getattr(a, "live", False)))
    print(text(s))
    # As setup.sh self-improve doctor counts them (B7): switched off and not enabled in the settings,
    # nothing runs, so what would be wrong if it ran is a note and doctor exits 0. A switch that could
    # not be read is not known to be off: its problems still count.
    counted = s["switch"] == "on" or bool(settings.enabled) or s["switch_reason"] == "switch_unreadable"
    if found and not counted:
        print("\nNotes (self-improvement is off and not enabled in the settings, so none of these stops "
              "anything; they matter only before switching it on):")
    else:
        print("\nProblems:" if found else "\nNo problems found.")
    for p in found:
        print(f"  - {p}")
    real = [p for p in found if not p.endswith(("(information)", "(warning, it still works)"))]
    return 1 if real and counted else 0


# ---------------------------------------------------------------- HX-SELFIMPROVE


def _agent_logins(client, repo, env: dict | None = None) -> set:
    """The job's environment first (the nightly passes HARNESS_AGENT_LOGINS from `vars`): a workflow
    token cannot read the variables API (FX-R1a, SI-2)."""
    value = ghmod.job_variable(client, repo, names.VAR_AGENT_LOGINS, env) or ""
    return {x.strip().lower() for x in re.split(r"[,\s]+", value) if x.strip()}


# Harness records that mean work was done (a wait or a stop record is the harness standing still).
WORK_RECORDS = ("start", "resume", "attempt", "usage", "review", "confirm", "ready", "done")


def si_label(name: str) -> bool:
    """A self-improvement label (the finding-issues label has its own switch and is not one)."""
    return name != names.LABEL_FINDING and (name in names.LABELS or name.startswith(
        (names.CATEGORY_LABEL_PREFIX, names.REJECT_LABEL_PREFIX)))


# Conclusions of a self-improvement run whose jobs never read the switch as on: skipped (the switch
# was off), and runs that never started a job (blocked or held). Every other run counts only when its
# switch job succeeded (read from the jobs API).
NO_SWITCH_READ = ("skipped", "startup_failure", "action_required")
# A run that saw the switch on, created this long before the window, can still end inside it.
RUN_OVERLAP_HOURS = 6
SWITCH_JOB = "si-switch"


def switch_changed_at(client, repo: str):
    """When the switch variable was last set, from the variables API; None when that cannot be read
    (a job token gets 403, a deleted variable 404) or GitHub gives no time."""
    try:
        v = client.request("GET", f"/repos/{repo}/actions/variables/{names.VAR_SWITCH}") or {}
    except ghmod.GitHubError:
        return None
    return ghfacts.parse_time(v.get("updated_at") or v.get("created_at"))


def _runs(client, path: str, floor, pages: int = 10):
    """The workflow runs created from `floor` on, newest first, page by page (client.request only)."""
    for page in range(1, pages + 1):
        data = client.request("GET", path, params={"created": f">={ghfacts.iso(floor)}", "per_page": 100,
                                                   "page": page}) or {}
        runs = (data.get("workflow_runs") or []) if isinstance(data, dict) else []
        yield from runs
        if len(runs) < 100:
            return


def _switch_job_succeeded(client, repo: str, run: dict) -> bool:
    """The run's switch job (si-switch, or "<caller job> / si-switch" in a caller) finished with
    success: only then did the run read the switch as on. A caller that dropped its own `if:` on the
    switch still runs no si-switch while off. False when the jobs cannot be read."""
    try:
        data = client.request("GET", f"/repos/{repo}/actions/runs/{run.get('id')}/jobs", params={"per_page": 100}) or {}
    except ghmod.GitHubError:
        return False
    return any(str(j.get("name") or "").rsplit("/", 1)[-1].strip() == SWITCH_JOB and j.get("conclusion") == "success"
               for j in data.get("jobs") or [])


def last_on_run_end(client, repo: str, since, now):
    """When the newest self-improvement run that saw the switch on ended (B5): the latest end of a run
    of self-improve.yml or self-improve-pr.yml whose switch job succeeded (every job hangs off the
    switch, so a run with the switch off is skipped). A run in progress counts as ending now; a queued
    one has read nothing yet. Only a run's first attempt counts: a re-run after the switch-off would
    move its end later, so a re-run run is left out (the window only gets wider). Every write the
    harness's own jobs make is made inside such a run, so after it nothing of theirs can happen (a
    cloud agent session works on after its run: its pushes are reported). Reads workflow runs and their
    jobs (the nightly's actions: read), never the variables API. None when no such run is listed after
    `since` or the runs cannot be read."""
    floor = since - timedelta(hours=RUN_OVERLAP_HOURS)
    candidates = []
    for wf in SI_WORKFLOW_FILES + (SI_PR_WORKFLOW,):
        try:
            for run in _runs(client, f"/repos/{repo}/actions/workflows/{wf}/runs", floor):
                created = ghfacts.parse_time(run.get("created_at"))
                if created is None or created < floor:
                    continue
                status = run.get("status") or "completed"
                if status not in ("completed", "in_progress"):
                    continue          # queued, waiting or pending: no job has read the switch yet
                if run.get("conclusion") in NO_SWITCH_READ:
                    continue
                if int(run.get("run_attempt") or 1) != 1:
                    continue          # re-run: its end is no longer the first attempt's (M2)
                end = now if status == "in_progress" else (ghfacts.parse_time(run.get("updated_at")) or created)
                candidates.append((min(end, now), run))
        except ghmod.GitHubError:
            continue
    # The latest end first: the first run whose switch job succeeded is the answer (few jobs reads).
    for end, run in sorted(candidates, key=lambda x: x[0], reverse=True):
        if _switch_job_succeeded(client, repo, run):
            return end
    return None


def watch_since(client, repo: str, now):
    """Start of the window watched for activity while off: the last 26 hours (a scheduled nightly may
    start late), but never before the switch went off, so work done while it was still on is not
    reported after a person switches it off. When the switch changed: the variable's time when the
    token can read it; else (the nightly's job token gets 403, a deleted variable 404) the end of the
    newest self-improvement run that saw it on. Neither known (no such run in the window): the full
    window."""
    since = now - timedelta(hours=ACTIVITY_WINDOW_HOURS + 2)
    changed = switch_changed_at(client, repo)
    if changed is None:
        changed = last_on_run_end(client, repo, since, now)
    return max(since, changed) if changed and changed <= now else since


_ISSUE_REF = re.compile(r"(?<![\w/])#(\d+)\b")


def _agents_all(agents) -> set:
    """The cloud agent's known logins and HARNESS_AGENT_LOGINS, lower case."""
    return {x.lower() for x in (*ghfacts.KNOWN_AGENT_LOGINS, *(agents or ()))}


def harness_pr(client, repo: str, pr: dict, item: dict, writers, agents=None, exempt_people: bool = True,
               authors=None) -> bool:
    """A pull request tied to the harness's self-improvement work: the agent pull request mark
    (ghfacts.pr_issue_number), a harness-si/ branch, the harness-si label, a harness writer as author,
    or a body that names a harness task issue (a cloud agent session started before the switch went
    off, before its body carries the mark). A team's own Copilot or bot pull request is not one, nor a
    person's own pull request that fixes a task issue by hand ("Fixes #12", B5b): opened by a login
    that is no writer or agent, with no commit showing a writer, an agent, a bot or no login
    (exempt_people; misuse() never exempts: a merge by a harness identity is misuse whoever wrote it).
    authors: the logins whose authorship alone ties a pull request to the harness (default: writers).
    activity_while_off leaves out github-actions[bot] (C1): any workflow's job token opens pull requests
    as that login, and the harness never opens a pull request with the job token (the runner's are on
    harness-si/, opened by the App). The mark counts only on a harness-si/ or copilot/ branch
    (ghfacts.pr_issue_number). A named issue that cannot be read (other than 404) raises: an unread
    issue is never taken as "not a task" (the check ends ERROR for the night)."""
    login = str((item.get("user") or pr.get("user") or {}).get("login", ""))
    authors = writers if authors is None else authors
    if (ghfacts.pr_issue_number(pr) is not None or login in authors
            or str((pr.get("head") or {}).get("ref", "")).startswith(names.BRANCH_PREFIX)
            or names.LABEL_TASK in ghfacts.labels_of(item) or names.LABEL_TASK in ghfacts.labels_of(pr)):
        return True
    names_task = False
    for ref in list(dict.fromkeys(_ISSUE_REF.findall(str(pr.get("body") or item.get("body") or ""))))[:5]:
        try:
            issue = client.request("GET", f"/repos/{repo}/issues/{ref}") or {}
        except ghmod.GitHubError as exc:
            if exc.status in (404, 410):
                continue          # no such issue, or deleted (410 Gone): names no task
            raise                 # unread is not "not a task" (fail closed: HX-SELFIMPROVE ERROR)
        if ghfacts.is_task_issue(issue, writers):
            names_task = True
            break
    if not names_task:
        return False
    author = item.get("user") or pr.get("user") or {}
    if not exempt_people or login.lower() in _agents_all(agents) or ghfacts.is_bot(author):
        return True               # only a person's own pull request can be exempt, never a bot's or agent's
    n = pr.get("number") or item.get("number")
    return n is None or _agent_commits(client, repo, int(n), writers, agents)


def _commit_login(c: dict) -> str:
    """The login GitHub shows for a commit (committer, else author; web-flow is GitHub's own). Only for
    the message: it comes from the commit's e-mail, which whoever pushes sets, so it never exempts."""
    for k in ("committer", "author"):
        login = str((c.get(k) or {}).get("login") or "")
        if login and login != "web-flow":
            return login
    return ""


def _agent_commits(client, repo: str, n: int, writers, agents) -> bool:
    """A commit on pull request #n that shows a harness writer, an agent or a bot, or no GitHub login."""
    try:
        commits = list(client.paginate(f"/repos/{repo}/pulls/{n}/commits", max_pages=3))
    except ghmod.GitHubError:
        return True
    for c in commits:
        who = _commit_login(c)
        user = next((c.get(k) for k in ("committer", "author") if str((c.get(k) or {}).get("login") or "") == who), {})
        if not who or who in writers or who.lower() in _agents_all(agents) or ghfacts.is_bot(user):
            return True
    return False


def activity_while_off(client, repo: str, env: dict, since, agents: set | None = None) -> list:
    """(where, what) for every piece of self-improvement work GitHub recorded since `since`: a task
    issue opened by the harness, a harness work record on it, an agent pull request opened or pushed
    to, or a self-improvement label put on by a harness or agent identity. A person's own labels
    (a snooze, a go-ahead) are not harness activity."""
    writers = ghfacts.writer_logins(env)
    # A team's own workflow opens pull requests as github-actions[bot] too (C1): only a login that is the
    # harness's alone (the App, in HARNESS_SI_WRITER_LOGINS) counts by authorship.
    job_token_free = writers - frozenset(ghfacts.DEFAULT_WRITERS)
    agents = _agent_logins(client, repo) if agents is None else agents
    out = []
    for item in client.paginate(f"/repos/{repo}/issues", {"state": "all", "since": ghfacts.iso(since)}, max_pages=2):
        n = int(item["number"])
        created = ghfacts.parse_time(item.get("created_at"))
        if "pull_request" in item:
            pr = client.request("GET", f"/repos/{repo}/pulls/{n}") or {}
            if harness_pr(client, repo, pr, item, writers, agents, authors=job_token_free):
                if created and created >= since:
                    out.append((f"pull request #{n}", f"agent pull request #{n} opened at {ghfacts.iso(created)}"))
                else:
                    # Every commit counts, whoever it names: author and committer come from the commit's
                    # e-mail, which the pusher sets (M1). A person who finishes the pull request by hand
                    # sees it reported once, with the login, and closes or decides it.
                    pushed = [(t, _commit_login(c)) for c in client.paginate(f"/repos/{repo}/pulls/{n}/commits", max_pages=3)
                              for t in [ghfacts.parse_time(((c.get("commit") or {}).get("committer") or {}).get("date"))]
                              if t and t >= since]
                    if pushed:
                        t, who = max(pushed)
                        out.append((f"pull request #{n}", f"agent pull request #{n}: commit pushed at {ghfacts.iso(t)}"
                                    + (f" (shown as {who}; if a person finished it by hand, merge or close it)" if who else "")))
        elif ghfacts.is_task_issue(item, writers):
            if created and created >= since:
                out.append((f"issue #{n}", f"task issue #{n} opened at {ghfacts.iso(created)}"))
            recent = [r for r in ghfacts.records(client, repo, n, writers) if r.at >= since and r.kind in WORK_RECORDS]
            if recent:
                out.append((f"issue #{n}", f"issue #{n}: {recent[-1].kind} recorded at {ghfacts.iso(recent[-1].at)}"))
        for e in ghfacts.label_events(client, repo, n):
            name = str((e.get("label") or {}).get("name", ""))
            who = str((e.get("actor") or {}).get("login", ""))
            at = ghfacts.parse_time(e.get("created_at"))
            if e.get("event") == "labeled" and si_label(name) and (who in writers or who.lower() in agents) \
                    and at and at >= since:
                out.append((f"#{n}", f"#{n}: label {name} added by {who} at {ghfacts.iso(at)}"))
    return list(dict.fromkeys(out))


def misuse(client, repo: str, env: dict, now, switch_on: bool) -> list:
    """(reason, detail) pairs found from GitHub's own records."""
    out = []
    writers = ghfacts.writer_logins(env)
    agents = _agent_logins(client, repo, env)
    merged_since = now - timedelta(days=MERGE_WINDOW_DAYS)
    for pr in client.paginate(f"/repos/{repo}/pulls", {"state": "closed", "sort": "updated", "direction": "desc"},
                              max_pages=2):
        if not str((pr.get("head") or {}).get("ref", "")).startswith(names.RESERVED_BRANCH_PREFIXES):
            continue
        closed = ghfacts.parse_time(pr.get("merged_at") or pr.get("closed_at"))
        if closed is not None and closed < merged_since:
            continue                 # merged before the window (B6); a time not given still counts
        if not harness_pr(client, repo, pr, pr, writers, agents, exempt_people=False):
            continue                 # a team's own Copilot pull request, not the harness's
        full = client.request("GET", f"/repos/{repo}/pulls/{pr['number']}")
        by = full.get("merged_by") or {}
        login = str(by.get("login", "")) if isinstance(by, dict) else str(by)
        if full.get("merged") and login and (ghfacts.is_bot(by if isinstance(by, dict) else {"login": login})
                                             or login in writers or login.lower() in agents):
            out.append(("merge_by_harness", f"pull request #{pr['number']} was merged by {login}"))
    if not switch_on:
        since = watch_since(client, repo, now)
        out += [("activity_while_off", f"{what} while switched off")
                for _where, what in activity_while_off(client, repo, env, since, agents)]
    return out


def stale_instructions(home: Path, root: Path) -> str | None:
    """"" when AGENTS.md has the current block, a detail when not, None when it cannot be told (I1 not built)."""
    try:
        from .. import agentsmd
        want = agentsmd.render(home, root)
    except NotImplementedError:
        return None
    p = Path(root) / "AGENTS.md"
    body = p.read_text(encoding="utf-8") if p.exists() else ""
    if agentsmd.BEGIN not in body or agentsmd.END not in body:
        return ("AGENTS.md has no generated agent instructions block: run `python -m harnesslib agents-md --write` "
                "(from the harness release's harness/lib, with HARNESS_REPO_ROOT set to this repo) and merge the "
                "change by pull request")
    block = body.split(agentsmd.BEGIN, 1)[1].split(agentsmd.END, 1)[0]
    return "" if block.strip() == str(want).strip() else (
        "the agent instructions block in AGENTS.md is stale: run `python -m harnesslib agents-md --write` and merge the change")


def agent_added_for_this_repo(aa):
    """The registry as it concerns this repo: a code scanning job an agent added (`scans`) is a workflow of
    the harness repo itself (D13), held only by the harness repo's EST-07; a product repo sees the checks
    and rules only (FIX7-1: no notice there about a scan it does not run)."""
    from .. import agentadded
    if paths.is_central():
        # SEC9-3: as EST-07 holds it (agentadded.unshared_scans): a hold that does not apply is listed as
        # suspended, with the reason, not as a date still ahead.
        return agentadded.unshared_scans(aa, paths.repo())
    return agentadded.AgentAdded(entries=[e for e in aa.entries if e.kind != "scans"])


def agent_added_notes(today=None) -> list:
    """D14 (owner additions e and f): what self-improvement added and is about to block (from 14 days
    before its date), and every date a person stretched past added + 56 days, with its owner. Shown on
    every nightly, switched on or off, so a postponed check is never silent. Never a FAIL."""
    from .. import agentadded
    from .. import policy as P
    try:
        today = today or P.today_local(P.load_rollout(paths.setting("rollout.yml")).offset_hours)
        return agentadded.nightly_notes(agent_added_for_this_repo(agentadded.load_central()), today)
    except Exception as exc:  # noqa: BLE001 - shown, never a crash of the health check
        return [f"agent-added.yml could not be read: {str(exc)[:200]}"]


def beta_notes(today=None, room: int | None = None) -> list:
    """4.0.0-beta.7 (the beta group): one line per beta check this repo runs, its age, its new findings in
    30 days, "ready for a graduation decision" from 56 days and "no result in 30 days" (harnesslib.betareport).
    Nothing when there is no beta check (plan J7), switched on or off, decided before anything else is read.
    room: the notices left by the other lines (result.MAX_NOTICES). Never a FAIL."""
    from .. import betareport, betarun
    from .. import policy as P
    try:
        if not betarun.checks():
            return []                      # J7: nothing at 0, also when rollout.yml cannot be read
    except P.PolicyError:
        return []                          # as betareport.lines: the gate reports an unreadable registry
    try:
        today = today or P.today_local(P.load_rollout(paths.setting("rollout.yml")).offset_hours)
        return betareport.nightly(betareport.lines(today, betareport.default_api(),
                                                   os.environ.get("GITHUB_REPOSITORY", "").strip()),
                                  betareport.NIGHTLY_LINES if room is None else room)
    except Exception as exc:  # noqa: BLE001 - shown, never a crash of the health check
        return [f"the beta checks could not be listed: {str(exc)[:200]}"]


OFF_REASON = "self_improve_off"     # NOT_RUN, a not-configured reason (result.NOT_CONFIGURED_REASONS)


NOT_HERE = (f"not checked in this job: the self-improvement credentials are secrets of the environment "
            f"{names.ENVIRONMENT}, which this job does not use. `setup.sh self-improve doctor` checks them by name; "
            f"in a run, the role and code jobs (in that environment) are the ones that use them")


def add_args(command: str, parser) -> None:
    if command == "health":
        parser.add_argument("--nightly", action="store_true",
                            help="the repo nightly's run: also when switched off (activity while off), and no "
                                 "credential check (the self-improvement secrets are not in the nightly)")
    if command in ("health", "status"):
        parser.add_argument("--no-credentials", action="store_true",
                            help="this job holds no self-improvement credentials (the self-improvement health job): "
                                 "they are reported as not checked here, never as missing")


def unchecked(s: dict) -> dict:
    """The status with its credentials marked as not checked in this job (credentials_checked false):
    the names stay, so the status row and doctor keep their shape."""
    return {**s, "credentials_checked": False}


def cmd_health(a) -> int:
    """HX-SELFIMPROVE. Every run: a merge by a harness or agent identity fails. Switched off: any
    self-improvement activity since it went off fails (activity_while_off); nothing found is NOT_RUN
    self_improve_off, shown as not running, never a PASS (nothing self-improvement does was checked
    as healthy). Switched on: stale agent instructions fail, and outside the nightly missing credentials,
    unless the job holds none (--no-credentials, the self-improvement health job: a note, never a FAIL)."""
    env = dict(os.environ)
    nightly = bool(getattr(a, "nightly", False))
    no_creds = bool(getattr(a, "no_credentials", False))
    results_dir = Path(env.get("HARNESS_RESULTS_DIR") or RESULTS)
    findings_dir = Path(env.get("HARNESS_FINDINGS_DIR") or results_dir.parent / "findings")
    result.start(results_dir, CHECK_ID)
    settings = _settings(env)
    repo = str(env.get("GITHUB_REPOSITORY", "")).strip()
    client = _client(env) if repo else None
    if client is None:
        result.finish(results_dir, CHECK_ID, "ERROR", "github_unreadable",
                      detail="no GitHub token or GITHUB_REPOSITORY: misuse cannot be checked")
        print(f"{CHECK_ID}: ERROR github_unreadable")
        return 2
    s = gather(env, settings, client)
    on = s["switch"] == "on"
    fails, notes, total = [], [], 0
    try:
        total += 1 if on else 2
        fails += misuse(client, repo, env, ghfacts.parse_time(client.now()) if callable(getattr(client, "now", None))
                        else ghfacts.utcnow(), on)
    except ghmod.GitHubError as exc:
        result.finish(results_dir, CHECK_ID, "ERROR", "github_unreadable", detail=str(exc)[:200])
        print(f"{CHECK_ID}: ERROR github_unreadable")
        return 2
    if on:
        if no_creds and not nightly and s["credentials"]:
            notes.append(f"credentials ({', '.join(s['credentials'])}): {NOT_HERE}")
        elif not nightly:
            total += 1
            missing = [k for k, v in s["credentials"].items() if not v]
            if missing:
                fails.append(("credentials_missing", "switched on without " + ", ".join(missing)))
        stale = stale_instructions(paths.home(), paths.repo())
        if stale is not None:
            total += 1
            if stale:
                fails.append(("agent_instructions_stale", stale))
    tok = s.get("claude_token") or {}
    if on and tok.get("level"):
        # A warning in the detail, never a FAIL: the token is the person's, the date is a reminder only.
        notes.append(tok["message"])
    if on and s.get("labels_missing"):
        notes.append(labels_text(s["labels_missing"]))
    if on and s.get("callers_missing_secrets"):
        notes.append(callers_text(s["callers_missing_secrets"]))
    if s.get("waits_now"):
        notes.append(f"a global cap is reached: {s['waits_now']} (new issues wait for a person's go-ahead)")
    if s.get("tasks", {}).get("needs_human"):
        notes.append(f"{s['tasks']['needs_human']} task(s) stopped and waiting for a person")
    notes += off_notes(s)
    # FIX7-1: also the result's NOTICE, which the report shows on every run, also on PASS (a PASS row's
    # detail is shown nowhere): the 14-day warning and every stretched date reach a person.
    aa = agent_added_notes()
    aa += beta_notes(room=result.MAX_NOTICES - len(aa))
    notes += aa
    notice = {"notice": result.notice_value(aa)} if aa else {}
    result.write_findings(findings_dir, CHECK_ID, [
        {"file": None, "line": None, "rule": f"{CHECK_ID}:{r}", "message": d} for r, d in fails])
    detail = "; ".join([d for _r, d in fails] + notes)[:900]
    if fails:
        result.finish(results_dir, CHECK_ID, "FAIL", fails[0][0], passed=max(0, total - len(fails)), total=total,
                      new_findings=len(fails), detail=detail, **notice)
        print(f"{CHECK_ID}: FAIL {fails[0][0]}: {detail}")
        return 1
    if not on:
        off = (f"self-improvement is off ({s['switch_reason']}); watched for harness activity while off and "
               f"for merges by a harness identity: none found")
        result.finish(results_dir, CHECK_ID, "NOT_RUN", OFF_REASON, detail="; ".join([off] + notes)[:900], **notice)
        print(f"{CHECK_ID}: off: {off}")
        return 0
    result.finish(results_dir, CHECK_ID, "PASS", "ok", passed=total, total=total, detail=detail or "no misuse seen", **notice)
    print(f"{CHECK_ID}: PASS")
    return 0
