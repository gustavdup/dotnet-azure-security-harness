"""The weekly exception and backlog report issue (row 20): expiring suppressions and
baselines, gates about to flip, open tasks, snoozes and dismissals that are due. Group C2, 4.0.0.

One issue (first line names.MARK_BACKLOG, written by the harness) is kept open and rewritten each
week; a short comment says how many items are due, so the owners get one notification a week.

Everything is read from the repo's own settings (suppressions.yml, rollout.yml, self-improve.yml,
self-improve-ignores.yml) with the same loaders the gate uses, plus the harness's issues on GitHub.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path

from . import config, names
from .issues import (_ensure_labels, _labels, _repo_env, _settings, code_span, create_issue, is_harness_author, one_line, parse_finding_marker,
                     run_command, status_fields, writer)

WINDOW_DAYS = 30
BETA = "Beta checks"        # 4.0.0-beta.7: only present when this repo runs a beta check (plan J7)
TITLE = "Harness exception and backlog report"
_DUE = re.compile(r"; due (\d{4}-\d{2}-\d{2})")


@dataclass
class Report:
    today: date
    days: int
    sections: dict = field(default_factory=dict)     # heading -> list of lines
    problems: list = field(default_factory=list)     # what could not be read

    @property
    def due(self) -> int:
        from .. import betareport
        n = sum(len(v) for k, v in self.sections.items() if k not in ("Open self-improvement tasks", BETA))
        # A beta check is due only when it waits for a person: ready for a graduation decision, or silent.
        return n + sum(1 for x in self.sections.get(BETA, []) if betareport.needs_a_person(x))

    def markdown(self) -> str:
        out = [names.MARK_BACKLOG, f"# {TITLE}", "",
               f"Week of {self.today.isoformat()}: what expires, flips or is due in the next {self.days} days, "
               "and what is already past its date. Rewritten by the harness every week.", ""]
        for heading, lines in self.sections.items():
            out += [f"## {heading}", ""]
            out += [f"- {x}" for x in lines] if lines else ["Nothing."]
            out.append("")
        if self.problems:
            out += ["## Could not read", "", *[f"- {p}" for p in self.problems], ""]
        return "\n".join(out)[:60000]


def _when(d: date, today: date) -> str:
    n = (d - today).days
    if n < 0:
        return f"{d.isoformat()} ({-n} day{'s' if n != -1 else ''} ago)"
    return f"{d.isoformat()} (in {n} day{'s' if n != 1 else ''})"


def _local(rep: Report, settings_dir: Path, central_dir: Path, settings) -> None:
    from .. import aggregate
    from .. import policy as P
    today, days = rep.today, rep.days

    def f(name: str) -> Path:
        own = settings_dir / name
        return own if own.exists() else central_dir / name

    sup = rep.sections.setdefault("Suppressions expiring or expired", [])
    try:
        res = P.load_suppressions(f("suppressions.yml"), today, soon_days=days)
        for s in sorted(res.expiring_soon, key=lambda x: x["expires"]):
            sup.append(f"{code_span(s['id'], 80)} on {s['check']} ({code_span(s['finding'], 120)}), owner "
                       f"{one_line(s['owner'], 60)}: expires {_when(date.fromisoformat(s['expires']), today)}")
        sup += [one_line(e, 300) for e in res.errors]
    except P.PolicyError as exc:
        rep.problems.append(f"suppressions.yml: {one_line(exc, 300)}")

    flips = rep.sections.setdefault("Gates and baselines about to start blocking", [])
    try:
        now = datetime(today.year, today.month, today.day, 12, tzinfo=timezone.utc)
        registry = P.load_registry(central_dir / "checks.yml")
        rollout = P.load_rollout(f("rollout.yml"), now, registry=registry)
        raw = P.load_yaml(f("rollout.yml"))
        for u in aggregate.upcoming_blocks([], rollout, registry, raw, today, "repo-nightly", days=days):
            owner = f", owner {one_line(u.get('owner'), 60)}" if u.get("owner") else ""
            flips.append(f"{u['check_id']} {one_line(u['name'], 120)}: blocks {_when(date.fromisoformat(u['date']), today)}{owner}")
        for name, b in (raw.get("baselines") or {}).items():
            try:
                exp = P.to_date((b or {}).get("expires"), f"baseline {name}")
            except P.PolicyError:
                continue
            if exp < today:
                flips.append(f"dated baseline {code_span(name, 60)} expired {_when(exp, today)}: HX-POLICY blocks until it is renewed or removed")
    except P.PolicyError as exc:
        rep.problems.append(f"rollout.yml: {one_line(exc, 300)}")

    # FIX7-1 (D14 e and f): what self-improvement added and starts to block within the window, and every
    # date a person stretched past added + 56 days, with its owner. From the harness's own registry.
    added = rep.sections.setdefault("Agent-added checks: blocking soon or postponed", [])
    try:
        from .. import agentadded
        from .health import agent_added_for_this_repo
        aa = agent_added_for_this_repo(agentadded.load_central(central_dir))
        added += [one_line(x, 300) for x in agentadded.nightly_notes(aa, today, days=days)]
    except Exception as exc:  # noqa: BLE001 - listed as unreadable, never a crash of the report
        rep.problems.append(f"agent-added.yml: {one_line(exc, 300)}")

    gaps = rep.sections.setdefault("Accepted gaps expiring", [])
    for g in getattr(settings, "accepted_gaps", ()) or ():
        try:
            exp = P.to_date(g.get("expires"), "accepted gap")
        except P.PolicyError:
            continue
        if (exp - today).days <= days:
            gaps.append(f"{code_span(g.get('signal'), 120)}, owner {one_line(g.get('owner'), 60)}: expires {_when(exp, today)}")

    dis = rep.sections.setdefault("Dismissed suggestions due for review", [])
    try:
        ign = config.load_ignores(settings_dir / names.IGNORES_FILE, today)
        for d in sorted(ign.active.values(), key=lambda x: x.review_by):
            if (d.review_by - today).days <= days:
                dis.append(f"{code_span(d.fingerprint, 30)} {code_span(d.signal, 120) if d.signal else ''} by {d.by}: "
                           f"review by {_when(d.review_by, today)} ({one_line(d.reason, 120)})")
        for d in sorted(ign.expired, key=lambda x: x.review_by):
            dis.append(f"{code_span(d.fingerprint, 30)} {code_span(d.signal, 120) if d.signal else ''} by {d.by}: review date "
                       f"passed {_when(d.review_by, today)}; it is raised again as a suggestion")
    except P.PolicyError as exc:
        rep.problems.append(f"{names.IGNORES_FILE}: {one_line(exc, 300)}")


def _github(rep: Report, gh, repo: str, dismissed_fps: set) -> None:
    today, days = rep.today, rep.days
    snoozes = rep.sections.setdefault("Snoozed suggestions ending", [])
    pending = rep.sections.setdefault("Dismissals waiting for the ignores file entry", [])
    tasks = rep.sections.setdefault("Open self-improvement tasks", [])
    overdue = rep.sections.setdefault("Finding issues past their due date", [])
    for i in gh.paginate(f"/repos/{repo}/issues", {"state": "all"}):
        if i.get("pull_request") or not is_harness_author(i.get("user")):
            continue
        body = i.get("body") or ""
        labels = _labels(i)
        ref = f"#{i['number']} {one_line(i.get('title'), 100)}"
        fp = names.fingerprint_from_body(body)
        if fp and names.LABEL_TASK in labels:
            if i.get("state") == "open":
                state = next((x for x in (names.LABEL_NEEDS_HUMAN, names.LABEL_WORKING, names.LABEL_WAITING, names.LABEL_GO_AHEAD)
                              if x in labels), "new")
                tasks.append(f"{ref}: {state}")
                continue
            if names.LABEL_SNOOZE in labels:
                fields = status_fields(gh, repo, i["number"])
                m = re.match(r"(\d{4}-\d{2}-\d{2})", fields.get("Snoozed until", ""))
                if m and (date.fromisoformat(m.group(1)) - today).days <= days:
                    snoozes.append(f"{ref}: snoozed until {_when(date.fromisoformat(m.group(1)), today)}")
            elif names.LABEL_WONTFIX in labels and fp not in dismissed_fps:
                fields = status_fields(gh, repo, i["number"])
                pending.append(f"{ref}: {one_line(fields.get('Dismissed') or 'dismissed', 120)}; add the posted entry to "
                               f"`.harness/{names.IGNORES_FILE}`")
            continue
        if i.get("state") == "open" and parse_finding_marker(body):
            m = _DUE.search(body)
            if m and date.fromisoformat(m.group(1)) < today:
                overdue.append(f"{ref}: due {_when(date.fromisoformat(m.group(1)), today)}")


def _beta(rep: Report, api, repo: str) -> None:
    """The beta checks (harnesslib.betareport): each id, its age, new findings in 30 days, "ready for a
    graduation decision" from 56 days, "no result in 30 days". No section at all without a beta check (J7)."""
    from .. import betareport
    try:
        found = betareport.lines(rep.today, api, repo)
    except Exception as exc:  # noqa: BLE001 - listed as unreadable, never a crash of the report
        rep.problems.append(f"beta checks: {one_line(exc, 300)}")
        return
    if found:
        rep.sections[BETA] = [one_line(x, 400) for x in found]


_DEFAULT = object()


def build(today: date, days: int = WINDOW_DAYS, settings=None, settings_dir: Path | None = None,
          central_dir: Path | None = None, gh=None, repo: str = "", beta_api=_DEFAULT) -> Report:
    from .. import betareport, paths
    rep = Report(today=today, days=days)
    settings_dir = Path(settings_dir or paths.settings_dir())
    central_dir = Path(central_dir or paths.central_config())
    _local(rep, settings_dir, central_dir, settings)
    _beta(rep, betareport.default_api() if beta_api is _DEFAULT else beta_api,
          repo or os.environ.get("GITHUB_REPOSITORY", "").strip())
    if gh is not None and repo:
        try:
            ign = config.load_ignores(settings_dir / names.IGNORES_FILE, today)
            fps = set(ign.active) | {d.fingerprint for d in ign.expired}
        except Exception:  # noqa: BLE001 - reported by _local already
            fps = set()
        _github(rep, gh, repo, fps)
    else:
        rep.problems.append("GitHub was not read (no client): snoozes, pending dismissals, open tasks and finding issues are not listed")
    return rep


def publish(gh, repo: str, rep: Report) -> int:
    """Create or rewrite the one report issue; comment only when something is due. Returns its number."""
    from . import routing
    body = rep.markdown()
    current = None
    for i in gh.paginate(f"/repos/{repo}/issues", {"state": "open"}):
        if not i.get("pull_request") and is_harness_author(i.get("user")) and \
                (i.get("body") or "").split("\n", 1)[0].strip() == names.MARK_BACKLOG:
            current = i
            break
    if current is None:
        _ensure_labels(gh, repo, [names.LABEL_FINDING])
        payload = {"title": TITLE, "body": body, "labels": [names.LABEL_FINDING]}
        try:
            who = routing.owner_logins(routing.ROLE_DEV, routing.owners_path()) + \
                routing.owner_logins(routing.ROLE_SEC, routing.owners_path())
        except Exception:  # noqa: BLE001 - owners.yml unreadable: no assignee
            who = []
        if who:
            payload["assignees"] = sorted(set(who))[:10]
        n = int(create_issue(gh, repo, payload)["number"])
    else:
        n = int(current["number"])
        if current.get("body") != body:
            gh.request("PATCH", f"/repos/{repo}/issues/{n}", {"body": body})
    if rep.due:
        gh.request("POST", f"/repos/{repo}/issues/{n}/comments",
                   {"body": f"Week of {rep.today.isoformat()}: {rep.due} item{'s' if rep.due != 1 else ''} due or past "
                            "their date. The issue text lists them."})
    return n


def add_args(command: str, parser) -> None:
    parser.add_argument("--days", type=int, default=WINDOW_DAYS, help="look this many days ahead (default 30)")
    parser.add_argument("--dry-run", action="store_true", help="write --out only; never write to GitHub")


def cmd_backlog_report(a) -> int:
    def go():
        from . import gh as ghmod
        today = datetime.now(timezone.utc).date()
        days = max(1, min(int(getattr(a, "days", WINDOW_DAYS) or WINDOW_DAYS), 180))
        settings = _settings()
        dry = bool(getattr(a, "dry_run", False))
        repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
        client = None
        if repo:
            try:
                client = ghmod.client(read_only=True) if dry else writer(settings, _repo_env(), finding_issues=True)
            except ghmod.GitHubError:
                if not dry:
                    raise
        rep = build(today, days, settings, gh=client, repo=repo)
        if a.out:
            Path(a.out).write_text(rep.markdown(), encoding="utf-8")
        if dry:
            print(rep.markdown())
            return 0
        if client is None:
            raise ValueError("GITHUB_REPOSITORY is not set; use --dry-run --out to write the report only")
        n = publish(client, repo, rep)
        print(f"backlog report: issue #{n}, {rep.due} items due")
        return 0
    return run_command("backlog-report", go)
