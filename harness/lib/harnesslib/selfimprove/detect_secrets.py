"""The missed-secret detector (4.0.0-beta.4): a GitHub secret scanning alert at a place the harness's
own Gitleaks scan (PR-04, the harness's rules) does not report, so the gate let the secret through.

Three steps, in two jobs of self-improve.yml (the weekly scan only):

  si-secret-alerts (environment harness-self-improve, no AI)
    `self-improve secret-alerts`        collect(): the open alerts and those resolved in the last
                                        RESOLVED_DAYS days, with their commit locations. The job token
                                        cannot read secret scanning alerts: the harness GitHub App's
                                        token, scoped to Secret scanning alerts: read only, reads them.
                                        Writes the facts file and the list of commits to scan.
    Gitleaks (the gate's PR-04 command, git mode, --no-walk over those commits, redacted report kept
    on the runner)
    `self-improve secret-alerts-match`  match(): marks each location the Gitleaks report covers.
  si-detect
    detect()                            reads the facts file (HARNESS_SI_SECRET_ALERTS): one signal per
                                        alert none of whose checked locations Gitleaks reported.

The secret never reaches the facts file, the signal or the issue, nor any part of it: the list asks
GitHub to hide it (hide_secret) and only the fields in ALERT_FIELDS are copied, never the whole answer.
The bypasser of push protection is kept as yes or no only, never a login.

Route: always an issue for a person (issue_only, label harness-needs-human, State "needs a person",
no plan, no agent task), locked class secrets (snooze at most 30 days, never dismiss). Rotate the
secret first; then a person decides whether Gitleaks needs a rule. An agent never writes or changes a
secret-detection rule. One issue per alert number at a time (raised_before): while its issue is open the
alert updates it; closed as not planned, it is not raised again; closed as completed, it is raised once
more if the alert is still open 30 days after the close; a snooze brings it back on its date.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

FACTS_ENV = "HARNESS_SI_SECRET_ALERTS"
APP_ID_VAR = "HARNESS_SI_APP_ID"
APP_KEY_SECRET = "HARNESS_SI_APP_PRIVATE_KEY"
ENVIRONMENT = "harness-self-improve"
RESOLVED_DAYS = 30            # "recently resolved": resolved in the last 30 days
MAX_ALERTS = 50               # alerts read per run (newest first)
MAX_LOCATIONS = 10            # commit locations kept per alert
# Resolved alerts that no longer count. false_positive: GitHub was told it is not a secret.
# pattern_edited, pattern_deleted: the custom pattern behind the alert no longer matches.
# used_in_tests, wont_fix: a person already looked at it and decided (FIX7-7); "rotate it first" would be
# wrong there. revoked still counts: the secret was rotated, but Gitleaks still missed it.
SKIPPED_RESOLUTIONS = frozenset({"false_positive", "pattern_edited", "pattern_deleted", "used_in_tests", "wont_fix"})

GRANT = (f"the harness GitHub App ({APP_ID_VAR}, {APP_KEY_SECRET} in environment {ENVIRONMENT}) needs the "
         "repository permission \"Secret scanning alerts: Read\": add it in the App's settings (Permissions "
         "and events), then accept the changed permissions on each installation (Settings > GitHub Apps > "
         "the App > Configure, review request); the job token cannot read secret scanning alerts")
OFF_SWITCH = ("; to switch this detector off instead, set missed_secrets.enabled: false in "
              ".harness/self-improve.yml")
NOTICES = {
    "no_app": (f"no harness GitHub App is set up here (variable {APP_ID_VAR} and secret {APP_KEY_SECRET} in "
               f"environment {ENVIRONMENT}), and the job token cannot read secret scanning alerts: set up the "
               "App (SETUP-GUIDE 1.15 step 4) with the repository permission \"Secret scanning alerts: Read\""
               + OFF_SWITCH),
    "no_access": GRANT,
    "not_enabled": ("secret scanning is not enabled on this repo (GitHub answered 404): there are no alerts to compare"
                    + OFF_SWITCH),
}
ADVICE = ("Rotate the secret first: revoke it where it was issued and replace it, whatever else is decided, "
          "then resolve the alert as revoked. Then a person decides whether Gitleaks needs a rule for this "
          "kind of secret (harness/github/pr-gate/PR-04-gitleaks/gitleaks.toml in the harness repo). An agent "
          "never writes or changes a secret-detection rule.")

_SHA = re.compile(r"^[0-9a-f]{40}$")
_GH_KIND = "_".join(("secret", "type"))   # the alert field naming the kind of secret (GitHub's own name)
_SLUG = re.compile(r"[^a-z0-9_.-]+")


# ------------------------------------------------------------------ reading the alerts (App token)


def _text(value, cap: int) -> str:
    """One printable line, capped (a field GitHub writes, never free text from outside)."""
    s = "".join(ch for ch in str(value or "") if ch.isprintable())
    return s.strip()[:cap]


def _int(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _alert_facts(a: dict) -> dict | None:
    """The listed fields of one alert; never `secret`, never the bypasser."""
    n = _int(a.get("number"))
    if n is None:
        return None
    url = _text(a.get("html_url"), 300)
    return {
        "number": n,
        "html_url": url if url.startswith("https://") else "",
        "state": _text(a.get("state"), 20),
        "resolution": _text(a.get("resolution"), 40),
        "resolved_at": _text(a.get("resolved_at"), 40),
        # GitHub's secret_type and secret_type_display_name: the name of the kind, never the value.
        "kind": _text(a.get(_GH_KIND), 100),
        "kind_name": _text(a.get(_GH_KIND + "_display_name"), 100),
        "push_protection_bypassed": a.get("push_protection_bypassed") is True,
    }


ALERT_FIELDS = ("number", "html_url", "state", "resolution", "resolved_at", "kind", "kind_name",
                "push_protection_bypassed")


def _location_facts(loc: dict) -> dict | None:
    """A commit location (path, lines, commit), or None for any other kind (issue, pull request,
    wiki, discussion: places Gitleaks never reads)."""
    if not isinstance(loc, dict) or loc.get("type") != "commit":
        return None
    d = loc.get("details") or {}
    sha = _text(d.get("commit_sha"), 40).lower()
    path = _text(d.get("path"), 300)
    start = _int(d.get("start_line"))
    if not _SHA.match(sha) or not path or start is None:
        return None
    end = _int(d.get("end_line"))
    return {"path": path, "start_line": start, "end_line": end if end is not None and end >= start else start,
            "commit_sha": sha, "checked": False, "reported": False}


def _parse_time(s: str):
    try:
        return datetime.strptime(str(s or "")[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def collect(gh, repo: str, now: datetime | None = None, app: str = "ok") -> dict:
    """The facts file. app: "ok" (a token was minted), "no_app" (no App set up) or "no_access" (the
    App token could not be minted with Secret scanning alerts: read)."""
    from .gh import GitHubError
    now = now or datetime.now(timezone.utc)
    facts = {"version": 1, "repo": repo, "status": "ok", "notice": "", "alerts": [], "other_locations": 0,
             "skipped_resolved": 0, "gitleaks": "not run", "visibility": "unknown"}
    if app in ("no_app", "no_access"):
        facts.update(status=app, notice=NOTICES[app])
        return facts
    if gh is None:
        facts.update(status="no_access", notice=GRANT)
        return facts
    base = f"/repos/{repo}/secret-scanning/alerts"
    raw: list = []
    try:
        for a in gh.paginate(base, {"state": "open", "hide_secret": "true", "sort": "created", "direction": "desc"},
                             max_pages=1):
            raw.append(a)
        since = now - timedelta(days=RESOLVED_DAYS)
        for a in gh.paginate(base, {"state": "resolved", "hide_secret": "true", "sort": "updated", "direction": "desc"},
                             max_pages=1):
            when = _parse_time(a.get("resolved_at") if isinstance(a, dict) else "")
            if when is None or when < since:
                continue
            if str(a.get("resolution") or "") in SKIPPED_RESOLUTIONS:
                facts["skipped_resolved"] += 1
                continue
            raw.append(a)
    except GitHubError as exc:
        if exc.status == 404:
            facts.update(status="not_enabled", notice=NOTICES["not_enabled"])
        elif exc.status in (401, 403):
            facts.update(status="no_access", notice=GRANT)
        else:
            facts.update(status="error", notice=f"GitHub {exc.status} on the secret scanning alerts: not compared this run")
        return facts
    facts["visibility"] = repo_visibility(gh, repo)
    seen = set()
    for a in raw:
        if not isinstance(a, dict):
            continue
        alert = _alert_facts(a)
        if alert is None or alert["number"] in seen:
            continue
        seen.add(alert["number"])
        if len(facts["alerts"]) >= MAX_ALERTS:
            break
        locs, other = [], 0
        try:
            for loc in gh.paginate(f"{base}/{alert['number']}/locations", max_pages=1):
                f = _location_facts(loc)
                if f is None:
                    other += 1
                elif len(locs) < MAX_LOCATIONS:
                    locs.append(f)
        except GitHubError as exc:
            alert["locations_error"] = f"GitHub {exc.status}"
        alert["locations"] = locs
        alert["other_locations"] = other
        facts["other_locations"] += other
        facts["alerts"].append(alert)
    return facts


def repo_visibility(gh, repo: str) -> str:
    """public, private or internal from the repo API; "unknown" when it cannot be read (treated as
    public: the issue and the artifacts then carry the alert number, link and type only)."""
    if gh is None:
        return "unknown"
    try:
        data = gh.request("GET", f"/repos/{repo}")
    except Exception:  # noqa: BLE001 - not readable: unknown, treated as public
        return "unknown"
    if not isinstance(data, dict):
        return "unknown"
    v = str(data.get("visibility") or "").lower()
    if v in ("public", "private", "internal"):
        return v
    return {True: "private", False: "public"}.get(data.get("private"), "unknown")


def is_private(visibility: str) -> bool:
    """Only a private or internal repo gets the full detail (path, line, commit, bypassed)."""
    return str(visibility or "") in ("private", "internal")


def commits_to_scan(facts: dict, has_commit=None, adds_line=None) -> list[str]:
    """The location commits the checkout holds (sorted, unique), and each location marked scannable
    when that commit's own diff adds its line (what Gitleaks git mode reads: -U0, the lines a commit
    adds). A commit that is not there (force pushed away, another fork), a merge, or a rename or move
    that adds no line is left unchecked: never counted as missed."""
    has_commit = has_commit or _has_commit
    adds_line = adds_line or _adds_line
    shas = sorted({loc["commit_sha"] for a in facts.get("alerts", []) for loc in a.get("locations", [])})
    present = {s for s in shas if has_commit(s)}
    for a in facts.get("alerts", []):
        for loc in a.get("locations", []):
            loc["scannable"] = loc["commit_sha"] in present and adds_line(loc["commit_sha"], loc["path"], loc["start_line"])
    return sorted(present)


def _git_env() -> dict:
    """The environment for a git child: no GitHub token in it."""
    from .gh import TOKEN_ENV
    return {k: v for k, v in os.environ.items() if k not in (TOKEN_ENV, "GH_TOKEN", "GITHUB_TOKEN")}


def _has_commit(sha: str) -> bool:
    try:
        return subprocess.run(["git", "cat-file", "-e", f"{sha}^{{commit}}"], capture_output=True,
                              timeout=30, env=_git_env()).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def added_ranges(diff: str, path: str = "") -> list[tuple[int, int]]:
    """(first, last) new-file lines each -U0 hunk of a plain diff adds, in the file `path` when given
    (the `+++ b/<path>` header right after a `--- ` header, so an added line that reads `++ b/x` is
    not taken for one). A combined (merge) diff, whose hunks start with @@@, and a pure rename add
    nothing here. Names with spaces or other characters compare as written (core.quotePath off; the
    tab git adds after a name with a space is dropped)."""
    out = []
    current = None
    prev = ""
    in_hunk = False
    for line in diff.splitlines():
        if line.startswith("diff --git ") or line.startswith("diff --cc "):
            current, in_hunk = None, False
        elif not in_hunk and line.startswith("+++ ") and prev.startswith("--- "):
            name = line[4:].rstrip("\t")
            current = name[2:] if name.startswith("b/") else None
        else:
            m = _HUNK.match(line)
            if m:
                in_hunk = True
                if not path or current == path:
                    start, count = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
                    if count:
                        out.append((start, start + count - 1))
        prev = line
    return out


def _adds_line(sha: str, path: str, line: int) -> bool:
    """Whether the commit's diff adds this line, read the way Gitleaks git mode reads it: the whole
    commit (no path limit, so a rename is seen as a rename), -U0."""
    try:
        p = subprocess.run(["git", "-c", "core.quotePath=false", "show", "--format=", "-U0", "--no-color",
                            "--no-ext-diff", sha], capture_output=True, text=True, timeout=120, errors="replace",
                           encoding="utf-8", env=_git_env())
    except (OSError, subprocess.SubprocessError):
        return False
    return p.returncode == 0 and any(a <= line <= b for a, b in added_ranges(p.stdout, path))


# ------------------------------------------------------------------ matching the Gitleaks report


def read_report(path) -> list[dict] | None:
    """(file, commit, start, end) of each finding of a Gitleaks JSON report; None when the report is
    missing or unreadable (Gitleaks did not finish). Only these fields are read: never Match or Secret."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, list):
        return None
    out = []
    for f in data:
        if not isinstance(f, dict):
            continue
        start = _int(f.get("StartLine")) or 0
        end = _int(f.get("EndLine")) or start
        out.append({"file": str(f.get("File") or "").removeprefix("/repo/").removeprefix("./"),
                    "commit": str(f.get("Commit") or "").lower(), "start": start, "end": max(end, start)})
    return out


def _covers(finding: dict, loc: dict) -> bool:
    return (finding["file"] == loc["path"] and finding["commit"] == loc["commit_sha"]
            and finding["start"] <= loc["end_line"] and loc["start_line"] <= finding["end"])


def match(facts: dict, scanned: list[str], report: list[dict] | None) -> dict:
    """Marks each location: checked (its commit was scanned and the report is readable) and reported
    (a Gitleaks finding at the same path and commit overlaps its lines)."""
    if report is None:
        facts["gitleaks"] = "not run: no readable Gitleaks report"
        return facts
    scanned = set(scanned)
    for a in facts.get("alerts", []):
        for loc in a.get("locations", []):
            loc["checked"] = loc["commit_sha"] in scanned and loc.get("scannable", True) is True
            loc["reported"] = loc["checked"] and any(_covers(f, loc) for f in report)
    facts["gitleaks"] = f"ok: {len(scanned)} commits scanned"
    return facts


DETAIL_KEYS = ("number", "html_url", "kind", "kind_name", "state", "resolution")


def keep_missed(facts: dict) -> dict:
    """Only the missed alerts, with counts of the others: the facts file is a workflow artifact, which
    anyone who can read the repo may download, and alerts Gitleaks did report (or that could not be
    compared) need no issue, so their places are not passed on. In a repo that is not private or
    internal (or whose visibility is unknown) a missed alert keeps only its number, link and type."""
    alerts = [a for a in facts.get("alerts", []) if isinstance(a, dict)]
    if not str(facts.get("gitleaks", "")).startswith("ok"):
        facts["alerts"] = []
        return facts
    facts["unchecked_alerts"] = sum(1 for a in alerts if a.get("locations")
                                    and not any(loc.get("checked") for loc in a["locations"]))
    facts["reported_alerts"] = sum(1 for a in alerts if any(loc.get("reported") for loc in a.get("locations") or []))
    kept = [a for a in alerts if missed(a)]
    if not is_private(facts.get("visibility", "unknown")):
        kept = [{**{k: a.get(k, "") for k in DETAIL_KEYS}, "missed": True} for a in kept]
    facts["alerts"] = kept
    facts["other_locations"] = 0 if not is_private(facts.get("visibility", "unknown")) else facts.get("other_locations", 0)
    return facts


# ------------------------------------------------------------------ the detector


def _slug(value: str) -> str:
    return _SLUG.sub("-", str(value or "").lower()).strip("-")[:60] or "unknown"


def identity(number: int) -> str:
    return f"missed-secret:alert:{int(number)}"


def category(is_harness_repo: bool) -> str:
    """harness-fix in the harness repo; repo-config in a product repo: the secret is rotated there, so
    the issue says the work is in that repo (new-gate would say the fix lands in the harness repo).
    The Security owner is assigned in both (issues._route adds them to a missed secret's assignees,
    whatever the category's default owner)."""
    from .model import Category
    return (Category.HARNESS_FIX if is_harness_repo else Category.REPO_CONFIG).value


def missed(alert: dict) -> bool:
    """True when at least one commit location was checked and Gitleaks reported none of them (or, in a
    public repo's facts, where the places are left out, when the alert is marked missed)."""
    if "locations" not in alert:
        return alert.get("missed") is True
    locs = alert.get("locations") or []
    checked = [loc for loc in locs if loc.get("checked")]
    return bool(checked) and not any(loc.get("reported") for loc in locs)


_PLAIN = re.compile(r"[^A-Za-z0-9 ._()/+-]+")
REOPEN_AFTER_DAYS = 30        # an alert still open this long after its issue was closed as completed: raised once more


def plain(value, cap: int = 80) -> str:
    """Letters, digits, spaces and . _ ( ) / + - only: no Markdown, HTML or mention can survive (a
    custom pattern's name is written by whoever made the pattern)."""
    return re.sub(r"\s+", " ", _PLAIN.sub(" ", str(value or ""))).strip()[:cap] or "unknown type"


def to_signal(alert: dict, repo: str, is_harness_repo: bool, private: bool = False):
    """The signal for one missed alert. private: the repo is private or internal, so the issue may
    name the places (path, line, commit) and whether push protection was bypassed; otherwise it holds
    the alert number, link and type only."""
    from .issues import code_span
    from .model import Evidence, LockedClass, Signal, SignalKind
    n = int(alert["number"])
    kind = plain(alert.get("kind_name") or alert.get("kind"))
    state = plain(alert.get("state") or "unknown", 20)
    if state == "resolved" and alert.get("resolution"):
        state = f"resolved as {plain(alert['resolution'], 40)}"
    locs = [loc for loc in alert.get("locations") or [] if loc.get("checked")] if private else []
    bypassed = "yes" if alert.get("push_protection_bypassed") else "no"
    head = (f"GitHub secret scanning raised alert #{n} (type {code_span(kind, 100)}, {state}) for a secret the harness's "
            "own Gitleaks scan (PR-04, with the harness's rules) does not report, so the gate let it through")
    if private:
        where = "; ".join(f"{code_span(loc['path'], 200)} line {int(loc['start_line'])} (commit {loc['commit_sha'][:7]})"
                          for loc in locs[:3])
        head += f": {where}. Push protection bypassed: {bypassed}."
    else:
        head += (". This repository is public (or its visibility could not be read), so this issue names no file, "
                 "line or commit: the alert link shows them to people who may see the alert.")
    summary = (f"{head} {ADVICE} This issue never holds the secret or any part of it: the alert link shows it to "
               "people who may see it.")
    ev = [Evidence(code=f"missed-secret:{_slug(alert.get('kind'))}", file=loc["path"], line=loc["start_line"],
                   message=f"commit {loc['commit_sha'][:7]}; push protection bypassed: {bypassed}") for loc in locs[:10]]
    data = {"alert": n, "url": alert.get("html_url", ""), "kind": alert.get("kind", ""),
            "state": alert.get("state", ""), "resolution": alert.get("resolution", ""), "detail": private}
    if private:
        data.update(push_protection_bypassed=bool(alert.get("push_protection_bypassed")),
                    locations=[{"path": loc["path"], "line": loc["start_line"], "commit": loc["commit_sha"][:7]}
                               for loc in locs[:10]])
    return Signal(
        kind=SignalKind.MISSED_SECRET.value, category=category(is_harness_repo), repo=repo, identity=identity(n),
        title=f"Secret scanning alert #{n} ({kind}) was not reported by the gate's Gitleaks scan"[:200],
        summary=summary, evidence=ev, affected=sorted({loc["path"] for loc in locs})[:20],
        links=[alert["html_url"]] if alert.get("html_url") else [], target_repo="",
        locked_class=LockedClass.SECRETS.value, issue_only=True, allowed_paths=[], data=data,
    ).validate()


def raised_before(gh, repo: str, fingerprint: str, alert_open: bool = True, now: datetime | None = None) -> int | None:
    """The closed harness issue that keeps this alert from being raised again, or None to raise it.
    A snooze never counts (its date brings it back). Closed as not planned: respected. Closed as
    completed: raised once more when the alert is still open REOPEN_AFTER_DAYS after that close; after
    that second issue is closed too, not again."""
    from . import dedupe, ghfacts, names
    now = now or datetime.now(timezone.utc)
    completed = []
    for issue in dedupe._task_issues(gh, repo, fingerprint, "closed"):
        if names.LABEL_SNOOZE in set(ghfacts.labels_of(issue)):
            continue
        if issue.get("state_reason") != "completed":
            return int(issue["number"])
        completed.append(issue)
    if not completed:
        return None
    newest = max(completed, key=lambda i: str(i.get("closed_at") or ""))
    closed = ghfacts.parse_time(newest.get("closed_at"))
    if len(completed) == 1 and alert_open and closed and now - closed >= timedelta(days=REOPEN_AFTER_DAYS):
        return None
    return int(newest["number"])


def detect(ctx) -> list:
    """detect.DetectContext -> signals of kind missed-secret, from the facts file of si-secret-alerts."""
    from .detect import NoInput
    from .gh import GitHubError
    from .model import fingerprint
    own = getattr(ctx.settings, "missed_secrets", None) or {}
    if own.get("enabled", True) is False:
        raise NoInput("switched off in self-improve.yml (missed_secrets.enabled: false)")
    path = os.environ.get(FACTS_ENV, "")
    if not path or not Path(path).is_file():
        raise NoInput("no secret scanning facts (the si-secret-alerts job runs with the weekly scan only)")
    try:
        facts = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise NoInput(f"the secret scanning facts file cannot be read ({type(exc).__name__})") from None
    if not isinstance(facts, dict):
        raise NoInput("the secret scanning facts file is not an object")
    if facts.get("status") != "ok":
        raise NoInput(str(facts.get("notice") or facts.get("status") or "secret scanning alerts not read")[:280])
    if not str(facts.get("gitleaks", "")).startswith("ok"):
        raise NoInput(f"Gitleaks {facts.get('gitleaks') or 'not run'}: no alert compared")
    # Full detail only when both the facts and this job's own read say private or internal.
    private = is_private(facts.get("visibility", "unknown"))
    if private and ctx.gh is not None:
        private = is_private(repo_visibility(ctx.gh, ctx.repo))
    cat = category(ctx.is_harness_repo)
    if hasattr(ctx.settings, "category_enabled") and not ctx.settings.category_enabled(cat):
        ctx.notes.append(f"category {cat} is switched off; missed secrets are raised anyway (a security signal: "
                         "only missed_secrets.enabled or the master switch turns them off)")
    out = []
    unchecked = 0
    for alert in facts.get("alerts") or []:
        if not isinstance(alert, dict) or _int(alert.get("number")) is None:
            continue
        locs = alert.get("locations") or []
        if locs and not any(loc.get("checked") for loc in locs):
            unchecked += 1
        if not missed(alert):
            continue
        if ctx.gh is not None:
            try:
                n = raised_before(ctx.gh, ctx.repo, fingerprint(cat, ctx.repo, identity(alert["number"])),
                                  alert_open=alert.get("state") == "open", now=ctx.now)
            except GitHubError:
                n = None
                ctx.notes.append("closed issues not read: an alert raised before may be raised again")
            if n is not None:
                continue
        out.append(to_signal(alert, ctx.repo, ctx.is_harness_repo, private))
    unchecked += _int(facts.get("unchecked_alerts")) or 0
    if unchecked:
        ctx.notes.append(f"{unchecked} alerts not compared (their commits are not in the checkout's history, "
                         "or their commit adds no line there: a merge, a rename)")
    if facts.get("other_locations"):
        ctx.notes.append(f"{facts['other_locations']} alert locations outside commits (issues, pull requests, "
                         "wikis): Gitleaks does not read those")
    return out


# ------------------------------------------------------------------ the commands


def add_args(command: str, parser) -> None:
    if command == "secret-alerts":
        parser.add_argument("--commits", required=True, help="write the commits to scan here, one per line")
        parser.add_argument("--app-token-outcome", default="",
                            help="the App token step's outcome (success, failure, skipped or empty)")
    elif command == "secret-alerts-match":
        parser.add_argument("--facts", required=True)
        parser.add_argument("--commits", required=True)
        parser.add_argument("--report", required=True, help="the Gitleaks JSON report (redacted)")


def _notice(text: str) -> None:
    print(f"::notice title=missed-secret detector::{text}")


def cmd_collect(a) -> int:
    """`self-improve secret-alerts`: the facts file and the commits to scan."""
    from . import gh as ghmod
    from .cli import _settings
    if ((getattr(_settings(), "missed_secrets", None) or {}).get("enabled", True)) is False:
        # Switched off (SEC7-6; the job's condition skips it too): no API call, nothing to scan.
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps({"status": "off", "alerts": [], "notice": "missed_secrets.enabled: false"},
                                          indent=1, sort_keys=True))
        Path(a.commits).write_text("")
        print("missed-secret detector switched off (missed_secrets.enabled: false): no alert read")
        return 0
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    outcome = str(getattr(a, "app_token_outcome", "") or "").strip().lower()
    token = str(os.environ.get(ghmod.TOKEN_ENV, "")).strip()
    if not str(os.environ.get(APP_ID_VAR, "")).strip():
        app = "no_app"
    elif outcome not in ("", "success") or not token:
        app = "no_access"
    else:
        app = "ok"
    client = None
    if app == "ok":
        try:
            client = ghmod.client(read_only=True)
        except ghmod.GitHubError:
            app = "no_access"
    facts = collect(client, repo, app=app)
    commits = commits_to_scan(facts) if facts["status"] == "ok" else []
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(facts, indent=1, sort_keys=True))
    Path(a.commits).write_text("".join(f"{c}\n" for c in commits))
    if facts["status"] != "ok":
        _notice(f"secret scanning alerts not read: {facts['notice']}")
    print(f"{len(facts['alerts'])} alerts read, {len(commits)} commits to scan (status {facts['status']})")
    return 0


def cmd_match(a) -> int:
    """`self-improve secret-alerts-match`: marks what the Gitleaks report covers."""
    facts = json.loads(Path(a.facts).read_text(encoding="utf-8"))
    scanned = [x.strip() for x in Path(a.commits).read_text().splitlines() if _SHA.match(x.strip())]
    if facts.get("status") == "ok" and not scanned:
        facts["gitleaks"] = "ok: no commit to scan"
    else:
        facts = match(facts, scanned, read_report(a.report))
    # Always: when Gitleaks did not run, no alert (and no place) is passed on at all.
    facts = keep_missed(facts)
    Path(a.facts).write_text(json.dumps(facts, indent=1, sort_keys=True))
    gone = sum(1 for al in facts.get("alerts", []) if missed(al))
    print(f"gitleaks {facts['gitleaks']}; {gone} alerts not reported by Gitleaks", file=sys.stdout)
    return 0
