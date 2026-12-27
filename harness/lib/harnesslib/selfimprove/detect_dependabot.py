"""Detector dependabot: an open Dependabot pull request whose gate failed twice (once after
one re-run), main green, and the failing checks are build or test checks (plan 3.7, classified in
code: infrastructure, red main, security, flaky and fixable are told apart).

Group D2 (4.0.0). Input: the `workflow_run` event of a completed gate run (ctx.event) and the
verdict of that run (`verdict.json` from its archive, under ctx.results_dir). GitHub is read only
through ctx.gh (read-only): the pull request, its commits, and the latest gate run on the default
branch. Nothing here writes.

classify(run_facts) is pure. run_facts:

    {"main_green": True | False | None,   # the latest completed gate run on the default branch
     "conclusion": "failure",            # the run's conclusion
     "jobs": [{"name", "conclusion"}],   # optional
     "rows": [{"check_id", "outcome", "status", "reason", "tests": [names]}],   # verdict.json rows
     "quarantine": {test key: entry},    # flaky.quarantine_for(repo_root)
     "security_checks": [...]}           # optional; default: checks.yml card vulnerable-dependency

Order (the CLASSES order):
- main_red: main is not known to be green (red, or no completed run found). The update is not the
  cause, or it cannot be shown to be: no action.
- infrastructure: the run or a job was cancelled or timed out; or nothing failed that the update can
  explain (only ERROR results such as check_started or an image pull, or no verdict at all).
  A build break is NOT infrastructure even though the build step reports it as ERROR build_failed.
- security: a vulnerable-package check failed (NuGet Audit, dependency review, npm audit, licences),
  or a check that code in the app cannot fix failed (a scan, a secret, a workflow rule). Issue only.
- flaky: the only failures are unit tests that are all quarantined (never security tests).
- fixable: a build, analyser, restore, unit test, security test or startup smoke failure.

decide(facts) adds the "failed twice" rule: attempt 1 of a fixable, flaky or infrastructure run asks
for one re-run ("rerun"); a fixable run on attempt 2 or later is a task ("task"); infrastructure on
attempt 2 or later stops ("none": a person reads the note); security is an issue at once ("issue").
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from . import names

CLASSES = ("infrastructure", "main_red", "security", "flaky", "fixable")

# Failures the update can cause and an agent can fix in app or test code (plan 3.7 point 1).
# (check id, status, reason); "*" matches any reason.
BREAKS = {
    ("PR-01", "FAIL", "restore_failed"),            # a version conflict at restore
    ("PR-01", "ERROR", "build_failed"),             # one-phase build log
    ("PR-01-CA", "ERROR", "build_failed"),          # a compile error (the build step reports ERROR)
    ("PR-01-CA", "ERROR", "build_failed_before_analysis"),
    ("PR-01-CA", "FAIL", "*"),                      # new analyser findings
    ("PR-06", "FAIL", "tests_failed"),
    ("PR-06-SEC", "FAIL", "tests_failed"),
    ("PR-10", "FAIL", "*"),                         # the app no longer starts
}
QUARANTINABLE = {"PR-06"}                           # never PR-06-SEC (plan 3.11)
FIXABLE_CHECKS = {c for c, _s, _r in BREAKS}
FAILING_OUTCOMES = ("BLOCK", "ERROR")
STOP_CONCLUSIONS = ("cancelled", "timed_out", "startup_failure", "stale")
ACTIONS = ("none", "rerun", "issue", "task")
# Updates of these ecosystems change the harness pins (what the gate itself runs): never an agent
# change, a harness-fix issue (plan 3.6 table).
PIN_ECOSYSTEMS = ("github-actions", "github_actions", "docker", "docker-compose")
# What a dependency fix may touch, shown in the issue (G1's agentpaths decides).
ALLOWED_PATHS = ["**/*.cs", "**/*.cshtml", "**/*.razor", "**/*.csproj", "**/*.props", "**/*.targets",
                 "**/packages.lock.json", "**/global.json", "**/package.json", "**/package-lock.json",
                 "**/yarn.lock", "**/*.js", "**/*.ts"]
MAX_EVIDENCE = 20

_PKG = re.compile(r"^[A-Za-z0-9@][A-Za-z0-9@/._+-]{0,99}$")
_VERSION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_-]{0,39}$")
_BUMP = re.compile(r"(?:Bumps|Updates|Bump) \[?`?(?P<name>[A-Za-z0-9@][A-Za-z0-9@/._+-]{0,99}?)`?\]?(?:\([^)\s]*\))? "
                   r"from (?P<from>[0-9A-Za-z][0-9A-Za-z.+_-]{0,39}?)\.? to (?P<to>[0-9A-Za-z][0-9A-Za-z.+_-]{0,39}?)\.?(?:\s|$)")
_GROUP_TITLE = re.compile(r"^Bump the (?P<group>[A-Za-z0-9_.-]{1,60}) group\b")
_ECO = re.compile(r"^dependabot/(?P<eco>[a-z_-]{1,30})/")
_IDENT_BAD = re.compile(r"[^a-z0-9_.@:/+-]+")
_SHA = re.compile(r"^[0-9a-f]{40}$")


# ------------------------------------------------------------------ classification (pure)


def _default_security_checks() -> set:
    try:
        import yaml

        from .. import paths
        data = yaml.safe_load((paths.home() / "config" / "checks.yml").read_text(encoding="utf-8"))
        return {c["id"] for w in (data.get("workflows") or {}).values() for c in (w.get("checks") or [])
                if c.get("card") == "vulnerable-dependency"}
    except Exception:  # noqa: BLE001 - the fixed list below is the floor
        return set()


SECURITY_FLOOR = {"PR-01", "PR-01-MED", "PR-03", "PR-01-JS", "PR-11"}


def security_checks() -> set:
    return SECURITY_FLOOR | _default_security_checks()


def is_break(row: dict) -> bool:
    cid, status, reason = str(row.get("check_id", "")), str(row.get("status", "")), str(row.get("reason", ""))
    return (cid, status, reason) in BREAKS or (cid, status, "*") in BREAKS


def _quarantined_only(row: dict, quarantine: dict) -> bool:
    from .flaky import is_quarantined
    tests = [t for t in row.get("tests") or [] if t]
    return (row.get("check_id") in QUARANTINABLE and row.get("status") == "FAIL" and row.get("reason") == "tests_failed"
            and bool(tests) and all(is_quarantined(quarantine, t) for t in tests))


def classify(run_facts: dict) -> str:
    """One of CLASSES for a failed gate run on a Dependabot pull request (facts from result files)."""
    f = run_facts or {}
    if f.get("main_green") is not True:
        return "main_red"
    if str(f.get("conclusion") or "") in STOP_CONCLUSIONS or any(
            str((j or {}).get("conclusion") or "") in STOP_CONCLUSIONS for j in f.get("jobs") or []):
        return "infrastructure"
    sec = set(f.get("security_checks") or security_checks())
    failing = [r for r in f.get("rows") or [] if str(r.get("outcome", "")) in FAILING_OUTCOMES]
    if any(r.get("check_id") in sec and r.get("status") == "FAIL" and not is_break(r) for r in failing):
        return "security"
    quarantine = f.get("quarantine") or {}
    breaks = [r for r in failing if is_break(r)]
    real = [r for r in breaks if not _quarantined_only(r, quarantine)]
    if real:
        return "fixable"
    # A FAIL that is neither a break nor quarantined: a scan, secret or workflow rule the app's code
    # cannot fix by moving packages. Issue only.
    if any(r.get("status") == "FAIL" and not is_break(r) for r in failing):
        return "security"
    if breaks:
        return "flaky"
    return "infrastructure"


def decide(run_facts: dict) -> tuple[str, str]:
    """(class, action): action in ACTIONS (see the module text)."""
    cls = classify(run_facts)
    attempt = int((run_facts or {}).get("attempt") or 1)
    if cls == "main_red":
        return cls, "none"
    if cls == "security":
        return cls, "issue"
    if attempt < 2:
        return cls, "rerun"
    return cls, ("task" if cls == "fixable" else "none")


def rerun_wanted(ctx) -> bool:
    """True when the triggering gate run on a Dependabot pull request should be re-run once
    (the workflow re-runs its failed jobs; read only here)."""
    try:
        facts = gather(ctx)
    except _NotDependabot:
        return False
    return facts is not None and decide(facts)[1] == "rerun"


# ------------------------------------------------------------------ facts from the event, GitHub and the verdict


class _NotDependabot(Exception):
    pass


def read_verdict(results_dir, run_id=None) -> list:
    """verdict.json rows (failing or not) with the failing tests of each row; [] when there is no
    verdict, it cannot be read, or it belongs to another run. The run is matched by its id (the
    verdict says "<run id>-<attempt>"), never by commit: on a pull request GITHUB_SHA, which the
    verdict records, is the merge commit, not the head."""
    if not results_dir or not Path(results_dir).is_dir():
        return []
    for p in sorted(Path(results_dir).rglob("verdict.json")):
        try:
            v = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return []
        if not isinstance(v, dict) or not isinstance(v.get("rows"), list):
            return []
        if run_id is not None and str(v.get("run_id") or "").split("-", 1)[0] != str(run_id):
            return []
        rows = []
        for r in v["rows"]:
            if not isinstance(r, dict):
                continue
            findings = [x for x in r.get("findings") or [] if isinstance(x, dict)]
            rows.append({"check_id": str(r.get("check_id", "")), "outcome": str(r.get("outcome", "")),
                         "status": str(r.get("status", "")), "reason": str(r.get("reason", "")),
                         "tests": [str(x["test"]) for x in findings if x.get("test")],
                         "findings": findings})
        return rows
    return []


def main_green(gh, repo: str, workflow_id, branch: str):
    """True or False from the latest completed run of the gate workflow on the default branch; None
    when there is none or it cannot be read."""
    if gh is None or not workflow_id or not branch:
        return None
    from .gh import GitHubError
    try:
        runs = gh.request("GET", f"/repos/{repo}/actions/workflows/{workflow_id}/runs",
                          params={"branch": branch, "status": "completed", "per_page": 10})
    except GitHubError:
        return None
    items = (runs or {}).get("workflow_runs") if isinstance(runs, dict) else None
    items = [r for r in items or [] if isinstance(r, dict) and r.get("head_branch") == branch and r.get("event") != "pull_request"]
    if not items:
        return None
    latest = max(items, key=lambda r: str(r.get("created_at") or ""))
    return latest.get("conclusion") == "success"


def packages_from(pr: dict, commits: list) -> list:
    """[{name, from, to}] from Dependabot's commit message (updated-dependencies) and its bump lines.
    Every name and version is checked against a strict pattern; anything else is left out."""
    import yaml

    found: dict = {}
    texts = [str(((c or {}).get("commit") or {}).get("message") or "") for c in commits or []]
    texts.append(str(pr.get("title") or ""))
    for text in texts:
        for m in _BUMP.finditer(text):
            name, frm, to = m.group("name"), m.group("from").rstrip("."), m.group("to").rstrip(".")
            if _PKG.match(name) and _VERSION.match(frm) and _VERSION.match(to):
                found.setdefault(name, {"name": name, "from": frm, "to": to})
        head, sep, meta = text.partition("updated-dependencies:")
        if not sep:
            continue
        block = "updated-dependencies:" + meta.split("\n...", 1)[0]
        try:
            deps = (yaml.safe_load(block) or {}).get("updated-dependencies") or []
        except yaml.YAMLError:
            continue
        for d in deps if isinstance(deps, list) else []:
            name = str((d or {}).get("dependency-name") or "") if isinstance(d, dict) else ""
            if not _PKG.match(name):
                continue
            e = found.setdefault(name, {"name": name, "from": "", "to": ""})
            to = str(d.get("dependency-version") or "")
            if not e["to"] and _VERSION.match(to):
                e["to"] = to
    return [found[k] for k in sorted(found, key=str.lower)]


def identity_for(ecosystem: str, group: str, packages: list) -> str:
    """dependabot:<ecosystem>:<group> or dependabot:<ecosystem>:<packages>: no versions and no pull
    request number, so a newer version of the same update is the same root cause (plan 3.6)."""
    eco = _IDENT_BAD.sub("-", (ecosystem or "unknown").lower()).strip("-") or "unknown"
    if group:
        tail = "group:" + _IDENT_BAD.sub("-", group.lower()).strip("-")
    else:
        tail = "+".join(sorted(_IDENT_BAD.sub("-", p["name"].lower()).strip("-") for p in packages)) or "unknown"
    ident = f"dependabot:{eco}:{tail}"
    if len(ident) > 200 or not re.match(r"^[a-z0-9][a-z0-9_.@:/+-]{0,199}$", ident):
        ident = f"dependabot:{eco}:sha256:" + hashlib.sha256(tail.encode()).hexdigest()[:32]
    return ident


def gather(ctx) -> dict | None:
    """The facts of the triggering gate run, or None when the event is not a completed, failed gate
    run of a pull request. Raises _NotDependabot when the pull request is not Dependabot's own."""
    from .gh import GitHubError
    from .flaky import quarantine_for
    from .. import updates

    wr = (ctx.event or {}).get("workflow_run")
    if not isinstance(wr, dict) or wr.get("status", "completed") != "completed":
        return None
    if wr.get("conclusion") in (None, "success", "neutral", "skipped"):
        return None
    if wr.get("event") not in ("pull_request", "pull_request_target"):
        return None
    head_sha = str(wr.get("head_sha") or "")
    prs = [p for p in wr.get("pull_requests") or [] if isinstance(p, dict) and p.get("number")]
    if ctx.gh is None or not prs or not _SHA.match(head_sha):
        return None
    number = int(prs[0]["number"])
    try:
        pr = ctx.gh.request("GET", f"/repos/{ctx.repo}/pulls/{number}")
        commits = list(ctx.gh.paginate(f"/repos/{ctx.repo}/pulls/{number}/commits", {"per_page": 100}))
    except GitHubError:
        return None
    user = pr.get("user") or {}
    head = pr.get("head") or {}
    ref = str(head.get("ref") or "")
    if (user.get("login") != updates.DEPENDABOT_LOGIN or user.get("type") != "Bot" or not ref.startswith("dependabot/")
            or pr.get("state") != "open" or updates.foreign_commits(commits)):
        raise _NotDependabot()
    if str(head.get("sha") or "") != head_sha:
        return None      # Dependabot moved its pull request since this run: the newer run decides
    # 4.0.0-beta.7: a run red only because of the beta job (it only warns) is a green run here: no re-run, no
    # task, no issue. si-route.sh sees only the run's conclusion, so the job names are read here, by name.
    from .ghfacts import only_beta_red
    if wr.get("conclusion") == "failure" and isinstance(wr.get("id"), int):
        try:
            jobs = list(ctx.gh.paginate(f"/repos/{ctx.repo}/actions/runs/{int(wr['id'])}/jobs", key="jobs"))
        except GitHubError:
            jobs = []
        if only_beta_red("failure", jobs):
            return None
    from .. import versions
    eco_m = _ECO.match(ref)
    default = str(((ctx.event or {}).get("repository") or {}).get("default_branch") or "")
    if not default:
        try:
            default = str(ctx.gh.request("GET", f"/repos/{ctx.repo}").get("default_branch") or "")
        except GitHubError:
            default = ""
    group = versions.pr_group(pr)
    if not group:
        gm = _GROUP_TITLE.match(str(pr.get("title") or ""))
        group = gm.group("group") if gm else ""
    today = ctx.now.date() if ctx.now else None
    return {
        "main_green": main_green(ctx.gh, ctx.repo, wr.get("workflow_id"), default),
        "conclusion": str(wr.get("conclusion") or ""),
        "jobs": [],
        "rows": read_verdict(ctx.results_dir, wr.get("id")),
        "quarantine": quarantine_for(ctx.repo_root, today),
        "attempt": int(wr.get("run_attempt") or 1),
        "pr": number, "head_sha": head_sha, "head_ref": ref,
        "base_ref": str((pr.get("base") or {}).get("ref") or default),
        "ecosystem": eco_m.group("eco") if eco_m else "", "group": group,
        "packages": packages_from(pr, commits),
        "run_id": wr.get("id"), "run_url": str(wr.get("html_url") or ""), "pr_url": str(pr.get("html_url") or ""),
    }


# ------------------------------------------------------------------ the signal


def _evidence(rows: list) -> list:
    from .model import Evidence
    out: list = []
    for r in rows:
        if str(r.get("outcome")) not in FAILING_OUTCOMES:
            continue
        code = f"{r['check_id']}:{r['reason']}"
        items = r.get("findings") or []
        if not items:
            out.append(Evidence(code=code))
        for x in items[:5]:
            line = x.get("line")
            out.append(Evidence(code=str(x.get("rule") or code)[:80], file=str(x.get("file") or "")[:300],
                                line=line if isinstance(line, int) else None, message=str(x.get("message") or "")))
        if len(out) >= MAX_EVIDENCE:
            break
    return out[:MAX_EVIDENCE]


def signal_for(ctx, facts: dict, cls: str):
    from .model import Category, Signal, SignalKind
    eco, group, pkgs = facts["ecosystem"], facts["group"], facts["packages"]
    pins = eco in PIN_ECOSYSTEMS
    label = f"group {group}" if group else (pkgs[0]["name"] + (f" and {len(pkgs) - 1} more" if len(pkgs) > 1 else "")
                                            if pkgs else "a dependency")
    failing = [{"check_id": r["check_id"], "reason": r["reason"]} for r in facts["rows"]
               if str(r.get("outcome")) in FAILING_OUTCOMES]
    n = facts["pr"]
    if pins:
        category = Category.HARNESS_FIX.value
        target = ctx.harness_repo if (ctx.harness_repo and not ctx.is_harness_repo) else ""
        what = (f"The Dependabot update of {label} ({eco}) in pull request #{n} turns the gate red, and "
                "it moves what the gate itself runs (an action or scanner pin). A person looks at it; "
                "an agent never changes pins or workflows.")
    elif cls == "security":
        category, target = Category.DEPENDENCY_FIX.value, ""
        what = (f"The Dependabot update of {label} in pull request #{n} fails a check that a code change "
                "cannot fix (a vulnerable or denied package, or a scan finding). A person decides: "
                "wait for a fixed version, choose another one, or close the update.")
    else:
        category, target = Category.DEPENDENCY_FIX.value, ""
        what = (f"The Dependabot update of {label} in pull request #{n} breaks the build or the tests, "
                "twice in a row, while the default branch is green. The fix starts from Dependabot's own "
                f"commit on branch {names.dependency_fix_branch(n)} and supersedes #{n}.")
    links = [u for u in (facts.get("pr_url"), facts.get("run_url")) if u]
    data = {"dependabot_pr": n, "head_sha": facts["head_sha"], "head_ref": facts["head_ref"],
            "base_ref": facts["base_ref"], "ecosystem": eco, "group": group, "packages": pkgs,
            "failing": failing, "class": cls, "run_id": facts.get("run_id"), "run_attempt": facts["attempt"],
            "fix_branch": names.dependency_fix_branch(n), "touches_harness_pins": pins}
    title = f"Dependency update breaks the gate: {eco or 'dependabot'} {label}"[:200]
    return Signal(kind=SignalKind.DEPENDABOT.value, category=category, repo=ctx.repo,
                  identity=identity_for(eco, group, pkgs), title=title, summary=what,
                  evidence=_evidence(facts["rows"]),
                  affected=[f"{p['name']} {p['from'] or '?'} -> {p['to'] or '?'}" for p in pkgs][:50],
                  links=links, target_repo=target, locked_class="", issue_only=pins or cls == "security",
                  allowed_paths=[] if (pins or cls == "security") else list(ALLOWED_PATHS), data=data)


def detect(ctx) -> list:
    try:
        facts = gather(ctx)
    except _NotDependabot:
        return []
    if facts is None:
        return []
    cls, action = decide(facts)
    if action not in ("issue", "task"):
        return []
    return [signal_for(ctx, facts, cls)]


# ------------------------------------------------------------------ the fix pull request (plan 3.7 points 3 to 6)


def fix_pull_request(signal, issue_number: int) -> dict:
    """What the controller or the engine opens for a dependency-fix task: a draft pull request from
    harness-si/dep-<n>, which starts at Dependabot's head commit, into the default branch. The body
    closes the issue on merge and supersedes the Dependabot pull request; `dependabot_comment` is the
    one comment the Dependabot pull request gets (filled in with the fix pull request's number)."""
    d = signal.data
    n, sha = int(d["dependabot_pr"]), str(d["head_sha"])
    if not _SHA.match(sha):
        raise ValueError("dependency fix: the Dependabot head commit is not a commit id")
    body = "\n".join([
        names.MARK_PR.format(issue=int(issue_number)), "",
        f"Fixes #{int(issue_number)}", "",
        f"Supersedes #{n}: this branch starts at Dependabot's commit {sha[:12]} and adds the fix on top, "
        "so the update itself is exactly Dependabot's. When this merges, the Dependabot pull request is closed.",
    ])
    return {"head": names.dependency_fix_branch(n), "base": str(d.get("base_ref") or ""), "start_sha": sha,
            "title": f"Fix the dependency update from #{n}", "body": body, "draft": True,
            "supersedes": n,
            "dependabot_comment": ("The harness opened #{fix} for this update: it starts at this pull request's "
                                   f"commit {sha[:12]} and adds the fix. This pull request is closed when #{{fix}} merges.")}


def dependabot_state(gh, repo: str, number: int, head_sha: str) -> str:
    """Where the Dependabot pull request stands for an open task: open (same commit), moved (Dependabot
    pushed a newer version: restart from the new head), merged, closed (signal gone), or unknown."""
    from .gh import GitHubError
    try:
        pr = gh.request("GET", f"/repos/{repo}/pulls/{int(number)}")
    except GitHubError:
        return "unknown"
    if pr.get("merged") or pr.get("merged_at"):
        return "merged"
    if pr.get("state") != "open":
        return "closed"
    return "open" if str((pr.get("head") or {}).get("sha") or "") == head_sha else "moved"
