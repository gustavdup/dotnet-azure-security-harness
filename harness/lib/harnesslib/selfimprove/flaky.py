"""Flaky tests: HX-FLAKY (nightly, warn) and the quarantine file .harness/flaky-tests.yml
(owner and expiry at most 30 days; never for security test projects; never editable by an agent).
The controller ignores failures of quarantined tests.

Group D2 (4.0.0, plan 3.11). Three parts:

- The quarantine file (`.harness/flaky-tests.yml`, template `harness/templates/settings/flaky-tests.yml`),
  read from the default branch only. An entry names a test (class and method, the way the gate report
  names it), the project, a person who owns it, a reason, the date it was added and an expiry at most
  QUARANTINE_MAX_DAYS later. An entry for a security test project is refused, never applied. A
  malformed file is a configuration error; readers that only consult the quarantine (the Dependabot
  classifier) then apply none, so a failure always counts.
- The history: `python -m harnesslib flaky --trx-glob ... --history <file>` reads this run's test result
  files (TRX), appends one record per run (commit, branch, outcome per test) to a JSON history kept
  between runs, and writes HX-FLAKY: FAIL flaky_tests when a test is flaky and not quarantined, FAIL
  quarantine_expired / quarantine_refused when an entry needs a person, PASS otherwise. HX-FLAKY is
  warn only (policy PERMANENT_WARN_OK).
- The detector: one issue-only signal per flaky test that is not quarantined (a quarantine proposal,
  never an agent change).

A test is flaky when it both passed and failed on the same commit, or when its outcome flipped
FLIP_MIN times within the last FLIP_WINDOW runs of the default branch.
"""
from __future__ import annotations

import fnmatch
import glob
import hashlib
import json
import os
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

CHECK_ID = "HX-FLAKY"
QUARANTINE_FILE = "flaky-tests.yml"
QUARANTINE_MAX_DAYS = 30

HISTORY_FILE = "flaky-history.json"     # the default history name (detect looks for it in the results)
HISTORY_KEEP_DAYS = 30
HISTORY_MAX_RECORDS = 120
FLIP_WINDOW = 10        # the last runs of the default branch looked at
FLIP_MIN = 3            # outcome changes within the window that make a test flaky
QUARANTINE_KEYS = {"test", "project", "owner", "reason", "added", "expires", "issue"}
DEFAULT_SECURITY_PROJECTS = ("*.SecurityTests", "*.ProductionExposureTests")

_TRX_NS = {"t": "http://microsoft.com/schemas/VisualStudio/TeamTest/2010"}
_LOGIN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_PROJECT = re.compile(r"^[A-Za-z0-9_.-]{1,200}$")
_IDENT_CHARS = re.compile(r"[^a-z0-9_.@:/+-]+")
_TEST_PART = re.compile(r"[^A-Za-z0-9_.]+")
PASS, FAIL = "pass", "fail"


class QuarantineError(ValueError):
    """The quarantine file cannot be read (configuration error)."""


# ------------------------------------------------------------------ test names


def test_key(name: str) -> str:
    """The quarantine key of a test: class and method, lower case, theory arguments left out (a
    quarantine covers every case of a theory). Matches scanners.parse_trx's finding `test`
    ("Class.Method(args)") and a TRX testName ("Ns.Class.Method(args)") alike."""
    head = str(name or "").split("(", 1)[0].strip()
    parts = [p for p in head.split(".") if p]
    return ".".join(parts[-2:]).lower()


def _ident_part(value: str) -> str:
    return _IDENT_CHARS.sub("-", str(value or "").lower()).strip("-")


def identity(key: str, project: str = "") -> str:
    """flaky:<project>:<key>, lower case and identity-safe; hashed when too long."""
    ident = "flaky:" + (_ident_part(project) + ":" if project else "") + _ident_part(key)
    if len(ident) > 200 or not re.match(r"^[a-z0-9][a-z0-9_.@:/+-]{0,199}$", ident):
        ident = "flaky:sha256:" + hashlib.sha256(f"{project}|{key}".encode()).hexdigest()[:32]
    return ident


def is_security_project(project: str, patterns=DEFAULT_SECURITY_PROJECTS) -> bool:
    p = str(project or "")
    return bool(p) and any(fnmatch.fnmatch(p.lower(), str(g).lower()) for g in patterns)


def security_patterns(repo_root: Path | None) -> tuple:
    """The repo's security test project patterns from app.yml (the defaults when it cannot be read)."""
    if repo_root is None:
        return DEFAULT_SECURITY_PROJECTS
    try:
        from .. import app
        pats = tuple(app.load(Path(repo_root)).security_test_projects or ())
        return pats or DEFAULT_SECURITY_PROJECTS
    except Exception:  # noqa: BLE001 - an unreadable app.yml keeps the defaults (refuses more, never less)
        return DEFAULT_SECURITY_PROJECTS


# ------------------------------------------------------------------ the quarantine file


@dataclass
class Entry:
    test: str           # the key (test_key)
    project: str
    owner: str
    reason: str
    added: date
    expires: date
    issue: int | None = None

    def to_dict(self) -> dict:
        return {"test": self.test, "project": self.project, "owner": self.owner, "reason": self.reason,
                "added": self.added.isoformat(), "expires": self.expires.isoformat(), "issue": self.issue}


@dataclass
class Quarantine:
    active: dict = field(default_factory=dict)      # key -> Entry
    expired: list = field(default_factory=list)     # Entry
    refused: list = field(default_factory=list)     # (test, why)


def _date(value, where: str) -> date:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    try:
        return date.fromisoformat(str(value))
    except ValueError:
        raise QuarantineError(f"{where}: a date is YYYY-MM-DD") from None


def read_quarantine(path, today: date | None = None, security=DEFAULT_SECURITY_PROJECTS) -> Quarantine:
    """The whole file: active entries, expired ones, and refused ones (with why). A missing file is
    an empty one; a malformed one raises QuarantineError."""
    import yaml

    today = today or date.today()
    out = Quarantine()
    path = Path(path)
    if not path.exists():
        return out
    try:
        from ..weaken import strict_load    # SEC11-1: a key written twice is refused, never the last copy
        raw = strict_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise QuarantineError(f"{QUARANTINE_FILE}: unreadable ({type(exc).__name__})") from None
    if not isinstance(raw, dict) or set(raw) - {"version", "quarantined"}:
        raise QuarantineError(f"{QUARANTINE_FILE}: top level holds version and quarantined only")
    if raw.get("version", 1) != 1:
        raise QuarantineError(f"{QUARANTINE_FILE}: version must be 1")
    items = raw.get("quarantined") or []
    if not isinstance(items, list):
        raise QuarantineError(f"{QUARANTINE_FILE}: quarantined is a list")
    for i, e in enumerate(items):
        w = f"{QUARANTINE_FILE} quarantined[{i}]"
        if not isinstance(e, dict) or set(e) - QUARANTINE_KEYS or not {"test", "project", "owner", "reason", "added", "expires"} <= set(e):
            raise QuarantineError(f"{w}: needs test, project, owner, reason, added and expires (issue optional)")
        key = test_key(e["test"])
        if "." not in key:
            raise QuarantineError(f"{w}: test is the class and method, e.g. OrderTests.Creates_an_order")
        project = str(e["project"] or "")
        if not _PROJECT.match(project):
            raise QuarantineError(f"{w}: project is the test project's name")
        owner = e["owner"]
        if not (isinstance(owner, str) and _LOGIN.match(owner)):
            raise QuarantineError(f"{w}: owner is the login of a person (never a bot)")
        if not str(e["reason"] or "").strip():
            raise QuarantineError(f"{w}: a quarantine needs a reason")
        added, expires = _date(e["added"], w + ".added"), _date(e["expires"], w + ".expires")
        issue = e.get("issue")
        if issue is not None and (isinstance(issue, bool) or not isinstance(issue, int) or issue <= 0):
            raise QuarantineError(f"{w}: issue is an issue number")
        entry = Entry(key, project, owner, str(e["reason"]).strip(), added, expires, issue)
        if is_security_project(project, security):
            out.refused.append((key, f"{project} is a security test project: its tests are never quarantined"))
        elif expires < added or expires > added + timedelta(days=QUARANTINE_MAX_DAYS):
            out.refused.append((key, f"expires must be within {QUARANTINE_MAX_DAYS} days of added"))
        elif expires < today:
            out.expired.append(entry)
        elif key in out.active:
            raise QuarantineError(f"{w}: {key} is listed twice")
        else:
            out.active[key] = entry
    return out


def load_quarantine(path, today) -> dict:
    """test name -> entry (owner, reason, expires) of the active quarantine; expired entries left out."""
    return read_quarantine(path, today).active


def is_quarantined(quarantine: dict, test_name: str) -> bool:
    return bool(quarantine) and test_key(test_name) in quarantine


def quarantine_for(repo_root: Path | None, today: date | None = None) -> dict:
    """The active quarantine of a repo's default-branch checkout, or {} when the file is missing or
    malformed (a reader that only consults the quarantine never applies a broken one)."""
    if repo_root is None:
        return {}
    try:
        return read_quarantine(Path(repo_root) / ".harness" / QUARANTINE_FILE, today, security_patterns(repo_root)).active
    except QuarantineError:
        return {}


# ------------------------------------------------------------------ test results and the history


def read_trx(paths) -> dict:
    """{key: {"outcome": pass|fail, "project": name}} from TRX files. A test that failed in any
    file counts as failed; skipped and not-run results are left out. Raises ValueError on a file
    that cannot be parsed."""
    out: dict = {}
    for p in paths:
        try:
            root = ET.parse(p).getroot()
        except (ET.ParseError, OSError) as exc:
            raise ValueError(f"{Path(p).name}: {type(exc).__name__}") from None
        storage = {}
        for u in root.iterfind(".//t:TestDefinitions/t:UnitTest", _TRX_NS):
            s = str(u.get("storage") or "").replace("\\", "/")
            storage[u.get("id")] = Path(s).stem if s else Path(p).stem
        for r in root.iterfind(".//t:Results/t:UnitTestResult", _TRX_NS):
            outcome = r.get("outcome", "")
            if outcome == "Passed":
                o = PASS
            elif outcome in ("Failed", "Error", "Timeout", "Aborted"):
                o = FAIL
            else:
                continue
            key = test_key(r.get("testName", ""))
            if not key:
                continue
            project = _TEST_PART.sub("", storage.get(r.get("testId"), Path(p).stem))[:200]
            prev = out.get(key)
            out[key] = {"outcome": FAIL if o == FAIL or (prev and prev["outcome"] == FAIL) else PASS,
                        "project": (prev or {}).get("project") or project}
    return out


def load_history(path) -> list:
    """The records of a history file; [] when it is missing or cannot be read (a lost history only
    delays detection, it never hides a failure)."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return []
    if not isinstance(data, dict) or not isinstance(data.get("records"), list):
        return []
    return [r for r in data["records"] if isinstance(r, dict) and isinstance(r.get("tests"), dict)]


def append_history(records: list, record: dict, now: datetime | None = None) -> list:
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=HISTORY_KEEP_DAYS)

    def ts(r):
        try:
            return datetime.fromisoformat(str(r.get("timestamp", "")).replace("Z", "+00:00"))
        except ValueError:
            return now
    kept = [r for r in records if r.get("run_id") != record.get("run_id") or not record.get("run_id")]
    kept = [r for r in kept + [record] if ts(r) >= cutoff]
    return kept[-HISTORY_MAX_RECORDS:]


def save_history(path, records: list) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps({"version": 1, "records": records}, indent=1, sort_keys=True), encoding="utf-8")


@dataclass
class Flaky:
    key: str
    project: str
    why: str                                   # same_commit | flips
    commits: list = field(default_factory=list)
    runs: list = field(default_factory=list)


def find_flaky(records: list, default_branch: str = "main") -> list:
    """The flaky tests in a history (sorted by key)."""
    by_test: dict = {}
    for r in records:
        for key, t in (r.get("tests") or {}).items():
            if not isinstance(t, dict) or t.get("outcome") not in (PASS, FAIL):
                continue
            by_test.setdefault(key, []).append((r, t))
    found: list = []
    for key, rows in sorted(by_test.items()):
        project = next((t.get("project") for _r, t in rows if t.get("project")), "")
        per_commit: dict = {}
        for r, t in rows:
            per_commit.setdefault(str(r.get("commit") or ""), set()).add(t["outcome"])
        mixed = sorted(c for c, o in per_commit.items() if c and o == {PASS, FAIL})
        if mixed:
            runs = [str(r.get("run_id") or "") for r, _t in rows if str(r.get("commit") or "") in mixed]
            found.append(Flaky(key, project, "same_commit", mixed, runs))
            continue
        main = [(r, t) for r, t in rows if str(r.get("branch") or "") == default_branch][-FLIP_WINDOW:]
        flips = sum(1 for a, b in zip(main, main[1:]) if a[1]["outcome"] != b[1]["outcome"])
        if flips >= FLIP_MIN:
            found.append(Flaky(key, project, "flips", sorted({str(r.get("commit") or "") for r, _t in main}),
                               [str(r.get("run_id") or "") for r, _t in main]))
    return found


# ------------------------------------------------------------------ the detector


def history_path(ctx) -> Path | None:
    env = os.environ.get("HARNESS_FLAKY_HISTORY", "")
    if env:
        return Path(env)
    if ctx.results_dir and Path(ctx.results_dir).is_dir():
        hits = sorted(Path(ctx.results_dir).rglob(HISTORY_FILE))
        if hits:
            return hits[0]
    return None


def _proposal(f: Flaky, today: date) -> dict:
    return {"test": f.key, "project": f.project, "owner": "", "reason": "",
            "added": today.isoformat(), "expires": (today + timedelta(days=QUARANTINE_MAX_DAYS)).isoformat()}


def signal_for(repo: str, f: Flaky, today: date, security=DEFAULT_SECURITY_PROJECTS):
    from .model import Category, Evidence, Signal, SignalKind
    sec = is_security_project(f.project, security)
    why = ("passed and failed on the same commit" if f.why == "same_commit"
           else f"changed outcome at least {FLIP_MIN} times in the last {FLIP_WINDOW} runs of the default branch")
    title = f"Flaky test: {_TEST_PART.sub('', f.key)[:150] or 'unnamed'}"
    if sec:
        summary = (f"A test in a security test project {why}. Security tests are never quarantined: "
                   "a person fixes the test or the code it checks.")
    else:
        summary = (f"A test {why}. A person either fixes it or quarantines it in .harness/{QUARANTINE_FILE} "
                   f"with an owner and an expiry at most {QUARANTINE_MAX_DAYS} days ahead; the gate keeps "
                   "running it, and quarantined failures do not start dependency fixes.")
    ev = [Evidence(code=f"{CHECK_ID}:{f.why}", message=f"commit {c[:12]}") for c in f.commits[:10]]
    return Signal(kind=SignalKind.FLAKY.value, category=Category.REPO_CONFIG.value, repo=repo,
                  identity=identity(f.key, f.project), title=title, summary=summary, evidence=ev,
                  affected=[f"{f.project}: {f.key}" if f.project else f.key], issue_only=True,
                  allowed_paths=[] if sec else [f".harness/{QUARANTINE_FILE}"],
                  data={"test": f.key, "project": f.project, "why": f.why, "commits": f.commits[:20],
                        "runs": [r for r in f.runs if r][:20], "security_project": sec,
                        "quarantine_allowed": not sec, "proposal": None if sec else _proposal(f, today)})


def detect(ctx) -> list:
    """Signals of kind flaky (issue only: a quarantine proposal, never an agent change)."""
    from .detect import NoInput
    path = history_path(ctx)
    if path is None or not path.is_file():
        raise NoInput("no flaky-test history (HARNESS_FLAKY_HISTORY: the pr-gate push runs' cache)")
    today = ctx.now.date() if ctx.now else date.today()
    security = security_patterns(ctx.repo_root)
    quarantine = quarantine_for(ctx.repo_root, today)
    branch = (ctx.event or {}).get("repository", {}).get("default_branch") or os.environ.get("HARNESS_DEFAULT_BRANCH", "main")
    return [signal_for(ctx.repo, f, today, security) for f in find_flaky(load_history(path), branch)
            if f.key not in quarantine]


# ------------------------------------------------------------------ the check


def add_args(command: str, parser) -> None:
    parser.add_argument("--results", default=os.environ.get("HARNESS_RESULTS_DIR", "harness-out/results"))
    parser.add_argument("--findings", default=os.environ.get("HARNESS_FINDINGS_DIR", ""))
    parser.add_argument("--quarantine", default="", help=f"default: .harness/{QUARANTINE_FILE} in the repo")
    parser.add_argument("--branch", default="", help="this run's branch (default GITHUB_REF_NAME)")
    parser.add_argument("--default-branch", default="", help="default: HARNESS_DEFAULT_BRANCH or main")


def _today() -> date:
    """The calendar day the check judges quarantine expiry by (tests freeze it here)."""
    return date.today()


def main(a) -> int:
    """`python -m harnesslib flaky`: writes the HX-FLAKY result."""
    from .. import paths, result

    results = Path(getattr(a, "results", "") or os.environ.get("HARNESS_RESULTS_DIR", "harness-out/results"))
    findings_dir = Path(getattr(a, "findings", "") or os.environ.get("HARNESS_FINDINGS_DIR", "") or results.parent / "findings")
    results.mkdir(parents=True, exist_ok=True)
    result.start(results, CHECK_ID)
    repo_root = paths.repo()
    today = _today()
    qpath = Path(getattr(a, "quarantine", "") or repo_root / ".harness" / QUARANTINE_FILE)
    try:
        q = read_quarantine(qpath, today, security_patterns(repo_root))
    except QuarantineError as exc:
        result.finish(results, CHECK_ID, "ERROR", "quarantine_invalid", detail=str(exc)[:300])
        return 0
    files = sorted({f for g in (a.trx_glob or []) for f in glob.glob(g, recursive=True)})
    try:
        current = read_trx(files)
    except ValueError as exc:
        result.finish(results, CHECK_ID, "ERROR", "trx_unreadable", detail=str(exc)[:300])
        return 0
    records = load_history(a.history) if a.history else []
    if current:
        records = append_history(records, {
            "run_id": os.environ.get("GITHUB_RUN_ID", ""), "commit": os.environ.get("GITHUB_SHA", ""),
            "branch": getattr(a, "branch", "") or os.environ.get("GITHUB_REF_NAME", ""),
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "tests": current})
        if a.history:
            save_history(a.history, records)
    watched = {k for r in records for k in r.get("tests", {})}
    if not watched:
        result.not_configured(results, CHECK_ID, detail="no test results to compare (no TRX files, no history)")
        return 0
    branch = getattr(a, "default_branch", "") or os.environ.get("HARNESS_DEFAULT_BRANCH", "main")
    new = [f for f in find_flaky(records, branch) if f.key not in q.active]
    out: list = []
    for f in new:
        out.append({"file": None, "line": None, "test": f.key,
                    "message": f"flaky test ({'same commit' if f.why == 'same_commit' else 'flips on ' + branch}): {f.key}"})
    for e in q.expired:
        out.append({"file": f".harness/{QUARANTINE_FILE}", "line": None, "test": e.test,
                    "message": f"quarantine expired on {e.expires.isoformat()} (owner {e.owner}): fix the test or renew the entry"})
    for key, why in q.refused:
        out.append({"file": f".harness/{QUARANTINE_FILE}", "line": None, "test": key, "message": f"quarantine refused: {why}"})
    result.write_findings(findings_dir, CHECK_ID, out)
    if new:
        reason = "flaky_tests"
    elif q.refused:
        reason = "quarantine_refused"
    elif q.expired:
        reason = "quarantine_expired"
    else:
        result.finish(results, CHECK_ID, "PASS", "ok", len(watched), len(watched),
                      detail=f"{len(watched)} tests watched, {len(q.active)} quarantined")
        return 0
    result.finish(results, CHECK_ID, "FAIL", reason, len(watched) - len(new), len(watched), new_findings=len(out),
                  detail=f"{len(new)} flaky, {len(q.expired)} quarantine expired, {len(q.refused)} refused")
    return 0
