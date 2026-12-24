"""3.3.0 nightly collectors (harnesslib/collect.py) and their jobs in repo-nightly.yml: row shapes
from recorded API fixtures, the untrusted pull request run archive, the sender's RecordType and
column allow-list, no alert rule able to fire on a collector row, batching, and least privilege
per job."""
import io
import json
import re
import urllib.error
import zipfile
from datetime import datetime, timezone
from email.message import Message
from pathlib import Path

import pytest
import yaml

from harnesslib import collect as C

ROOT = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 12, 15, 1, 0, tzinfo=timezone.utc)
REPO = "o/app"


# ----------------------------------------------------------------------------------- fixtures

def _pr(num, title, branch, created, state="open", merged=None, closed=None, sha=None, author="dependabot[bot]"):
    return {"number": num, "title": title, "state": state, "user": {"login": author}, "created_at": created,
            "updated_at": closed or created, "merged_at": merged, "closed_at": closed,
            "head": {"ref": branch, "sha": sha or f"{num:040x}"}, "html_url": f"https://github.com/{REPO}/pull/{num}"}


def _run(rid, path, event, conclusion="success", attempt=1, prs=(), started="2026-12-14T10:00:00Z",
         updated="2026-12-14T10:07:30Z", status="completed", sha="a" * 40):
    return {"id": rid, "name": Path(path).stem, "path": path, "event": event, "status": status, "conclusion": conclusion,
            "run_attempt": attempt, "run_started_at": started, "created_at": started, "updated_at": updated,
            "head_branch": "dependabot/nuget/x" if prs else "main", "head_sha": sha,
            "pull_requests": [{"number": n} for n in prs], "html_url": f"https://github.com/{REPO}/actions/runs/{rid}"}


def _job(name, start, end, conclusion="success"):
    return {"name": name, "started_at": start, "completed_at": end, "conclusion": conclusion}


def _zip(members: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members.items():
            z.writestr(name, data if isinstance(data, (bytes, str)) else json.dumps(data))
    return buf.getvalue()


def _verdict(overall="PASS", rows=None, **extra):
    return {"workflow": "pr-gate", "overall": overall, "harness_version": "3.3.0", **extra,
            "rows": rows if rows is not None else [
                {"check_id": "PR-04", "outcome": "PASS", "reason": ""},
                {"check_id": "PR-02", "outcome": "WARN", "reason": "warn_mode"},
                {"check_id": "PR-01", "outcome": "BLOCK", "reason": "new_findings"}]}


class FakeApi:
    """Answers by path prefix, as recorded from the GitHub API (trimmed)."""

    def __init__(self, routes: dict, graphql=None, downloads=None):
        self.routes, self.gql, self.downloads, self.calls = routes, graphql, downloads or {}, []

    def get_page(self, path):
        self.calls.append(path)
        for prefix, body in self.routes.items():
            if path.startswith(prefix):
                return (200, body, None) if body is not None else (500, None, None)
        return 404, None, None

    def graphql(self, q, v):
        return (200, self.gql) if self.gql else (502, None)

    def download(self, path, limit):
        self.calls.append(path)
        return self.downloads.get(path)


# ----------------------------------------------------------------------------------- security_pr

def _pr_api():
    sec = _pr(51, "Bump the app-nuget-security group across 1 directory with 2 updates",
              "dependabot/nuget/app-nuget-security-1a2b3c4d", "2026-12-10T08:00:00Z", sha="b" * 40)
    single = _pr(52, "Bump Newtonsoft.Json from 12.0.1 to 13.0.1 in /src", "dependabot/nuget/src/Newtonsoft.Json-13.0.1",
                 "2026-12-14T08:00:00Z", sha="c" * 40)
    person = _pr(53, "Feature", "feature/x", "2026-12-14T08:00:00Z", author="someone")
    merged = _pr(40, "Bump the app-nuget-minor-patch group with 3 updates", "dependabot/nuget/app-nuget-minor-patch-0a1b2c3d",
                 "2026-12-12T08:00:00Z", state="closed", merged="2026-12-14T09:00:00Z", closed="2026-12-14T09:00:00Z")
    old = _pr(30, "Bump X from 1 to 2", "dependabot/nuget/X-2", "2026-11-01T08:00:00Z", state="closed",
              merged="2026-11-02T08:00:00Z", closed="2026-11-02T08:00:00Z")
    gate = _run(900, ".github/workflows/pr-gate.yml", "pull_request", prs=(51,), sha="b" * 40)
    return FakeApi({
        f"/repos/{REPO}/pulls?state=open": [sec, single, person],
        f"/repos/{REPO}/pulls?state=closed": [merged, old],
        f"/repos/{REPO}/actions/runs?head_sha={'b' * 40}": {"workflow_runs": [gate, _run(901, ".github/workflows/codeql.yml", "pull_request")]},
        f"/repos/{REPO}/actions/runs?head_sha={'c' * 40}": {"workflow_runs": []},
        f"/repos/{REPO}/actions/runs/900/attempts/1/jobs": {"jobs": [
            _job("harness / Secrets", "2026-12-14T10:00:00Z", "2026-12-14T10:01:00Z"),
            _job("Final verdict", "2026-12-14T10:06:00Z", "2026-12-14T10:06:10Z", "failure")]},
    }, graphql={"data": {"repository": {"pullRequests": {"nodes": [
        {"number": 51, "reviewDecision": "REVIEW_REQUIRED"}, {"number": 52, "reviewDecision": None}]}}}})


def test_security_pr_rows_shape(monkeypatch):
    monkeypatch.setenv("GITHUB_RUN_ID", "777")
    rows = {r["pr_number"]: r for r in C.security_pr_rows(_pr_api(), REPO, NOW)}
    assert set(rows) == {51, 52, 40}                    # not a person's pull request, not one closed weeks ago
    s = rows[51]
    assert s["RecordType"] == "security_pr" and s["run_id"] == "777" and s["repo"] == REPO
    assert s["update_group"] == "app-nuget-security" and s["pr_status"] == "open"
    assert s["conclusion"] == "FAIL"                     # the verdict job, not the run
    assert s["pr_state"] == "REVIEW_REQUIRED" and s["age_days"] == 4 and s["opened_at"] == "2026-12-10T08:00:00Z"
    assert rows[52]["package"] == "Newtonsoft.Json" and rows[52]["update_group"] is None
    assert rows[52]["conclusion"] == "NONE" and rows[52]["pr_state"] == "NONE"
    m = rows[40]
    assert m["pr_status"] == "merged" and m["merged_at"] == "2026-12-14T09:00:00Z" and m["age_days"] == 2
    assert m["conclusion"] is None and m["pr_state"] is None


def test_security_pr_failed_read_is_error(tmp_path):
    api = FakeApi({f"/repos/{REPO}/pulls?state=open": None})
    out = tmp_path / "prs.jsonl"
    code = C._collect("security_pr", lambda: (C.security_pr_rows(api, REPO, NOW), []), REPO, out)
    rows = [json.loads(x) for x in out.read_text().splitlines()]
    assert code == 2 and rows == [rows[0]] and rows[0]["RecordType"] == "inbox_snapshot"
    assert rows[0]["outcome"] == "ERROR" and rows[0]["row_count"] == 0 and "HTTP 500" in rows[0]["reason"]


# ----------------------------------------------------------------------------------- runs

def _runs_api(archive=None):
    gate = _run(1001, ".github/workflows/pr-gate.yml", "pull_request", prs=(51,))
    push = _run(1002, ".github/workflows/pr-gate.yml", "push", conclusion="failure")
    other = _run(1003, ".github/workflows/codeql.yml", "schedule")
    jobs = {"jobs": [_job("a", "2026-12-14T10:00:00Z", "2026-12-14T10:01:01Z"),     # 2 minutes
                     _job("b", "2026-12-14T10:00:00Z", "2026-12-14T10:00:20Z"),     # 1 minute
                     _job("c", "2026-12-14T10:00:00Z", "2026-12-14T10:00:00Z", "skipped"),
                     _job("Final verdict", "2026-12-14T10:07:00Z", "2026-12-14T10:07:00Z")]}     # 0 minutes
    return FakeApi({
        f"/repos/{REPO}/actions/runs?status=completed": {"workflow_runs": [other, gate, push]},
        f"/repos/{REPO}/actions/runs/1001/attempts/1/jobs": jobs,
        f"/repos/{REPO}/actions/runs/1002/attempts/1/jobs": jobs,
        f"/repos/{REPO}/actions/runs/1003/attempts/1/jobs": jobs,
        f"/repos/{REPO}/actions/artifacts?": {"artifacts": [{"id": 5, "name": "harness-run-pr-gate-1001", "size_in_bytes": 1000,
                                                          "workflow_run": {"id": 1001}, "created_at": "2026-12-14T10:07:00Z"}]},
    }, downloads={f"/repos/{REPO}/actions/artifacts/5/zip": archive if archive is not None else _zip({C.ARCHIVE_MEMBER: _verdict()})})


def test_run_rows_shape():
    rows, notes = C.run_rows(_runs_api(), REPO, NOW)
    by = {}
    for r in rows:
        by.setdefault(r["RecordType"], []).append(r)
    assert notes == [] and len(by["workflow_run"]) == 3
    w = next(r for r in by["workflow_run"] if r["run_id"] == "1001")
    assert w == {**w, "workflow": "pr-gate", "workflow_file": ".github/workflows/pr-gate.yml", "event": "pull_request",
                 "conclusion": "success", "attempt": 1, "duration_s": 450, "billable_minutes": 3,
                 "started_at": "2026-12-14T10:00:00Z", "pr_number": 51, "commit": "a" * 40}
    runs = {r["run_id"]: r for r in by["pr_run"]}
    assert set(runs) == {"1001", "1002"}                 # codeql is not a gate run
    assert runs["1001"]["overall"] == "PASS" and runs["1001"]["mode"] == "full" and runs["1001"]["warnings"] == 1
    assert runs["1001"]["harness_version"] == "3.3.0" and runs["1001"]["pr_number"] == 51
    assert runs["1002"]["overall"] == "MISSING" and runs["1002"]["mode"] == "full"   # no archive: never a pass
    checks = [r for r in by["pr_check"] if r["run_id"] == "1001"]
    assert [(c["check_id"], c["outcome"], c["mode"]) for c in checks] == [
        ("PR-04", "PASS", "full"), ("PR-02", "WARN", "full"), ("PR-01", "BLOCK", "full")]
    assert all(c["pr_number"] == 51 and c["event"] == "pull_request" for c in checks)


def test_collector_skips_its_own_run(monkeypatch):
    monkeypatch.setenv("GITHUB_RUN_ID", "1003")
    rows, _ = C.run_rows(_runs_api(), REPO, NOW)
    assert "1003" not in {r["run_id"] for r in rows}


@pytest.mark.parametrize("verdict, mode", [
    (_verdict("DRAFT", [{"check_id": "PR-04", "outcome": "PASS"}, {"check_id": "PR-01", "outcome": "NOT_RUN", "reason": "draft"}]), "draft"),
    # A draft whose quick checks block has overall FAIL: still a draft run.
    (_verdict("FAIL", [{"check_id": "PR-04", "outcome": "BLOCK"}, {"check_id": "PR-01", "outcome": "NOT_RUN", "reason": "draft"}]), "draft"),
    (_verdict("FAIL", [{"check_id": "PR-04", "outcome": "BLOCK"}, {"check_id": "PR-01", "outcome": "PASS"}]), "full"),
])
def test_mode_draft_or_full(verdict, mode):
    assert C.parse_archive(_zip({C.ARCHIVE_MEMBER: verdict}))["mode"] == mode


# ----------------------------------------------------------------------------------- untrusted archive

def test_archive_is_read_by_exact_name_only():
    v = _verdict()
    assert C.parse_archive(_zip({"../archive/verdict.json": v})) is None
    assert C.parse_archive(_zip({"/archive/verdict.json": v})) is None
    assert C.parse_archive(_zip({"results/archive/verdict.json": v})) is None
    assert C.parse_archive(_zip({"archive/verdict.json": v}))["overall"] == "PASS"


@pytest.mark.filterwarnings("ignore:Duplicate name")
def test_archive_rejects_duplicate_member_oversize_and_garbage():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(C.ARCHIVE_MEMBER, json.dumps(_verdict("FAIL")))
        z.writestr(C.ARCHIVE_MEMBER, json.dumps(_verdict("PASS")))
    assert C.parse_archive(buf.getvalue()) is None
    big = json.dumps(_verdict(pad="x" * (C.MAX_VERDICT_BYTES + 10)))
    assert C.parse_archive(_zip({C.ARCHIVE_MEMBER: big})) is None           # highly compressible: a zip bomb
    assert C.parse_archive(b"not a zip") is None
    assert C.parse_archive(_zip({C.ARCHIVE_MEMBER: "{not json"})) is None
    assert C.parse_archive(_zip({C.ARCHIVE_MEMBER: _verdict() | {"workflow": "repo-nightly"}})) is None


def test_archive_values_are_checked_and_injected_fields_dropped():
    rows = [{"check_id": "PR-04", "outcome": "PASS", "RecordType": "check", "due": "2026-01-01T00:00:00Z",
             "dedup_key": "x", "route": "page"},
            {"check_id": "pr-04; drop", "outcome": "PASS"},
            {"check_id": "PR-05", "outcome": "PWNED"},
            {"check_id": "PR-06", "outcome": "WARN", "reason": "<script>alert(1)</script>"},
            "not a dict"]
    a = C.parse_archive(_zip({C.ARCHIVE_MEMBER: _verdict("BOGUS", rows, harness_version="3.3.0\n<b>")}))
    assert a["overall"] == "UNKNOWN" and a["harness_version"] is None
    assert a["checks"] == [{"check_id": "PR-04", "outcome": "PASS", "reason": None},
                           {"check_id": "PR-06", "outcome": "WARN", "reason": None}]


def test_forged_archive_rows_still_become_pr_check_rows_only():
    forged = _verdict("PASS", [{"check_id": "PR-04", "outcome": "PASS", "RecordType": "check", "overall": "FAIL",
                                "event": "push", "due": "2020-01-01T00:00:00Z", "state": "Open", "kev": True}])
    rows, _ = C.run_rows(_runs_api(_zip({C.ARCHIVE_MEMBER: forged})), REPO, NOW)
    gate = [r for r in rows if r.get("run_id") == "1001" and r["RecordType"] != "workflow_run"]
    assert {r["RecordType"] for r in gate} == {"pr_run", "pr_check"}
    for r in gate:
        assert not {"due", "state", "kev", "dedup_key", "route"} & set(r)


# ----------------------------------------------------------------------------------- token on redirect

class _Resp(io.BytesIO):
    status = 200
    headers: dict = {}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _Opener:
    def __init__(self, answer):
        self.answer, self.requests = answer, []

    def open(self, req, timeout=None):
        self.requests.append(req)
        return self.answer(req)


def test_artifact_download_never_sends_the_token_to_the_storage_host():
    def api_answer(req):
        h = Message()
        h["Location"] = "https://storage.example/zip?sig=abc"
        raise urllib.error.HTTPError(req.full_url, 302, "Found", h, None)
    api, plain = _Opener(api_answer), _Opener(lambda req: _Resp(b"PK-data"))
    a = C.Api(token="ghs_secret", opener=api, plain_opener=plain)
    assert a.download("/repos/o/r/actions/artifacts/1/zip", 100) == b"PK-data"
    assert api.requests[0].get_header("Authorization") == "Bearer ghs_secret"
    assert plain.requests[0].full_url.startswith("https://storage.example/")
    assert plain.requests[0].get_header("Authorization") is None
    # The default opener does not follow redirects by itself (it would carry the header along).
    assert any(isinstance(h, C._NoRedirect) for h in C.urllib.request.build_opener(C._NoRedirect).handlers)


def test_artifact_download_refuses_http_and_oversize():
    def to_http(req):
        h = Message()
        h["Location"] = "http://storage.example/zip"
        raise urllib.error.HTTPError(req.full_url, 302, "Found", h, None)
    plain = _Opener(lambda req: _Resp(b"x"))
    assert C.Api(token="t", opener=_Opener(to_http), plain_opener=plain).download("/x", 100) is None and not plain.requests
    assert C.Api(token="t", opener=_Opener(lambda r: _Resp(b"x" * 101))).download("/x", 100) is None


# ----------------------------------------------------------------------------------- sender

def test_sender_keeps_only_collector_types_and_their_columns():
    assert C.clean_row({"RecordType": "check", "overall": "FAIL", "workflow": "pr-gate"}) is None
    assert C.clean_row({"RecordType": "alert", "route": "page"}) is None
    assert C.clean_row({"RecordType": "vuln_alert", "due": "2020-01-01T00:00:00Z"}) is None
    r = C.clean_row({"RecordType": "pr_check", "check_id": "PR-01", "outcome": "BLOCK", "due": "2020-01-01T00:00:00Z",
                     "dedup_key": "k", "state": "Open", "route": "page", "page": True, "kev": True,
                     "TimeGenerated": "2020-01-01T00:00:00Z", "pr_number": "12", "attempt": True,
                     "started_at": "not a time", "reason": "x" * 1000})
    assert r == {"RecordType": "pr_check", "check_id": "PR-01", "outcome": "BLOCK", "reason": "x" * 300}


def test_no_collector_column_can_satisfy_an_alert_rule():
    for rt, cols in C.SEND_COLUMNS.items():
        assert not {"due", "dedup_key", "route", "state", "page", "kev", "RecordType", "TimeGenerated"} & set(cols), rt


# 3.4.0 (G2): the harness-row rules live in github/alerts.bicep, keyed by suffix. W-4 there reads AzureActivity
# (a multi-line query), not harness rows, so it has no single-line query and is left out.
RULES_FILE = ROOT / "harness" / "azure" / "github" / "alerts.bicep"


def _blocks():
    text = RULES_FILE.read_text()
    return {m.group(1): m.group(2) for m in re.finditer(r"suffix: '([\w-]+)'(.*?)\n  }", text, re.S)}


def _rules():
    text = RULES_FILE.read_text()
    base = re.search(r"var overdueBase = '(.*?)'\n", text).group(1)
    out = {}
    for name, block in _blocks().items():
        m = re.search(r"\n    query: '(.*?)'\n", block)
        if m:
            out[name] = m.group(1).replace("${overdueBase}", base)
    return out


# 3.3.0 (fix M15): the one rule a collector row fires. It fires on a pr-gate push run's workflow_run
# row and is kept quiet only by check rows, which no collector sends.
FIRED_BY_COLLECTOR = "main-verdict-missing"
# 3.3.1 (AZ-2): the collector health rule reads the collectors' own markers (inbox_snapshot) and no
# other collector row; it notifies, never pages, and a marker keeps only that rule quiet.
COLLECTOR_HEALTH = "collector-missed"


def test_no_alert_rule_can_fire_on_collector_rows():
    """Each rule either keeps one RecordType that no collector sends, or needs a due date, which no
    collector row carries (SEND_COLUMNS). main-verdict-failed in particular reads check rows."""
    rules = _rules()
    # 4.0.0 (Z1): six self-improvement rules, on the self-improvement rows only
    assert len(rules) == 16 and "main-verdict-failed" in rules and "w4-monitoring-changed" not in rules
    health = rules[COLLECTOR_HEALTH]
    assert set(re.findall(r'RecordType == "(\w+)"', health)) & set(C.COLLECTOR_TYPES) == {"inbox_snapshot"}
    # 3.4.0 (G12): no page flag; item "missed run" is not a wake-up item, so it goes to notify
    assert "page:" not in _blocks()[COLLECTOR_HEALTH] and "item: 'missed run'" in _blocks()[COLLECTOR_HEALTH]
    for name, q in rules.items():
        if name in (FIRED_BY_COLLECTOR, COLLECTOR_HEALTH):
            continue
        types = set(re.findall(r'RecordType == "(\w+)"', q))
        if types:
            assert not types & set(C.COLLECTOR_TYPES), name
            assert not re.search(r"RecordType (in|!=|!in)", q), name
        else:
            assert "isnotnull(due)" in q and "isnotempty(dedup_key)" in q, name
    v = rules["main-verdict-failed"]
    assert re.findall(r'RecordType == "(\w+)"', v) == ["check"]
    for rt in ("pr_run", "pr_check", "workflow_run", "security_pr", "inbox_snapshot"):
        assert f'"{rt}"' not in v


def test_batches_stay_under_the_ingestion_limit():
    row = C.clean_row({"RecordType": "pr_check", "repo": "o" * 39 + "/" + "r" * 100, "check_id": "PR-01-MED",
                       "outcome": "NOT_CONFIGURED", "reason": "r" * 60, "run_url": "https://github.com/" + "x" * 200,
                       "commit": "a" * 40, "workflow": "pr-gate", "run_id": "9" * 12, "started_at": "2026-12-14T10:00:00Z",
                       "event": "pull_request", "mode": "draft", "pr_number": 99999, "attempt": 3, "harness_version": "3.3.0"})
    rows = [row] * (C.MAX_RUNS * C.MAX_CHECKS_PER_RUN // 10)
    parts = C.batches(rows)
    assert len(parts) > 1 and sum(map(len, parts)) == len(rows)
    for p in parts:
        assert len(json.dumps([{"TimeGenerated": "2026-12-15T01:00:00Z", **r} for r in p])) < 1_000_000


def _env(**kw):
    return {"AZURE_MONITOR_DCR_ENDPOINT": "https://dce.example", "AZURE_MONITOR_DCR_ID": "dcr-1",
            "AZURE_MONITOR_TOKEN": "tok", "HARNESS_AZURE_SCHEMA": "3", "GITHUB_EVENT_NAME": "schedule", **kw}


def test_send_posts_every_batch_and_fails_on_a_failed_one(monkeypatch):
    monkeypatch.setattr(C, "MAX_BATCH_BYTES", 400)
    rows = [C.clean_row(C.marker("security_pr", REPO, "PASS", i)) for i in range(6)]
    posted = []
    code, msg = C.send(rows, _env(), poster=lambda url, body, h: posted.append(body) or 204)
    assert code == 0 and sum(map(len, posted)) == 6 and len(posted) > 1
    assert all(r["RecordType"] == "inbox_snapshot" and "TimeGenerated" in r for b in posted for r in b)
    code, msg = C.send(rows, _env(), poster=lambda url, body, h: 500)
    assert code == 2 and "failed" in msg


def test_send_needs_schema_3_and_azure(monkeypatch):
    rows = [C.clean_row(C.marker("security_pr", REPO, "PASS", 0))]
    boom = lambda *a: pytest.fail("must not post")  # noqa: E731
    assert C.send(rows, _env(HARNESS_AZURE_SCHEMA=""), poster=boom)[0] == 2    # Azure set up, schema too old: a failure
    assert C.send(rows, _env(HARNESS_AZURE_SCHEMA="2"), poster=boom)[0] == 2
    assert C.send(rows, _env(AZURE_MONITOR_TOKEN=""), poster=boom)[0] == 0


def test_send_marks_a_collector_job_that_left_no_rows(tmp_path, monkeypatch):
    d = tmp_path / "rows" / "harness-collect-collect-prs-1-1"
    d.mkdir(parents=True)
    (d / "prs.jsonl").write_text(json.dumps(C.marker("security_pr", REPO, "PASS", 0)) + "\n"
                                 + json.dumps({"RecordType": "check", "overall": "FAIL"}) + "\nnot json\n")
    seen = {}
    monkeypatch.setattr(C, "send", lambda rows, env: seen.setdefault("rows", rows) and (0, "ok"))
    monkeypatch.setenv("GITHUB_REPOSITORY", REPO)
    assert C.main(["send", "--rows", str(tmp_path / "rows"), "--result", "prs=success", "--result", "runs=failure"]) == 0
    got = {(r["RecordType"], r["source"], r["outcome"]) for r in seen["rows"]}
    assert got == {("inbox_snapshot", "security_pr", "PASS"), ("inbox_snapshot", "workflow_run", "ERROR")}


# ----------------------------------------------------------------------------------- least privilege

WF = yaml.safe_load((ROOT / ".github" / "workflows" / "repo-nightly.yml").read_text())
CALLER = yaml.safe_load((ROOT / "harness" / "templates" / "caller" / "repo-nightly.yml").read_text())
EXPECTED = {
    "collect-prs": {"contents": "read", "actions": "read", "pull-requests": "read", "packages": "read"},
    "collect-runs": {"contents": "read", "actions": "read", "packages": "read"},
    "collect-send": {"contents": "read", "id-token": "write", "packages": "read"},
}


@pytest.mark.parametrize("name", list(EXPECTED))
def test_collector_job_is_least_privilege(name):
    job = WF["jobs"][name]
    assert job["permissions"] == EXPECTED[name]
    # The caller grants at most this; a reusable job asking for more fails the whole workflow.
    granted = CALLER["jobs"]["harness"]["permissions"]
    for scope, level in job["permissions"].items():
        assert granted.get(scope) == "write" or (level == "read" and granted.get(scope) in ("read", "write")), scope
    # No GitHub reader holds the Azure identity, and the sender reads nothing on GitHub.
    if "id-token" in job["permissions"]:
        assert job["environment"] == "harness-main" and set(job["permissions"]) == {"contents", "id-token", "packages"}
    else:
        assert "environment" not in job
    for s in job["steps"]:
        assert "${{" not in s.get("run", ""), (name, s.get("name"))
        assert "secrets." not in json.dumps(s), (name, s.get("name"))
    # Runs no repo code: the only checkout is the harness repo's own harness/ folder, without an image.
    checkouts = [s for s in job["steps"] if str(s.get("uses", "")).startswith("actions/checkout@")]
    assert len(checkouts) == 1 and checkouts[0]["if"] == "env.HARNESS_IMAGE == ''"
    assert checkouts[0]["with"] == {"persist-credentials": False, "sparse-checkout": "harness"}
    runs = " ".join(s.get("run", "") for s in job["steps"])
    assert "dotnet" not in runs and "app-env" not in runs and "setup-job.sh\" --no-app" in runs
    assert re.search(r"python -m harnesslib\.collect (prs|runs|send)", runs)
    for s in job["steps"]:
        if "uses" in s:
            assert re.search(r"@[0-9a-f]{40}", s["uses"]), s["uses"]


def test_collectors_are_independent_of_the_estate_job_and_the_sender_waits():
    assert "needs" not in WF["jobs"]["collect-prs"] and "needs" not in WF["jobs"]["collect-runs"]
    send = WF["jobs"]["collect-send"]
    assert send["needs"] == ["collect-prs", "collect-runs"] and send["if"].startswith("${{ always() && vars.HARNESS_AZURE_CLIENT_ID")
    assert WF["permissions"] == {}


def test_pr_run_conclusion_is_the_verdict_job_not_the_archive():
    """A pull request can write its own archive and say PASS. The pr_run row carries the required
    verdict job's conclusion from the Actions API; the dashboard shows PASS only when both agree."""
    api = _runs_api(_zip({C.ARCHIVE_MEMBER: _verdict("PASS", [{"check_id": "PR-04", "outcome": "PASS"}])}))
    api.routes[f"/repos/{REPO}/actions/runs/1001/attempts/1/jobs"] = {"jobs": [
        _job("harness / Secrets", "2026-12-14T10:00:00Z", "2026-12-14T10:01:00Z", "failure"),
        _job("Final verdict", "2026-12-14T10:06:00Z", "2026-12-14T10:06:10Z", "failure")]}
    rows, _ = C.run_rows(api, REPO, NOW)
    run = next(r for r in rows if r["RecordType"] == "pr_run" and r["run_id"] == "1001")
    assert run["overall"] == "PASS" and run["conclusion"] == "failure"
    spec = __import__("importlib.util").util.spec_from_file_location("bd", ROOT / "harness" / "azure" / "dashboards" / "build_dashboard.py")
    bd = __import__("importlib.util").util.module_from_spec(spec)
    spec.loader.exec_module(bd)
    rule = 'overall == "PASS" and (conclusion != "success" or mode != "full"), "ERROR"'
    assert rule in bd.PR_RUNS and bd.PR_RUNS.index(rule) < bd.PR_RUNS.index('overall == "PASS", "PASS"')


def test_missing_verdict_job_never_takes_the_run_conclusion():
    """Fail-open guard: a successful run without the required verdict job (renamed, removed, an old
    caller) is MISSING on the pull request and has no conclusion on pr_run, never the run's success."""
    api = _pr_api()
    api.routes[f"/repos/{REPO}/actions/runs/900/attempts/1/jobs"] = {"jobs": [
        _job("harness / Secrets", "2026-12-14T10:00:00Z", "2026-12-14T10:01:00Z")]}
    gate = next(r for r in api.routes[f"/repos/{REPO}/actions/runs?head_sha={'b' * 40}"]["workflow_runs"] if r["id"] == 900)
    assert gate["conclusion"] == "success"
    rows = {r["pr_number"]: r for r in C.security_pr_rows(api, REPO, NOW)}
    assert rows[51]["conclusion"] == "MISSING"

    api = _runs_api(_zip({C.ARCHIVE_MEMBER: _verdict("PASS", [{"check_id": "PR-04", "outcome": "PASS"}])}))
    api.routes[f"/repos/{REPO}/actions/runs/1001/attempts/1/jobs"] = {"jobs": [
        _job("harness / Secrets", "2026-12-14T10:00:00Z", "2026-12-14T10:01:00Z")]}
    rows, _ = C.run_rows(api, REPO, NOW)
    run = next(r for r in rows if r["RecordType"] == "pr_run" and r["run_id"] == "1001")
    assert run["overall"] == "MISSING" and run["conclusion"] is None and run["mode"] is None


# ----------------------------------------------------------------------------------- gate job names (3.3.0)

def _gate_case(job_names, archive_overall="PASS", archive_rows=None, conclusion="success"):
    rows_in = archive_rows or [{"check_id": "PR-04", "outcome": "PASS"}]
    api = _runs_api(_zip({C.ARCHIVE_MEMBER: _verdict(archive_overall, rows_in)}))
    api.routes[f"/repos/{REPO}/actions/runs/1001/attempts/1/jobs"] = {"jobs": [
        _job(n, "2026-12-14T10:06:00Z", "2026-12-14T10:06:10Z", conclusion) for n in job_names]}
    rows, _ = C.run_rows(api, REPO, NOW)
    run = next(r for r in rows if r["RecordType"] == "pr_run" and r["run_id"] == "1001")
    checks = [r for r in rows if r["RecordType"] == "pr_check" and r["run_id"] == "1001"]
    return run, checks


def _shown(run) -> str:
    """The dashboard's Gate rule (PR_RUNS) for one row, in Python."""
    o, c, m, w = run["overall"], run.get("conclusion"), run.get("mode"), run.get("warnings") or 0
    if o == "PASS" and (c != "success" or m != "full"):
        return "ERROR"
    if o in ("FAIL", "DRAFT") and c == "success":
        return "ERROR"
    return {"PASS": "PASS with warnings" if w else "PASS", "FAIL": "BLOCKED", "DRAFT": "DRAFT",
            "OTHER_BASE": "OTHER BASE"}.get(o, "ERROR")


def test_only_a_successful_final_verdict_with_a_pass_archive_is_pass():
    run, checks = _gate_case(["Final verdict"])
    assert (run["mode"], run["conclusion"], _shown(run)) == ("full", "success", "PASS") and checks
    run, _ = _gate_case(["Final verdict"], conclusion="failure")
    assert _shown(run) == "ERROR"


def test_old_verdict_job_is_missing_shown_as_error():
    """3.3.0 fix G (L2): a caller from before 3.3.0 (outer job "verdict") has no own state any more."""
    run, checks = _gate_case(["verdict"])
    assert run["overall"] == "MISSING" and run["mode"] is None and run["conclusion"] is None
    assert _shown(run) == "ERROR" and checks == []
    assert C._gate_job([{"name": "verdict"}]) == (None, None)


def test_draft_verdict_job_is_never_pass_and_the_api_decides_the_mode():
    run, _ = _gate_case(["Draft verdict"])                                  # archive says full PASS
    assert run["mode"] == "draft" and run["overall"] == "MISSING" and _shown(run) != "PASS"
    draft_rows = [{"check_id": "PR-04", "outcome": "PASS"}, {"check_id": "PR-06", "outcome": "NOT_RUN", "reason": "draft"}]
    run, checks = _gate_case(["Draft verdict"], archive_overall="DRAFT", archive_rows=draft_rows)
    assert (run["mode"], run["overall"], run["conclusion"], _shown(run)) == ("draft", "DRAFT", "draft", "DRAFT")
    assert {c["mode"] for c in checks} == {"draft"}
    run, checks = _gate_case(["Final verdict"], archive_overall="DRAFT", archive_rows=draft_rows)  # archive says draft
    assert run["overall"] == "MISSING" and checks == []


@pytest.mark.parametrize("names", [[], ["Final verdict", "Draft verdict"], ["Final verdict", "Final verdict"],
                                   ["verdict"], ["Verdict"]])
def test_no_single_known_gate_job_is_missing(names):
    run, checks = _gate_case(names)
    assert run["overall"] == "MISSING" and run["mode"] is None and run["conclusion"] is None and checks == []
    assert _shown(run) == "ERROR"


def test_verdict_on_head_from_the_gate_job():
    for names, want in (([("Final verdict", "success")], "PASS"), ([("Final verdict", "failure")], "FAIL"),
                        ([("Draft verdict", "success")], "DRAFT"), ([("verdict", "success")], "MISSING"),
                        ([("harness / Secrets", "success")], "MISSING")):
        api = _pr_api()
        api.routes[f"/repos/{REPO}/actions/runs/900/attempts/1/jobs"] = {"jobs": [
            _job(n, "2026-12-14T10:06:00Z", "2026-12-14T10:06:10Z", c) for n, c in names]}
        rows = {r["pr_number"]: r for r in C.security_pr_rows(api, REPO, NOW)}
        assert rows[51]["conclusion"] == want, names


def test_dashboard_gate_rule_matches_the_python_mirror():
    spec = __import__("importlib.util").util.spec_from_file_location("bd", ROOT / "harness" / "azure" / "dashboards" / "build_dashboard.py")
    bd = __import__("importlib.util").util.module_from_spec(spec)
    spec.loader.exec_module(bd)
    q = bd.PR_RUNS
    order = ['overall == "PASS" and (conclusion != "success" or mode != "full"), "ERROR"',
             'overall in ("FAIL", "DRAFT") and conclusion == "success", "ERROR"', 'overall == "PASS", "PASS"']
    assert [q.index(x) for x in order] == sorted(q.index(x) for x in order)
    assert "OLD_CALLER" not in str(bd.GATE_SERIES) and "OLD_CALLER" not in bd.STATUS_COLOURS
    assert 'Gate !in ("DRAFT", "OTHER BASE")' in q + "".join(p["targets"][0]["azureLogAnalytics"]["query"]
                                                            for p in bd.ACTIVITY_TILES if p["title"] == "Blocked runs %")


def test_the_rule_a_collector_row_fires_can_never_be_kept_quiet_by_one_and_never_pages():
    q = _rules()[FIRED_BY_COLLECTOR]
    fire, _, quiet = q.partition("join kind=leftanti")
    assert re.findall(r'RecordType == "(\w+)"', fire) == ["workflow_run"]
    assert re.findall(r'RecordType == "(\w+)"', quiet) == ["check"]          # no collector type keeps it quiet
    assert 'event == "push"' in fire and 'workflow == "pr-gate"' in fire and "first_seen > ago(${holdHourlyMinutes}m) and first_seen <= ago(${lagMinutes}m)" in q
    block = _blocks()[FIRED_BY_COLLECTOR]
    assert "page:" not in block and "item: 'missed run'" in block and "severity: 2" in block   # notify (3.4.0 levels)


@pytest.mark.parametrize("archive_overall, conclusion", [("PASS", "success"), ("FAIL", "failure")])
def test_branch_verdict_run_is_other_base_never_missing_nor_pass(archive_overall, conclusion):
    """3.4.0 S2: a full run into a HARNESS_GATE_BRANCHES branch ("Branch verdict") has a full archive.
    It is recorded as OTHER_BASE with mode branch and its job's conclusion (as gateproof treats it),
    with its check rows; never MISSING, and never shown as PASS."""
    run, checks = _gate_case(["Branch verdict"], archive_overall=archive_overall, conclusion=conclusion)
    assert (run["overall"], run["mode"], run["conclusion"]) == ("OTHER_BASE", "branch", conclusion)
    assert _shown(run) == "OTHER BASE" and checks and {c["mode"] for c in checks} == {"branch"}
    # an archive that says draft disagrees with a Branch verdict job: MISSING, no check rows
    run, checks = _gate_case(["Branch verdict"], archive_overall="DRAFT",
                             archive_rows=[{"check_id": "PR-06", "outcome": "NOT_RUN", "reason": "draft"}])
    assert run["overall"] == "MISSING" and checks == []
    spec = __import__("importlib.util").util.spec_from_file_location("bd", ROOT / "harness" / "azure" / "dashboards" / "build_dashboard.py")
    bd = __import__("importlib.util").util.module_from_spec(spec)
    spec.loader.exec_module(bd)
    assert 'overall == "OTHER_BASE", "OTHER BASE"' in bd.PR_RUNS
    assert ("OTHER BASE", "purple") in bd.GATE_SERIES
