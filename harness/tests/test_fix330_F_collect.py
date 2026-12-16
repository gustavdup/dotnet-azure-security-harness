"""v3.3.0 fix bucket F, M3: the collectors stay well under the job token's hourly limit on a busy
repo, and running out (their own budget, the reserve kept for the estate job, or GitHub's rate
limit) is an ERROR marker with a named reason, never a silent gap.

The collectors run against a simulated api.github.com behind the real Api class (headers,
pagination, HTTP errors), so the call counts are the ones GitHub would see."""
import io
import json
import re
import urllib.error
import zipfile
from datetime import datetime, timedelta, timezone
from email.message import Message

from harnesslib import collect as C

NOW = datetime(2026, 12, 15, 1, 0, tzinfo=timezone.utc)
REPO = "o/app"
HOURLY_LIMIT = 1000          # GITHUB_TOKEN, per repository and hour


def _iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _zip(verdict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(C.ARCHIVE_MEMBER, json.dumps(verdict))
    return buf.getvalue()


ARCHIVE = _zip({"workflow": "pr-gate", "overall": "PASS", "harness_version": "3.3.0",
                "rows": [{"check_id": "PR-01", "outcome": "PASS", "reason": ""}]})


class _Resp:
    def __init__(self, body: bytes, headers: Message, status=200):
        self.body, self.headers, self.status = body, headers, status

    def read(self, n=-1):
        return self.body if n < 0 else self.body[:n]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class SimGitHub:
    """A busy repository: `runs` completed runs in the last two days (gate_share of them pr-gate),
    `open_prs` open Dependabot pull requests. Counts every call and answers with rate limit
    headers; rate_limited_after: answer 403 with no calls left after that many calls."""

    def __init__(self, runs=400, gate_share=0.75, open_prs=20, remaining=HOURLY_LIMIT, rate_limited_after=None,
                 foreign_artifact=False):
        self.calls, self.remaining, self.rate_limited_after = 0, remaining, rate_limited_after
        self.runs = []
        for i in range(runs):
            created = NOW - timedelta(minutes=7 * i + 5)                    # 400 runs over about 47 hours
            gate = (i % 4) < int(gate_share * 4)
            self.runs.append({"id": 100000 - i, "path": ".github/workflows/" + ("pr-gate.yml" if gate else "codeql.yml"),
                              "event": "pull_request" if gate else "schedule", "status": "completed",
                              "conclusion": "success", "run_attempt": 1, "created_at": _iso(created),
                              "run_started_at": _iso(created), "updated_at": _iso(created + timedelta(minutes=6)),
                              "head_sha": f"{i:040x}", "head_branch": "x", "pull_requests": [], "name": "n",
                              "html_url": "https://github.com/o/app/actions/runs/1"})
        self.artifacts = [{"id": 500000 - i, "name": f"harness-run-pr-gate-{r['id']}", "size_in_bytes": 100,
                           "workflow_run": {"id": r["id"]}, "created_at": r["updated_at"], "expired": False}
                          for i, r in enumerate(self.runs) if "pr-gate" in r["path"]]
        if foreign_artifact:
            # A pull request run (id 7) uploads an artifact named after the newest gate run.
            self.artifacts.insert(0, {"id": 999999, "name": f"harness-run-pr-gate-{self.runs[0]['id']}", "size_in_bytes": 100,
                                      "workflow_run": {"id": 7}, "created_at": _iso(NOW), "expired": False})
        self.prs = [{"number": n, "title": f"Bump P{n} from 1 to 2", "state": "open", "user": {"login": "dependabot[bot]"},
                     "created_at": _iso(NOW - timedelta(days=3)), "updated_at": _iso(NOW - timedelta(days=1)),
                     "merged_at": None, "closed_at": None, "head": {"ref": f"dependabot/nuget/P{n}-2", "sha": f"{n:040x}"},
                     "html_url": f"https://github.com/o/app/pull/{n}"} for n in range(1, open_prs + 1)]
        self.downloads = []

    def _headers(self, link=None):
        h = Message()
        h["X-RateLimit-Limit"] = str(HOURLY_LIMIT)
        h["X-RateLimit-Remaining"] = str(max(0, self.remaining))
        if link:
            h["Link"] = f'<https://api.github.com{link}>; rel="next"'
        return h

    def _page(self, items, key, path, per_page=100):
        m = re.search(r"[?&]page=(\d+)", path)
        page = int(m.group(1)) if m else 1
        chunk = items[(page - 1) * per_page: page * per_page]
        nxt = None
        if page * per_page < len(items):
            base = re.sub(r"[?&]page=\d+", "", path)
            nxt = base + ("&" if "?" in base else "?") + f"page={page + 1}"
        body = {key: chunk} if key else chunk
        return _Resp(json.dumps(body).encode(), self._headers(nxt))

    def open(self, req, timeout=None):
        self.calls += 1
        self.remaining -= 1
        url = req.full_url
        if self.rate_limited_after is not None and self.calls > self.rate_limited_after:
            self.remaining = 0
            raise urllib.error.HTTPError(url, 403, "rate limit exceeded", self._headers(), None)
        path = url.replace("https://api.github.com", "")
        if path.startswith(f"/repos/{REPO}/actions/runs?head_sha="):
            sha = re.search(r"head_sha=(\w+)", path).group(1)
            gate = {**self.runs[0], "id": 1, "head_sha": sha}
            return self._page([gate], "workflow_runs", path)
        if path.startswith(f"/repos/{REPO}/actions/runs?"):
            return self._page(self.runs, "workflow_runs", path)
        if re.match(rf"/repos/{REPO}/actions/runs/\d+/attempts/\d+/jobs", path):
            return self._page([{"name": "Final verdict", "started_at": "2026-12-14T10:00:00Z",
                                "completed_at": "2026-12-14T10:03:00Z", "conclusion": "success"}], "jobs", path)
        if path.startswith(f"/repos/{REPO}/actions/artifacts?"):
            return self._page(self.artifacts, "artifacts", path)
        m = re.match(rf"/repos/{REPO}/actions/artifacts/(\d+)/zip", path)
        if m:
            self.downloads.append(int(m.group(1)))
            return _Resp(ARCHIVE, self._headers())
        if path.startswith(f"/repos/{REPO}/pulls?state=open"):
            return self._page(self.prs, None, path)
        if path.startswith(f"/repos/{REPO}/pulls?state=closed"):
            return self._page([], None, path)
        if url.endswith("/graphql"):
            return _Resp(json.dumps({"data": {"repository": {"pullRequests": {"nodes": []}}}}).encode(), self._headers())
        raise urllib.error.HTTPError(url, 404, "not found", self._headers(), None)


def _collect(tmp_path, sim, which):
    if which == "runs":
        api = C.Api(token="t", opener=sim, max_calls=C.RUNS_MAX_CALLS)
        fn, source = (lambda: C.run_rows_checked(api, REPO, NOW)), C.WORKFLOW_RUN
    else:
        api = C.Api(token="t", opener=sim, max_calls=C.PRS_MAX_CALLS)
        fn, source = (lambda: C.prs_checked(api, REPO, NOW)), C.SECURITY_PR
    out = tmp_path / f"{which}.jsonl"
    code = C._collect(source, fn, REPO, out)
    rows = [json.loads(x) for x in out.read_text().splitlines()]
    return code, rows, rows[-1]


def test_budgets_together_stay_well_under_the_hourly_limit():
    # The reserve is a floor each collector stops at (X-RateLimit-Remaining), not an extra spend.
    assert C.RUNS_MAX_CALLS == 600
    assert C.RUNS_MAX_CALLS + C.RESERVE_CALLS <= HOURLY_LIMIT
    assert C.PRS_MAX_CALLS + C.RESERVE_CALLS <= HOURLY_LIMIT
    assert C.RUNS_MAX_CALLS + C.PRS_MAX_CALLS <= 0.75 * HOURLY_LIMIT


def test_busy_repo_runs_collector_stays_inside_its_budget_and_reads_the_last_day(tmp_path):
    """400 runs in two days, 300 of them gate runs: the reviewer's busy repo (800 to 900 calls before)."""
    sim = SimGitHub(runs=400)
    code, rows, m = _collect(tmp_path, sim, "runs")
    assert sim.calls <= C.RUNS_MAX_CALLS
    # Every run of the last 24 hours has its row (older ones were read the night before).
    recent = {str(r["id"]) for r in sim.runs if C._ts(r["created_at"]) >= NOW - timedelta(hours=C.RECENT_HOURS)}
    got = {r["run_id"] for r in rows if r["RecordType"] == "workflow_run"}
    assert recent <= got
    assert code == 0 and m["RecordType"] == "inbox_snapshot" and m["outcome"] == "PASS"
    assert m["outcome"] == "PASS" and "api_budget" not in m["reason"]     # 600 calls read all 400 runs


def test_busy_repo_pr_collector_stays_inside_its_budget(tmp_path):
    sim = SimGitHub(open_prs=40)
    code, rows, m = _collect(tmp_path, sim, "prs")
    assert code == 0 and m["outcome"] == "PASS" and sim.calls <= C.PRS_MAX_CALLS
    assert all(r["conclusion"] != "UNKNOWN" for r in rows if r["RecordType"] == "security_pr")


def test_budget_ending_inside_the_last_day_is_warn_exit_0_with_the_rows_read_so_far(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(C, "RUNS_MAX_CALLS", 60)
    sim = SimGitHub(runs=400)
    code, rows, m = _collect(tmp_path, sim, "runs")
    assert code == 0 and m["outcome"] == "WARN" and m["reason"].startswith("api_budget:")
    out = capsys.readouterr().out
    assert "::warning title=collector" in out and "runs not read" in out and "::error" not in out
    assert "from the last 24 hours" in m["reason"]
    assert m["row_count"] == len(rows) - 1 > 0 and sim.calls <= 60


def test_open_pull_requests_left_without_a_verdict_are_error(tmp_path, monkeypatch):
    monkeypatch.setattr(C, "PRS_MAX_CALLS", 20)
    code, rows, m = _collect(tmp_path, SimGitHub(open_prs=40), "prs")
    assert code == 2 and m["outcome"] == "ERROR" and m["reason"].startswith("api_budget:")
    assert "open pull requests without their head verdict" in m["reason"]


def test_reserve_for_the_estate_job_stops_the_collector(tmp_path):
    sim = SimGitHub(runs=400, remaining=C.RESERVE_CALLS + 30)
    code, rows, m = _collect(tmp_path, sim, "runs")
    assert code == 0 and m["outcome"] == "WARN" and "calls left this hour" in m["reason"]
    assert sim.remaining >= C.RESERVE_CALLS - 1


def test_rate_limited_answer_is_named_error_and_never_swallowed(tmp_path):
    """A 403 with no calls left on a jobs read was a silent MISSING; on a head lookup a silent UNKNOWN."""
    code, rows, m = _collect(tmp_path, SimGitHub(runs=50, rate_limited_after=30), "runs")
    assert code == 2 and m["outcome"] == "ERROR" and m["reason"].startswith("api_rate_limited:")
    sim = SimGitHub(open_prs=10, rate_limited_after=6)
    code, rows, m = _collect(tmp_path, sim, "prs")
    assert code == 2 and m["outcome"] == "ERROR" and m["reason"].startswith("api_rate_limited:")
    assert sim.calls == 7                                   # no call after the first refusal


def test_first_page_rate_limited_writes_only_the_error_marker(tmp_path):
    code, rows, m = _collect(tmp_path, SimGitHub(rate_limited_after=0), "runs")
    assert code == 2 and rows == [m] and m["outcome"] == "ERROR" and m["reason"].startswith("api_rate_limited:")


def test_archives_come_from_one_listing_not_one_call_per_run(tmp_path):
    sim = SimGitHub(runs=40, gate_share=1.0)
    _collect(tmp_path, sim, "runs")
    # list runs 1 + artifacts 1 + per run: jobs 1 + download 1
    assert sim.calls == 2 + 2 * 40


def test_artifact_named_for_another_run_is_not_its_archive(tmp_path):
    """A pull request run can name its artifact harness-run-pr-gate-<another run's id>: only the
    artifact that run uploaded itself (workflow_run.id) counts."""
    sim = SimGitHub(runs=8, gate_share=1.0, foreign_artifact=True)
    _collect(tmp_path, sim, "runs")
    assert 999999 not in sim.downloads
    index, _ = C.archive_index(C.Api(token="t", opener=SimGitHub(runs=8, gate_share=1.0, foreign_artifact=True)), REPO,
                               NOW - timedelta(days=2))
    assert all(a["workflow_run"]["id"] == rid for rid, a in index.items()) and all(a["id"] != 999999 for a in index.values())


def test_artifact_listing_failure_is_named_and_gate_runs_are_never_pass(tmp_path):
    class NoArtifacts(SimGitHub):
        def open(self, req, timeout=None):
            if "/actions/artifacts?" in req.full_url:
                self.calls += 1
                raise urllib.error.HTTPError(req.full_url, 500, "boom", self._headers(), None)
            return super().open(req, timeout)
    code, rows, m = _collect(tmp_path, NoArtifacts(runs=8, gate_share=1.0), "runs")
    assert code == 2 and m["outcome"] == "ERROR" and "archives not read" in m["reason"]
    assert {r["overall"] for r in rows if r["RecordType"] == "pr_run"} == {"MISSING"}
