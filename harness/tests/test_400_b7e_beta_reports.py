"""4.0.0-beta.7, the beta group, PR E: the beta checks in the nightly notices and the weekly backlog report
(harnesslib.betareport), and self-improvement leaving the beta job out by name (the judge, the Dependabot route).

Each beta check: its id, its age, new findings in 30 days (from the beta-results artifacts, untrusted), "ready
for a graduation decision" from 56 days after `added` (plan J4), "no result in 30 days". Nothing at all, and no
GitHub call, when the repo runs no beta check (plan J7, J8). A red beta job never makes a gate run look failed."""
from __future__ import annotations

import functools
import io
import json
import shutil
import sys
import zipfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from harnesslib import betareport as BR
from harnesslib import result
from harnesslib.selfimprove import backlog_report, controller, ghfacts, health
from harnesslib.selfimprove import detect_dependabot as D

from test_400_fx1_selfimprove import run, switch_off, world  # noqa: E402,F401 - world is a fixture

HARNESS = Path(__file__).resolve().parents[1]
REPO_ROOT = HARNESS.parent
TODAY = date(2027, 3, 1)
SINCE = datetime(2027, 1, 30, tzinfo=timezone.utc)


def _home(tmp_path: Path, betas: dict) -> Path:
    """A harness folder with the shipped checks.yml plus beta fragments {id: added date}."""
    home = tmp_path / "home"
    (home / "config").mkdir(parents=True)
    shutil.copy(HARNESS / "config" / "checks.yml", home / "config" / "checks.yml")
    d = home / "beta" / "checks.d"
    d.mkdir(parents=True)
    for cid, added in betas.items():
        (d / f"{cid}.yml").write_text(f'id: {cid}\nname: "{cid}"\nowner: "[Security owner]"\nstage: beta\nmode: full\n'
                                      f"added: {added.isoformat()}\nissue: 7\nrunner: module\n")
    return home


def _zip(doc, member: str = BR.MEMBER) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(member, doc if isinstance(doc, (str, bytes)) else json.dumps(doc))
    return buf.getvalue()


def _doc(*checks) -> dict:
    return {"version": 1, "never_a_verdict": True, "changed_files_known": True,
            "checks": [{"id": i, "runner": "module", "status": s, "detail": "", "findings": n, "new_findings": n,
                        "new": [], "seconds": 1.0} for i, s, n in checks]}


class FakeApi:
    """collect.Api's two calls: the artifact listing and a download. Counts the calls."""

    def __init__(self, artifacts: list, blobs: dict, status: int = 200):
        self.artifacts, self.blobs, self.status, self.calls = artifacts, blobs, status, []

    def get_page(self, path):
        self.calls.append(path)
        return self.status, ({"artifacts": self.artifacts} if self.status == 200 else None), None

    def download(self, path, limit):
        self.calls.append(path)
        data = self.blobs.get(int(path.split("/")[-2]))
        return None if data is None or len(data) > limit else data


def _art(aid: int, run_id: int, created: str = "2027-02-20T10:00:00Z", name: str = BR.ARTIFACT, **kw) -> dict:
    return {"id": aid, "name": name, "expired": False, "created_at": created, "size_in_bytes": 1000,
            "workflow_run": {"id": run_id}, **kw}


def _lines(tmp_path, betas: dict, api, today=TODAY, **kw) -> list:
    return BR.lines(today, api, "acme/harness", home=_home(tmp_path, betas), central=True, **kw)


# ---------------------------------------------------------------- nothing at 0 (J7, J8)


class Boom:
    def __getattr__(self, name):
        raise AssertionError(f"GitHub was called ({name}) with no beta check")


def test_no_beta_check_no_line_and_no_github_call(tmp_path):
    home = tmp_path / "h"
    (home / "config").mkdir(parents=True)
    shutil.copy(HARNESS / "config" / "checks.yml", home / "config" / "checks.yml")
    assert BR.lines(TODAY, Boom(), "acme/harness", home=home, central=True) == []
    # the shipped harness has no beta check
    assert BR.lines(TODAY, Boom(), "acme/harness", home=HARNESS, central=True) == []


def test_a_stable_channel_product_repo_lists_nothing(tmp_path):
    home = _home(tmp_path, {"BETA-A": TODAY})
    assert BR.lines(TODAY, Boom(), "acme/app", home=home, central=False, channel="stable") == []
    assert len(BR.lines(TODAY, None, "acme/app", home=home, central=False, channel="beta")) == 1


def test_backlog_report_has_no_beta_section_at_zero(tmp_path, monkeypatch):
    monkeypatch.setattr(BR, "lines", functools.partial(BR.lines, home=HARNESS, central=True))
    rep = backlog_report.build(TODAY, settings_dir=tmp_path, central_dir=HARNESS / "config", beta_api=Boom(), repo="acme/harness")
    assert backlog_report.BETA not in rep.sections
    assert "Beta checks" not in rep.markdown() and "beta check" not in rep.markdown()


def test_cmd_health_without_beta_checks_writes_no_beta_notice(world, monkeypatch):
    monkeypatch.setattr(BR, "default_api", lambda: Boom())
    switch_off(world, hours_ago=72)
    _rc, r, _ = run(world, nightly=True)
    assert not any("beta check" in x for x in result.notices(r))


# ---------------------------------------------------------------- the line


def test_age_and_the_graduation_boundary(tmp_path):
    api = FakeApi([], {})
    [l55] = _lines(tmp_path / "a", {"BETA-A": TODAY - timedelta(days=55)}, api)
    [l56] = _lines(tmp_path / "b", {"BETA-A": TODAY - timedelta(days=56)}, api)
    assert "55 days old" in l55 and "ready for a graduation decision" not in l55
    assert "56 days old" in l56 and "ready for a graduation decision" in l56
    assert l55.startswith("beta check BETA-A (module, issue #7): added 2027-01-05")


def test_new_findings_over_30_days_and_no_result(tmp_path):
    arts = [_art(11, 101), _art(12, 102), _art(13, 103)]
    blobs = {11: _zip(_doc(("BETA-A", "ran", 2), ("BETA-B", "crashed", 0))),
             12: _zip(_doc(("BETA-A", "ran", 3))),
             13: _zip(_doc(("BETA-A", "timed_out", 0)))}
    out = _lines(tmp_path, {"BETA-A": TODAY - timedelta(days=10), "BETA-B": TODAY - timedelta(days=60)}, FakeApi(arts, blobs))
    a, b = out
    assert "5 new findings in 30 days (2 runs)" in a and "no result" not in a
    assert "no result in 30 days" in b and "ready for a graduation decision" in b
    assert BR.needs_a_person(b) and not BR.needs_a_person(a)


def test_unread_artifacts_are_unknown_never_no_result(tmp_path):
    betas = {"BETA-A": TODAY - timedelta(days=3)}
    [no_api] = _lines(tmp_path / "a", betas, None)
    [failed] = _lines(tmp_path / "b", betas, FakeApi([], {}, status=403))
    for x in (no_api, failed):
        assert "not known" in x and "no result" not in x and not BR.needs_a_person(x)
    assert "HTTP 403" in failed


def test_a_rerun_counts_once_and_old_or_expired_artifacts_are_left_out(tmp_path):
    arts = [_art(21, 201), _art(22, 201),                                   # attempt 1 and 2 of one run
            _art(23, 202, created="2027-01-10T00:00:00Z"),                  # before the window
            _art(24, 203, expired=True), _art(25, 204, name="beta-results-x")]
    blobs = {21: _zip(_doc(("BETA-A", "ran", 9))), 22: _zip(_doc(("BETA-A", "ran", 1))),
             23: _zip(_doc(("BETA-A", "ran", 50))), 24: _zip(_doc(("BETA-A", "ran", 50))), 25: _zip(_doc(("BETA-A", "ran", 50)))}
    [line] = _lines(tmp_path, {"BETA-A": TODAY}, FakeApi(arts, blobs))
    assert "1 new finding in 30 days (1 run)" in line


@pytest.mark.parametrize("blob", [
    _zip(_doc(("BETA-ZZ", "ran", 5))),                                       # not a registered beta id
    _zip(_doc(("BETA-A", "ran", 10 ** 9))),                                  # not a believable count
    _zip({"version": 1, "checks": [{"id": "BETA-A", "status": "ran", "new_findings": "7"}]}),
    _zip({"version": 1, "checks": [{"id": "BETA-A", "status": "ran", "new_findings": True}]}),
    _zip(_doc(("BETA-A", "ran", 5)), member="other.json"),
    _zip("{not json"),
    b"not a zip",
    _zip({"version": 2, "checks": []}),
    _zip({"version": True, "checks": [{"id": "BETA-A", "status": "ran", "new_findings": 5}]}),
    _zip({"version": 1.0, "checks": [{"id": "BETA-A", "status": "ran", "new_findings": 5}]}),
])
def test_a_hostile_artifact_counts_nothing(tmp_path, blob):
    [line] = _lines(tmp_path, {"BETA-A": TODAY - timedelta(days=10)}, FakeApi([_art(31, 301)], {31: blob}))
    assert "no result in 30 days" in line


def _damaged() -> bytes:
    good = _zip(_doc(("BETA-A", "ran", 5)) | {"pad": "x" * 2000})
    i = good.index(b"PK\x01\x02")                 # flip bytes inside the member's compressed data
    return good[:60] + bytes(b ^ 0xFF for b in good[60:200]) + good[200:i] + good[i:]


def test_a_damaged_zip_counts_nothing_and_keeps_the_good_counts(tmp_path):
    assert BR.parse_artifact(_damaged(), {"BETA-A"}) is None
    arts = [_art(71, 701), _art(72, 702), _art(73, 703), _art(74, 704)]
    blobs = {71: _zip(_doc(("BETA-A", "ran", 1))), 72: _zip(_doc(("BETA-A", "ran", 2))),
             73: _zip(_doc(("BETA-A", "ran", 3))), 74: _damaged()}
    [line] = _lines(tmp_path, {"BETA-A": TODAY - timedelta(days=10)}, FakeApi(arts, blobs))
    assert "6 new findings in 30 days (3 runs)" in line


def test_failed_downloads_read_not_known_never_no_result(tmp_path):
    arts = [_art(80 + i, 800 + i) for i in range(5)]
    [line] = _lines(tmp_path, {"BETA-A": TODAY - timedelta(days=40)}, FakeApi(arts, {}))
    assert "not known (5 beta-results artifacts could not be downloaded)" in line
    assert "no result" not in line and not BR.needs_a_person(line)
    # a check that did run keeps its numbers beside an artifact that failed
    [line] = _lines(tmp_path / "b", {"BETA-A": TODAY - timedelta(days=40)},
                    FakeApi(arts, {80: _zip(_doc(("BETA-A", "ran", 2)))}))
    assert "2 new findings in 30 days (1 run)" in line


def test_the_read_stops_at_its_time_budget(tmp_path):
    ticks = iter(range(0, 10_000, 100))
    seen = BR.history(FakeApi([_art(91, 901), _art(92, 902)], {91: _zip(_doc(("BETA-A", "ran", 1))),
                                                                 92: _zip(_doc(("BETA-A", "ran", 1)))}),
                      "acme/harness", {"BETA-A"}, SINCE, budget=150, clock=lambda: next(ticks))
    assert (seen["BETA-A"].runs, seen["BETA-A"].unread) == (1, 1)


def test_a_new_check_with_no_run_yet_is_not_due(tmp_path):
    [line] = _lines(tmp_path, {"BETA-A": TODAY - timedelta(days=6)}, FakeApi([], {}))
    assert line.endswith("no result yet") and not BR.needs_a_person(line)


def test_the_ready_clause_survives_the_notice_cut(tmp_path):
    [line] = _lines(tmp_path, {"BETA-A": TODAY - timedelta(days=60)}, None)
    assert "ready for a graduation decision" in result.notices(result.Result("X", extra={
        "NOTICE": result.notice_value([line])}))[0]


def test_no_artifact_text_is_ever_shown(tmp_path):
    doc = _doc(("BETA-A", "ran", 1))
    doc["checks"][0]["detail"] = "[x](https://evil.example) @someone <img src=x>"
    doc["checks"][0]["new"] = [{"file": "a.cs", "line": 1, "message": "@someone [link](https://evil.example)"}]
    [line] = _lines(tmp_path, {"BETA-A": TODAY}, FakeApi([_art(41, 401)], {41: _zip(doc)}))
    assert "evil" not in line and "@" not in line and "<" not in line


def test_oversized_artifacts_are_not_downloaded(tmp_path):
    api = FakeApi([_art(51, 501, size_in_bytes=BR.MAX_ARTIFACT_BYTES + 1)], {51: _zip(_doc(("BETA-A", "ran", 4)))})
    [line] = _lines(tmp_path, {"BETA-A": TODAY - timedelta(days=10)}, api)
    assert "no result in 30 days" in line and not any(c.endswith("/zip") for c in api.calls)


def test_the_nightly_keeps_within_the_notice_cap():
    many = [f"beta check BETA-{i} (module): added x; no result in 30 days" for i in range(BR.NIGHTLY_LINES + 1)]
    [one] = BR.nightly(many)
    assert one.startswith(f"{len(many)} beta checks: 0 ready for a graduation decision, {len(many)} with no result")
    assert BR.nightly(many[:2]) == many[:2]
    assert len(BR.nightly(many[:3], room=2)) == 1 and BR.nightly(many[:2], room=2) == many[:2]


def test_cmd_health_no_beta_check_and_a_broken_rollout_writes_nothing_beta(monkeypatch):
    from harnesslib import paths
    monkeypatch.setattr(paths, "setting", lambda name: Path("/nonexistent/rollout.yml"))
    assert health.beta_notes() == []


# ---------------------------------------------------------------- the nightly and the weekly report


@pytest.mark.parametrize("on", [True, False])
def test_beta_lines_reach_the_nightly_notices(world, monkeypatch, on):
    from harnesslib import betarun
    monkeypatch.setattr(betarun, "checks", lambda *a, **k: ["BETA-A"])
    monkeypatch.setattr(BR, "lines", lambda *a, **k: ["beta check BETA-A (module): added 2027-01-01, 59 days old; "
                                                      "no result in 30 days; ready for a graduation decision"])
    if on:
        from harnesslib import agentsmd, paths
        from harnesslib.selfimprove import names
        agentsmd.write(paths.home(), world.tmp)
        monkeypatch.setenv(names.VAR_SWITCH, "on")
    else:
        switch_off(world, hours_ago=72)
    rc, r, _ = run(world, nightly=True)
    assert rc == 0
    assert any(x.startswith("beta check BETA-A") and "ready for a graduation decision" in x for x in result.notices(r))


def test_backlog_report_section_and_what_counts_as_due(tmp_path, monkeypatch):
    home = _home(tmp_path, {"BETA-A": TODAY - timedelta(days=5), "BETA-B": TODAY - timedelta(days=70)})
    monkeypatch.setattr(BR, "lines", functools.partial(BR.lines, home=home, central=True))
    api = FakeApi([_art(61, 601)], {61: _zip(_doc(("BETA-A", "ran", 2), ("BETA-B", "ran", 0)))})
    rep = backlog_report.build(TODAY, settings_dir=tmp_path, central_dir=HARNESS / "config", beta_api=api, repo="acme/harness")
    a, b = rep.sections[backlog_report.BETA]
    assert "BETA-A" in a and "2 new findings in 30 days (1 run)" in a
    assert "BETA-B" in b and "ready for a graduation decision" in b
    assert "## Beta checks" in rep.markdown()
    others = sum(len(v) for k, v in rep.sections.items() if k not in ("Open self-improvement tasks", backlog_report.BETA))
    assert rep.due == others + 1             # only BETA-B waits for a person


# ---------------------------------------------------------------- self-improvement leaves the beta job out


def test_the_beta_job_name_is_the_one_the_workflows_give():
    gate = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "gate.yml").read_text())
    beta = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "beta.yml").read_text())
    part = yaml.safe_load((HARNESS / "templates" / "caller" / "parts" / "beta.yml").read_text())
    inner = beta["jobs"]["beta"]["name"]
    assert ghfacts.BETA_JOB == f"{gate['jobs']['beta']['name']} / {inner}" == f"{part['jobs']['beta']['name']} / {inner}"


BETA_RED = {"name": ghfacts.BETA_JOB, "conclusion": "failure"}
GREEN = [{"name": "Final verdict", "conclusion": "success"}, {"name": "Harness / build-test", "conclusion": "success"}]


def _results(tmp_path, **checks):
    d = tmp_path / f"r{len(list(tmp_path.iterdir()))}"
    d.mkdir()
    for cid, (status, reason) in checks.items():
        result.write(result.path_for(d, cid), result.Result(check_id=cid, status=status, reason=reason))
    return result.read_dir(d)[0]


@pytest.mark.parametrize("conclusion", ["failure"])
@pytest.mark.parametrize("beta", [BETA_RED, {"name": ghfacts.BETA_JOB, "conclusion": "timed_out"}])
def test_judge_a_run_red_only_from_the_beta_job_is_green(tmp_path, conclusion, beta):
    assert controller.classify({"conclusion": conclusion}, None, GREEN + [beta]).kind == "green"
    res = _results(tmp_path, **{"PR-02": ("PASS", "ok")})
    assert controller.classify({"conclusion": conclusion}, res, GREEN + [beta]).kind == "green"


def test_judge_another_red_job_stays_red_and_the_beta_job_is_not_named(tmp_path):
    jobs = GREEN + [BETA_RED, {"name": "Harness / scan", "conclusion": "failure"}]
    v = controller.classify({"conclusion": "failure"}, None, jobs)
    assert v.kind == "red" and v.jobs == ["Harness / scan"] and ghfacts.BETA_JOB not in "\n".join(v.lines)
    res = _results(tmp_path, **{"PR-06": ("FAIL", "tests_failed")})
    assert controller.classify({"conclusion": "failure"}, res, GREEN + [BETA_RED]).kind == "red"


@pytest.mark.parametrize("jobs", [
    [BETA_RED],                                                                        # no other job at all
    GREEN + [BETA_RED, {"name": "Integrity / sentinel", "conclusion": None}],
    GREEN + [BETA_RED, {"name": "Integrity / sentinel", "conclusion": "action_required"}],
    GREEN + [BETA_RED, {"name": "Integrity / sentinel", "conclusion": "startup_failure"}],
    [{"name": "Harness / build-test", "conclusion": "success"}, BETA_RED],             # no verdict job
    [{"name": "Final verdict", "conclusion": "skipped"}, BETA_RED],                    # the verdict did not succeed
    GREEN + [{"name": ghfacts.BETA_JOB, "conclusion": "success"}],                     # nothing red: not this rule
])
def test_the_beta_rule_fails_closed(jobs):
    assert ghfacts.only_beta_red("failure", jobs) is False
    assert controller.classify({"conclusion": "failure"}, None, jobs).kind != "green"


def test_only_a_failed_run_is_turned_green():
    for conclusion in ("cancelled", "timed_out", "success", None):
        assert ghfacts.only_beta_red(conclusion, GREEN + [BETA_RED]) is False


class _Reader:
    def __init__(self, jobs):
        self.jobs, self.calls = jobs, []

    def paginate(self, path, params=None, key=None, max_pages=10):
        self.calls.append(path)
        if self.jobs is None:
            from harnesslib.selfimprove import gh
            raise gh.GitHubError(502, "bad gateway", path)
        return iter(self.jobs)


def _head(conclusion, jobs):
    from types import SimpleNamespace
    sha = "a" * 40
    f = SimpleNamespace(pr={"head": {"sha": sha}}, runs=[{"id": 5, "path": ".github/workflows/gate.yml", "head_sha": sha,
                                                          "status": "completed", "conclusion": conclusion}])
    step = SimpleNamespace(repo="acme/harness", reader=_Reader(jobs))
    return controller.head_green(step, f), step.reader.calls


def test_head_green_uses_the_same_rule():
    assert _head("success", None) == (True, [])                    # green: no jobs call
    assert _head("failure", GREEN + [BETA_RED])[0] is True
    assert _head("failure", GREEN + [BETA_RED, {"name": "Harness / scan", "conclusion": "failure"}])[0] is False
    assert _head("failure", [BETA_RED])[0] is False
    assert _head("failure", None)[0] is False                      # the jobs cannot be read: not green
    assert _head("cancelled", GREEN + [BETA_RED]) == (False, [])


def test_a_job_merely_named_like_beta_is_not_left_out():
    v = controller.classify({"conclusion": "failure"}, None, GREEN + [{"name": "Beta checks (beta)", "conclusion": "failure"}])
    assert v.kind == "red"


def _dependabot_world(tmp_path, jobs):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import test_400_d2_dependabot as T
    passing = [{"check_id": "PR-02", "outcome": "PASS", "status": "PASS", "reason": "ok", "findings": []}]
    f, ctx, n = T.world(tmp_path, rows=passing, attempt=1)
    rid = str(ctx.event["workflow_run"]["id"])
    f.repo(T.REPO)["actions"]["jobs"][rid] = jobs
    return ctx


def test_dependabot_route_ignores_a_red_beta_job(tmp_path):
    ctx = _dependabot_world(tmp_path, GREEN + [BETA_RED])
    assert D.gather(ctx) is None and D.rerun_wanted(ctx) is False and D.detect(ctx) == []


def test_dependabot_route_still_sees_another_red_job(tmp_path):
    ctx = _dependabot_world(tmp_path, GREEN + [BETA_RED, {"name": "Harness / build-test", "conclusion": "failure"}])
    assert D.gather(ctx) is not None and D.rerun_wanted(ctx) is True
