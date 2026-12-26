"""4.0.0-beta.6: a coverage task issue closes itself when the scan no longer reports its gap.

The detect step records which detectors ran cleanly (`ran` in the signals file). When the coverage detector
is one of them, triage closes each open coverage issue the harness opened (label harness-si, the issue
marker, the harness's own tail line with a coverage identity whose fingerprint matches the marker) whose
identity no coverage signal of this scan has, unless an engine is working on it. Synthetic repo only."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from harnesslib import coverage
from harnesslib.selfimprove import controller, detect, detect_coverage, issues, model, names

HARNESS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS / "validate" / "plants"))

import si_c1_world as C1  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_400_d1_coverage import hx  # noqa: E402,F401  (the harness-tree fixture)


def _signal(item: str):
    g = coverage.Gap("language", item, "code-scanning", [f"src/a.{item}"], 4, ["codeql"], True, [],
                     f"4 {item} files and no code scan that reads {item}")
    return detect_coverage.to_signal(g, C1.REPO, False, "")


def _open(w, *items) -> dict:
    out = controller.triage(w.step(), [_signal(i) for i in items])
    return {t["signal"]["identity"]: t["issue_number"] for t in out["tasks"]}


def _state(w, n) -> tuple:
    i = w.r["issues"][str(n)]
    return i["state"], i.get("state_reason")


def test_an_issue_whose_gap_is_gone_is_closed_as_completed():
    w = C1.World()
    nums = _open(w, "go", "rust")
    go, rust = nums["coverage:language:go:code-scanning"], nums["coverage:language:rust:code-scanning"]
    out = controller.triage(w.step(), [_signal("rust")], ran={"coverage"})
    assert out["closed"] == 1
    assert _state(w, go) == ("closed", "completed") and _state(w, rust)[0] == "open"
    assert any("no longer reports" in c for c in w.comments(go))
    # The next scan with the gap back opens a new issue (one closed as completed is never reopened).
    again = controller.triage(w.step(), [_signal("go"), _signal("rust")], ran={"coverage"})
    assert again["opened"] == 1 and again["closed"] == 0


def test_nothing_closes_unless_the_coverage_detector_ran_cleanly():
    w = C1.World()
    go = _open(w, "go")["coverage:language:go:code-scanning"]
    for ran in (None, set(), {"errors", "secrets"}):
        out = controller.triage(w.step(), [], ran=ran)
        assert out.get("closed", 0) == 0 and _state(w, go)[0] == "open", ran


def test_a_skipped_signal_still_counts_as_reported():
    import dataclasses
    w = C1.World()
    go = _open(w, "go")["coverage:language:go:code-scanning"]
    s = _signal("go")
    off = dataclasses.replace(C1.settings(), categories={**C1.settings().categories, s.category: {"enabled": False}})
    out = controller.triage(w.step(off), [s], ran={"coverage"})
    assert out["closed"] == 0 and _state(w, go)[0] == "open"


def test_a_working_issue_is_left_open():
    w = C1.World()
    go = _open(w, "go")["coverage:language:go:code-scanning"]
    w.label(go, names.LABEL_WORKING, by=C1.HARNESS)
    assert controller.triage(w.step(), [], ran={"coverage"})["closed"] == 0 and _state(w, go)[0] == "open"


def test_only_the_harnesss_own_coverage_issues_close():
    w = C1.World()
    go = _open(w, "go")["coverage:language:go:code-scanning"]
    body = w.r["issues"][str(go)]["body"]
    # A task issue of another kind, a person's copy of a coverage issue, and one whose tail names another gap.
    other = w.task_issue("dependency-fix")
    person = w.as_("dev").request("POST", f"/repos/{C1.REPO}/issues", {"title": "copy", "body": body})["number"]
    w.as_("dev").request("POST", f"/repos/{C1.REPO}/issues/{person}/labels", {"labels": [names.LABEL_TASK]})
    forged = w.as_(C1.HARNESS).request("POST", f"/repos/{C1.REPO}/issues", {
        "title": "t", "body": body.replace("coverage:language:go:code-scanning", "coverage:language:zig:code-scanning")})["number"]
    w.as_(C1.HARNESS).request("POST", f"/repos/{C1.REPO}/issues/{forged}/labels", {"labels": [names.LABEL_TASK]})
    # Without the task label the harness does not list it at all.
    unlabelled = w.as_(C1.HARNESS).request("POST", f"/repos/{C1.REPO}/issues", {"title": "u", "body": body})["number"]
    out = controller.triage(w.step(), [_signal("rust")], ran={"coverage"})
    assert _state(w, go) == ("closed", "completed")
    for n in (other, person, forged, unlabelled):
        assert _state(w, n)[0] == "open", n
    assert out["closed"] == 1


def test_detect_records_the_detectors_that_ran_cleanly(tmp_path, monkeypatch):
    import types

    def ok(ctx):
        return []

    def noted(ctx):
        ctx.notes.append("part had no input")
        return []

    def boom(ctx):
        raise RuntimeError("x")

    def none(ctx):
        raise detect.NoInput("nothing")
    mods = {"m_ok": ok, "m_noted": noted, "m_boom": boom, "m_none": none}
    monkeypatch.setattr(detect, "DETECTORS", {k: k for k in mods})
    real = detect.importlib.import_module
    monkeypatch.setattr(detect.importlib, "import_module",
                        lambda name: types.SimpleNamespace(detect=mods[name.rsplit(".", 1)[-1]]) if name.rsplit(".", 1)[-1] in mods
                        else real(name))
    ctx = detect.DetectContext(repo=C1.REPO, repo_root=tmp_path, harness_home=HARNESS, settings=C1.settings())
    res = detect.run(ctx)
    assert res.ran == ["m_ok"]
    f = tmp_path / "s.json"
    detect.write(f, res)
    assert json.loads(f.read_text())["ran"] == ["m_ok"]
    assert detect.read_ran(f) == {"m_ok"} and detect.read(f) == []
    # A file without the key (an older harness): nothing counts as a clean run.
    f.write_text(json.dumps({"version": 1, "signals": [], "not_run": []}))
    assert detect.read_ran(f) == set()


def test_cmd_triage_passes_what_ran(tmp_path, monkeypatch):
    w = C1.World()
    go = _open(w, "go")["coverage:language:go:code-scanning"]
    f = tmp_path / "signals.json"
    f.write_text(json.dumps({"version": 1, "signals": [_signal("rust").to_dict()], "not_run": [], "ran": ["coverage"]}))
    step = w.step()
    monkeypatch.setattr(controller.Step, "from_env", classmethod(lambda cls, *a, **k: step))
    rc = controller.cmd_triage(argparse.Namespace(signals=str(f), out=str(tmp_path / "tasks.json")))
    assert rc == controller.EXIT_OK and _state(w, go)[0] == "closed"
    assert json.loads((tmp_path / "tasks.json").read_text())["closed"] == 1


# ---------------------------------------------------------------- review B1: a partial coverage run closes nothing


def _coverage_run(tmp_path, hx_home, app_yml: str | None):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_400_d1_coverage import HX, product
    repo = product(tmp_path)
    if app_yml is not None:
        (repo / ".harness").mkdir(exist_ok=True)
        (repo / ".harness" / "app.yml").write_text(app_yml)
    ctx = detect.DetectContext(repo=C1.REPO, repo_root=repo, harness_home=hx_home, settings=C1.settings(),
                               harness_repo=HX)
    return detect.run(ctx, ["coverage"])


def test_a_good_app_yml_run_is_clean(tmp_path, hx):
    res = _coverage_run(tmp_path, hx, "version: 1\nsolution: App.sln\n")
    assert res.ran == ["coverage"] and res.no_input == []


def test_an_app_yml_that_does_not_load_makes_the_run_partial(tmp_path, hx):
    res = _coverage_run(tmp_path, hx, "version: 1\nsolution: App.sln\nnot_a_key: 1\n")
    assert res.ran == [] and any("app.yml did not load" in x for x in res.no_input)
    # A partial run closes nothing, even when the gap of a skipped area is missing from its signals.
    w = C1.World()
    n = _open(w, "go")["coverage:language:go:code-scanning"]
    out = controller.triage(w.step(), list(res.signals), ran=set(res.ran))
    assert out.get("closed", 0) == 0 and _state(w, n)[0] == "open"


def test_a_missing_solution_named_by_app_yml_makes_the_run_partial(tmp_path, hx):
    res = _coverage_run(tmp_path, hx, "version: 1\nsolution: Gone.sln\n")
    assert res.ran == [] and any("app.yml did not load" in x for x in res.no_input)


def test_the_file_cut_off_makes_the_run_partial(tmp_path, hx, monkeypatch):
    monkeypatch.setattr(coverage, "MAX_FILES", 3)
    res = _coverage_run(tmp_path, hx, "version: 1\nsolution: App.sln\n")
    assert res.ran == [] and any("cut off" in x for x in res.no_input)


def test_an_invalid_signal_keeps_the_detector_out_of_ran(tmp_path, monkeypatch):
    import types
    bad = types.SimpleNamespace(detect=lambda ctx: ["not a signal"])
    monkeypatch.setattr(detect, "DETECTORS", {"m_bad": "m_bad"})
    real = detect.importlib.import_module
    monkeypatch.setattr(detect.importlib, "import_module", lambda name: bad if name.endswith("m_bad") else real(name))
    res = detect.run(detect.DetectContext(repo=C1.REPO, repo_root=tmp_path, harness_home=HARNESS, settings=C1.settings()))
    assert res.ran == [] and res.failed


# ---------------------------------------------------------------- review NITs: order of close and comment, cap


class _Failing:
    """step.gh with one kind of call failing (GitHub 502)."""
    def __init__(self, gh, method, suffix):
        self.gh, self.method, self.suffix = gh, method, suffix

    def request(self, method, path, body=None, *a, **kw):
        from harnesslib.selfimprove.gh import GitHubError
        if method == self.method and path.endswith(self.suffix):
            raise GitHubError(502, "bad gateway", path)
        return self.gh.request(method, path, body, *a, **kw)

    def __getattr__(self, name):
        return getattr(self.gh, name)


def test_a_failed_close_posts_no_comment_and_leaves_the_issue_open():
    w = C1.World()
    go = _open(w, "go")["coverage:language:go:code-scanning"]
    step = w.step()
    step.gh = _Failing(step.gh, "PATCH", f"/issues/{go}")
    out = controller.triage(step, [], ran={"coverage"})
    assert out["closed"] == 0 and _state(w, go)[0] == "open"
    assert not any("no longer reports" in c for c in w.comments(go))
    assert any("could not be closed" in x for x in out["notes"])


def test_a_failed_comment_after_the_close_still_counts_the_close():
    w = C1.World()
    nums = _open(w, "go", "rust")
    step = w.step()
    step.gh = _Failing(step.gh, "POST", "/comments")
    out = controller.triage(step, [], ran={"coverage"})
    assert out["closed"] == 2 and all(_state(w, n) == ("closed", "completed") for n in nums.values())


def test_at_most_ten_issues_close_per_run():
    w = C1.World()
    items = [f"lang{i:02d}" for i in range(12)]
    nums = {}
    for k in range(0, 12, 3):           # opened over several runs (triage caps new issues per run)
        nums.update(_open(w, *items[: k + 3]))
    assert len(nums) == 12
    first = controller.triage(w.step(), [], ran={"coverage"})
    assert first["closed"] == issues.MAX_CLOSE_PER_RUN == 10
    second = controller.triage(w.step(), [], ran={"coverage"})
    assert second["closed"] == 2 and all(_state(w, n)[0] == "closed" for n in nums.values())


# ---------------------------------------------------------------- recheck R1: solution in a subfolder, settings dir


def _run_repo(repo, hx_home):
    from test_400_d1_coverage import HX
    ctx = detect.DetectContext(repo=C1.REPO, repo_root=repo, harness_home=hx_home, settings=C1.settings(),
                               harness_repo=HX)
    return detect.run(ctx, ["coverage"])


def _sub_solution_repo(tmp_path):
    """The usual ASP.NET Zero layout: the solution under aspnet-core/, no app.yml at all."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_400_d1_coverage import product
    repo = product(tmp_path)
    (repo / "aspnet-core").mkdir()
    (repo / "App.sln").rename(repo / "aspnet-core" / "App.sln")
    return repo


def test_a_solution_in_a_subfolder_with_no_app_yml_makes_the_run_partial(tmp_path, hx):
    res = _run_repo(_sub_solution_repo(tmp_path), hx)
    assert res.ran == [] and any("app.yml did not load" in x for x in res.no_input)
    # So an app-area issue (here: entry points) is not closed by that run.
    w = C1.World()
    n = _open(w, "go")["coverage:language:go:code-scanning"]
    out = controller.triage(w.step(), list(res.signals), ran=set(res.ran))
    assert out.get("closed", 0) == 0 and _state(w, n)[0] == "open"


def test_no_solution_and_no_app_yml_stays_clean(tmp_path, hx):
    repo = _sub_solution_repo(tmp_path)
    (repo / "aspnet-core" / "App.sln").unlink()
    res = _run_repo(repo, hx)
    assert res.ran == ["coverage"]


def test_the_settings_dir_is_read_from_harness_settings_dir(tmp_path, hx, monkeypatch):
    repo = _sub_solution_repo(tmp_path)
    monkeypatch.setenv("HARNESS_SETTINGS_DIR", "config/harness")
    (repo / "config" / "harness").mkdir(parents=True)
    (repo / "config" / "harness" / "app.yml").write_text("version: 1\nsolution: aspnet-core/App.sln\nnot_a_key: 1\n")
    res = _run_repo(repo, hx)
    assert res.ran == [] and any("app.yml did not load" in x for x in res.no_input)
    (repo / "config" / "harness" / "app.yml").write_text("version: 1\nsolution: aspnet-core/App.sln\n")
    assert _run_repo(repo, hx).ran == ["coverage"]
