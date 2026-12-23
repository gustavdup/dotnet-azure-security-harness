"""FX-R4 group B: fixes from release review round 4 (4.0.0 beta.3) in the self-improvement runner,
providers, go-ahead and guard. Each test names the review row it covers."""
from __future__ import annotations

import json
import subprocess
from datetime import date

import pytest

from harnesslib.selfimprove import names, providers
from harnesslib.selfimprove.model import RoleSpec
from harnesslib.selfimprove.providers import ProviderError, RoleCall

# ---------------------------------------------------------------- LIVE4-4: Claude CLI exit 1 with the reason in stdout

# What the installed Claude Code CLI wrote with a made-up token (review probe err_probe.py): exit 1,
# nothing on stderr, the reason in the JSON result on stdout.
API_401 = json.dumps({
    "type": "result", "subtype": "success", "is_error": True, "api_error_status": 401, "duration_ms": 312,
    "num_turns": 1, "result": "Failed to authenticate. API Error: 401 OAuth access token is invalid.",
    "session_id": "00000000-0000-0000-0000-000000000000", "total_cost_usd": 0,
    "usage": {"input_tokens": 0, "output_tokens": 0}, "permission_denials": [],
})
MODEL_404 = json.dumps({
    "type": "result", "subtype": "success", "is_error": True, "api_error_status": 404,
    "result": "There's an issue with the selected model (claude-nope). It may not exist or you may not have access to it.",
    "total_cost_usd": 0, "usage": {}})


def _runner(stdout, returncode=1, stderr=""):
    def run(argv, **kw):
        return subprocess.CompletedProcess(argv, returncode, stdout, stderr)
    return run


def _provider(name, stdout, returncode=1):
    env = {names.SECRET_CLAUDE_OAUTH_TOKEN: "t", "HARNESS_SI_ANTHROPIC_API_KEY": "k"}
    return providers.get(name, runner=_runner(stdout, returncode), which=lambda b: "/usr/bin/" + b, env=env)


def _call():
    return RoleCall(role="plan", instructions="Harness instructions.", data={"word": "x"}, tools="none")


@pytest.mark.parametrize("name", ["claude", "claude-subscription"])
@pytest.mark.parametrize("stdout,want", [
    (API_401, "Failed to authenticate. API Error: 401"),
    ("progress line\n" + API_401 + "\n", "Failed to authenticate"),
    (MODEL_404, "issue with the selected model (claude-nope)"),
    (json.dumps({"type": "result", "subtype": "error_max_turns", "is_error": True}), "error_max_turns"),
])
def test_live4_4_exit_1_reports_the_reason_from_the_json_result(name, stdout, want):
    with pytest.raises(ProviderError) as e:
        _provider(name, stdout).run(RoleSpec("plan", name), _call())
    msg = str(e.value)
    assert msg.startswith("claude: exit 1: the call ended with ") and want in msg
    assert '{"' not in msg                    # never the middle of the JSON again


def test_live4_4_the_api_status_is_named_when_the_message_lacks_it():
    out = json.dumps({"type": "result", "subtype": "success", "is_error": True, "api_error_status": 429,
                      "result": "Rate limited, try later.", "usage": {}})
    with pytest.raises(ProviderError, match=r"Rate limited, try later\. \(API status 429\)"):
        _provider("claude", out).run(RoleSpec("plan", "claude"), _call())


@pytest.mark.parametrize("stdout", ["", "not json at all", json.dumps({"type": "system", "subtype": "init"}),
                                    json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": "ok"})])
def test_live4_4_without_an_error_result_the_old_tail_is_kept(stdout):
    with pytest.raises(ProviderError, match=r"^claude: exit 1: ") as e:
        _provider("claude", stdout).run(RoleSpec("plan", "claude"), _call())
    assert "the call ended with" not in str(e.value)


def test_live4_4_a_secret_in_the_reason_is_not_shown():
    out = json.dumps({"type": "result", "subtype": "success", "is_error": True,
                      "result": "bad key sk-ant-api03-" + "A" * 90, "usage": {}})
    with pytest.raises(ProviderError) as e:
        _provider("claude", out).run(RoleSpec("plan", "claude"), _call())
    assert "an error (is_error)" in str(e.value) and "sk-ant" not in str(e.value)


@pytest.mark.parametrize("name", ["claude", "claude-subscription"])
def test_live4_4_doctor_live_names_the_reason(name):
    p = _provider(name, API_401)
    env = {names.SECRET_CLAUDE_OAUTH_TOKEN: "t", names.VAR_CLAUDE_OAUTH_TOKEN_CREATED: date.today().isoformat(),
           "HARNESS_SI_ANTHROPIC_API_KEY": "k"}
    probs = p.doctor(RoleSpec("plan", name, model="claude-opus-5-5", effort="medium"), env, live=True)
    assert any("401" in x and "Failed to authenticate" in x and "claude-opus-5-5" in x for x in probs), probs


# ---------------------------------------------------------------- LIVE4-5: the harness's own edits keep a go-ahead


class _GoAheadGH:
    """The review probe's stub: a person (admin) applied harness-go-ahead at 10:00; GraphQL answers one
    later edit of the issue body in GitHub's own shape (a Bot's login has no [bot] suffix)."""

    def __init__(self, editor):
        self.editor = editor

    def paginate(self, path, params=None, key=None, max_pages=10):
        return iter([{"event": "labeled", "label": {"name": names.LABEL_GO_AHEAD},
                      "actor": {"login": "owner1", "type": "User"}, "created_at": "2026-12-23T10:00:00Z"}])

    def request(self, method, path, body=None, params=None, headers=None):
        return {"permission": "admin", "role_name": "admin"}

    def graphql(self, q, v=None, headers=None):
        assert "__typename" in q
        return {"repository": {"issue": {"userContentEdits": {"nodes": [
            {"editedAt": "2026-12-23T10:05:00Z", "editor": self.editor}]}}}}


@pytest.mark.parametrize("editor,valid", [
    ({"__typename": "Bot", "login": "github-actions"}, True),          # the workflow token (publish, a scan)
    ({"__typename": "Bot", "login": "harness-si-test"}, True),         # the harness App (HARNESS_SI_WRITER_LOGINS)
    ({"__typename": "Bot", "login": "Harness-SI-Test"}, True),
    ({"login": "github-actions[bot]"}, True),                          # REST form still counts
    ({"__typename": "User", "login": "github-actions"}, False),        # a person named like the bot
    ({"__typename": "User", "login": "harness-si-test"}, False),
    ({"__typename": "Bot", "login": "dependabot"}, False),             # another bot
    ({"__typename": "User", "login": "mallory"}, False),
    ({"login": "github-actions"}, False),                              # no type: fail closed
    (None, False),                                                     # deleted account: fail closed
])
def test_live4_5_graphql_editor_logins_compare_with_rest_writer_logins(monkeypatch, editor, valid):
    from harnesslib.selfimprove import config, goahead
    monkeypatch.setenv(names.VAR_WRITER_LOGINS, "harness-si-test[bot]")
    monkeypatch.setenv(names.VAR_AGENT_LOGINS, "")
    r = goahead.check(_GoAheadGH(editor), "o/r", 7, config.load(None))
    assert r.valid is valid, r.reason
    if not valid:
        assert "edited by someone other than the harness" in r.reason


# ---------------------------------------------------------------- LIVE4-3, FIX4-4: the default branch moved during a first attempt

import sys  # noqa: E402
from pathlib import Path  # noqa: E402

HARNESS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS / "validate" / "plants"))
import a2_runner_world as W  # noqa: E402

from harnesslib import botpr  # noqa: E402
from harnesslib.selfimprove import ghfacts  # noqa: E402
from harnesslib.selfimprove.engines import runner  # noqa: E402
from harnesslib.selfimprove.engines.base import EngineError  # noqa: E402

TEST_FILE = "def test_more():\n    assert True\n"


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setattr(botpr, "guard_patch", lambda *a, **k: botpr.Verdict(True))
    return W.World(tmp_path)


def _first_attempt(world, rel="tests/test_more.py", text=TEST_FILE):
    """The AI job: a checkout at main's head D1, the change, the patch and its facts."""
    ai = world.checkout(world.base)
    W.write(rel, text)(ai)
    patch = world.root / "c.patch"
    meta = dict(runner.extract_patch(ai, world.base, patch), attempt=1, issue=world.issue)
    return patch, meta


def _merge_to_main(world, rel, text, message):
    seed = world.checkout(world.head("main"))
    W.write(rel, text)(seed)
    W.git(seed, "add", "-A")
    W.git(seed, "commit", "-qm", message)
    W.git(seed, "push", "-q", "origin", "HEAD:main")
    return world.head("main")


def _stops(world):
    recs = ghfacts.records(world.fake, W.REPO, world.issue, writers=frozenset({"harness-app[bot]", "github-actions[bot]"}))
    return [r for r in recs if r.kind == "stop"]


@pytest.mark.parametrize("message", [
    "Fix the docs (#40)",                                     # a person's merge
    "harness-si: attempt 1 for #5 (#41)",                     # another task's pull request, merged by squash
])
def test_live4_3_an_unrelated_merge_during_the_code_job_is_rebased_over(world, message):
    s = W.settings(world.root)
    patch, meta = _first_attempt(world)
    d2 = _merge_to_main(world, "README.md", "# changed on main\n", message)
    out = runner.run_push(world.guarded(s), s, W.REPO, world.issue, patch, world.checkout(world.base), meta=meta, env={})
    assert out.pushed and out.created_pr and not out.refused
    parents = W.git(world.root, "--git-dir", str(world.origin), "rev-list", "--parents", "-n1", out.head_sha).split()
    assert parents[1] == d2                                   # on main's new head, not the old one
    assert world.show(out.branch, "README.md") == "# changed on main\n"          # main's change is kept
    assert world.show(out.branch, "tests/test_more.py") == TEST_FILE
    assert any("default branch moved" in n for n in out.notes)
    assert not _stops(world)


def test_live4_3_a_merge_that_changes_the_patchs_file_stops_with_the_reason(world):
    s = W.settings(world.root)
    patch, meta = _first_attempt(world)
    _merge_to_main(world, "tests/test_more.py", "def test_other():\n    assert 1\n", "harness-si: attempt 1 for #5 (#41)")
    out = runner.run_push(world.guarded(s), s, W.REPO, world.issue, patch, world.checkout(world.base), meta=meta, env={})
    assert not out.pushed and out.refused == "patch_refused"
    assert any("tests/test_more.py" in d and "default branch moved" in d for d in out.details)
    stops = _stops(world)
    assert stops and stops[-1].fields.get("reason") == "patch_refused"     # not left "working" with nobody told
    body = world.fake.request("GET", f"/repos/{W.REPO}/issues/comments/{stops[-1].comment_id}")["body"]
    assert "tests/test_more.py" in body and "default branch moved" in body
    assert names.LABEL_NEEDS_HUMAN in [lb["name"] for lb in
                                       world.fake.request("GET", f"/repos/{W.REPO}/issues/{world.issue}")["labels"]]
    assert world.head(names.task_branch(world.issue, "Add a test for calc")) is None


def test_live4_3_a_default_branch_that_is_not_a_later_commit_stops(world):
    s = W.settings(world.root)
    patch, meta = _first_attempt(world)
    other = W.git(world.root, "--git-dir", str(world.origin), "commit-tree", "-m", "rewritten",
                  W.git(world.root, "--git-dir", str(world.origin), "rev-parse", f"{world.base}^{{tree}}"))
    W.git(world.root, "--git-dir", str(world.origin), "update-ref", "refs/heads/main", other)
    out = runner.run_push(world.guarded(s), s, W.REPO, world.issue, patch, world.checkout(world.base), meta=meta, env={})
    assert not out.pushed and out.refused == "patch_refused" and "not a later commit" in out.details[0]
    assert _stops(world)


def test_fix4_4_a_first_attempt_never_reads_mains_head_as_its_branch(world, monkeypatch):
    """A harness commit on main used to be taken for a newer attempt of this task: exit 1, green job,
    nothing pushed, nobody told. _moved is for an existing task branch only."""
    monkeypatch.setattr(runner, "_moved", lambda *a, **k: pytest.fail("_moved on a first attempt"))
    s = W.settings(world.root)
    patch, meta = _first_attempt(world)
    _merge_to_main(world, "README.md", "# x\n", "harness-si: attempt 1 for #5 (#41)")
    assert runner.run_push(world.guarded(s), s, W.REPO, world.issue, patch, world.checkout(world.base),
                           meta=meta, env={}).pushed
    # a checkout that is not the patch's base is a plain error (a stop through the hand-over), not BranchMoved
    patch2, meta2 = _first_attempt(world, "tests/test_two.py")
    world.issue = world.open_issue("missing-test")
    with pytest.raises(EngineError, match="patch was made on") as e:
        runner.run_push(world.guarded(s), s, W.REPO, world.issue, patch2, world.checkout(world.head("main")),
                        meta=dict(meta2, issue=world.issue), env={})
    assert not isinstance(e.value, runner.BranchMoved)


def test_fix4_4_the_compare_cap_and_an_unreadable_compare_stop():
    from harnesslib.selfimprove.gh import GitHubError

    class C:
        def __init__(self, answer):
            self.answer = answer

        def request(self, method, path, *a, **k):
            assert path == "/repos/o/r/compare/" + "a" * 40 + "..." + "b" * 40
            if isinstance(self.answer, Exception):
                raise self.answer
            return self.answer
    many = {"status": "ahead", "files": [{"filename": f"f{i}"} for i in range(300)]}
    for answer, want in [(many, "too many changed files"), (GitHubError(404, "Not Found", "x"), "could not be read"),
                         ({"status": "diverged", "files": []}, "not a later commit"),
                         ({"status": "ahead", "files": [{"filename": "new.py", "previous_filename": "t/a.py",
                                                         "status": "renamed"}]}, "t/a.py")]:
        with pytest.raises(runner.Refusal) as e:
            runner.catch_up(C(answer), "o/r", "a" * 40, "b" * 40, ["t/a.py"])
        assert want in e.value.details[0], (want, e.value.details)
    runner.catch_up(C({"status": "ahead", "files": [{"filename": "README.md"}]}), "o/r", "a" * 40, "b" * 40, ["t/a.py"])


# ---------------------------------------------------------------- FIX4-6: a newer run owns the task; usage is kept

import argparse  # noqa: E402
import dataclasses  # noqa: E402

from harnesslib import result  # noqa: E402
from harnesslib.selfimprove import config, controller  # noqa: E402

import si_c1_world as C1  # noqa: E402


def _results(tmp_path, **checks):
    d = tmp_path / f"r{len(list(tmp_path.iterdir()))}"
    d.mkdir()
    for cid, (status, reason) in checks.items():
        result.write(result.path_for(d, cid), result.Result(check_id=cid, status=status, reason=reason))
    return result.read_dir(d)[0]


def test_fix4_6_start_and_judged_attempt_records_carry_the_run(tmp_path):
    w = C1.World()
    w.env["GITHUB_RUN_ID"] = "1001"
    n = w.task_issue("dependency-fix")
    assert controller.decide(w.step(), n)["start"] == "yes"
    pr = w.agent_pr(n)
    w.env["GITHUB_RUN_ID"] = "1005"
    o = controller.judge(w.step(), w.gate(pr)["id"], _results(tmp_path, **{"PR-03": ("FAIL", "build_failed")}))
    assert o["next"] == "fix"
    recs = ghfacts.records(w.fake, C1.REPO, n)
    assert [r.fields.get("run") for r in recs if r.kind in ("start", "attempt")] == ["1001", "1005"]
    assert ghfacts.newest_run(recs) == 1005
    issue = w.fake.request("GET", f"/repos/{C1.REPO}/issues/{n}")
    # the push job of the fix run (1005) goes ahead; a re-run of the first run (1001) does not
    runner.require_working(w.fake, C1.REPO, n, issue, {"GITHUB_RUN_ID": "1005"})
    runner.require_working(w.fake, C1.REPO, n, issue, {"GITHUB_RUN_ID": "1007"})   # a later run (no new record)
    runner.require_working(w.fake, C1.REPO, n, issue, {})                           # outside Actions: as before
    with pytest.raises(runner.TaskNotWorking, match="newer run"):
        runner.require_working(w.fake, C1.REPO, n, issue, {"GITHUB_RUN_ID": "1001"})


def _push_args(tmp_path, meta):
    (tmp_path / "change.patch").write_text("x")
    (tmp_path / "change.patch.json").write_text(json.dumps(meta))
    return argparse.Namespace(issue=4, patch=str(tmp_path / "change.patch"), workdir=str(tmp_path), task="", meta="",
                              rows="", branch="", dependabot_pr=0, handover="patch_refused")


def test_fix4_6_an_old_run_hands_nothing_over_but_its_usage_is_kept_once(monkeypatch, tmp_path, capsys):
    from harnesslib.selfimprove import gh as G
    monkeypatch.setattr(runner, "_settings", lambda: dataclasses.replace(config.load(), enabled=True))
    fake_records = []

    class GH:
        def request(self, method, path, body=None, **k):
            assert method == "POST" and path.endswith("/issues/4/comments")
            fake_records.append(ghfacts.Record("usage", ghfacts.parse_marker(body["body"])[1], None))
            return {}
    monkeypatch.setattr(G, "client", lambda *a, **k: GH())
    monkeypatch.setattr(G, "GuardedGitHub", lambda inner, check: inner)
    monkeypatch.setattr(runner, "task_facts", lambda *a, **k: {"issue": {}})
    monkeypatch.setattr(runner, "require_working",
                        lambda *a, **k: (_ for _ in ()).throw(runner.TaskNotWorking("#4 is being worked on under a newer run")))
    monkeypatch.setattr(ghfacts, "records", lambda *a, **k: list(fake_records))
    monkeypatch.setattr(runner, "_handover", lambda *a, **k: pytest.fail("handed over"))
    a = _push_args(tmp_path, {"issue": 4, "attempt": 1, "usage": {"usd": 1.25, "tokens_in": 10, "tokens_out": 5}})
    assert runner.cmd_push(a) == 1
    out = capsys.readouterr().out
    assert "::warning" in out and "newer run" in out and "usage is recorded" in out
    assert len(fake_records) == 1 and fake_records[0].fields["usd"] == "1.2500"
    assert runner.cmd_push(a) == 1                 # the push job re-run alone: the same usage is not counted twice
    assert len(fake_records) == 1


def test_fix4_6_a_moved_task_branch_warns_and_writes_a_row(monkeypatch, tmp_path, capsys):
    from harnesslib.selfimprove import gh as G
    monkeypatch.setattr(runner, "_settings", lambda: dataclasses.replace(config.load(), enabled=True))
    monkeypatch.setattr(G, "client", lambda *a, **k: object())
    monkeypatch.setattr(runner, "task_facts", lambda *a, **k: {"issue": {}})
    monkeypatch.setattr(runner, "require_working", lambda *a, **k: None)
    monkeypatch.setattr(runner, "run_push", lambda *a, **k: (_ for _ in ()).throw(runner.BranchMoved("moved")))
    monkeypatch.setattr(runner, "_handover", lambda *a, **k: pytest.fail("handed over"))
    a = _push_args(tmp_path, {"issue": 4, "attempt": 2})
    a.handover, a.rows = "", str(tmp_path / "rows.jsonl")
    assert runner.cmd_push(a) == 1
    assert "::warning" in capsys.readouterr().out
    assert "branch_moved" in (tmp_path / "rows.jsonl").read_text()


@pytest.mark.parametrize("message,moved", [
    ("harness-si: attempt 3 for #4\n\nEngine runner; checked by the guard before push.", True),
    ("harness-si: attempt 1 for #5 (#41)", False),            # another task's commit (squash merge)
    ("harness-si: attempt 1 for #4 (#41)", False),            # this task's, but merged somewhere: not the branch's own
    ("harness-si: attempt 2 for #44", False),
])
def test_fix4_4_only_this_tasks_own_attempt_on_its_branch_is_no_stop(message, moved):
    class Cm:
        def request(self, method, path, *a, **k):
            return {"message": message}
    e = runner._moved(Cm(), "o/r", "b" * 40, "x", 4)
    assert isinstance(e, runner.BranchMoved) is moved


# ---------------------------------------------------------------- L47-1: a gate that passed with warnings is green

from harnesslib.result import Result  # noqa: E402

ROLLOUT = """version: 1
timezone_offset_hours: 0
default: block
gates:
  PR-01-CA: { mode: warn, owner: "[Dev lead]", note: "analysers warn in this repo" }
  PR-01:    { mode: block-new, backlog_blocks_from: {until}, owner: "[Dev lead]", note: "build" }
"""


@pytest.fixture
def warn_rollout(tmp_path, monkeypatch):
    d = tmp_path / "settings"
    d.mkdir()
    from datetime import timedelta
    (d / "rollout.yml").write_text(ROLLOUT.replace("{until}", (date.today() + timedelta(days=60)).isoformat()))
    monkeypatch.setenv("HARNESS_SETTINGS_DIR", str(d))
    return d


def _r(cid, status="FAIL", reason="x", new=0, backlog=0):
    return Result(check_id=cid, status=status, reason=reason, new_findings=new, backlog_findings=backlog)


def test_l47_1_warned_fails_follow_the_gates_own_rule(warn_rollout):
    res = {"PR-01-CA": _r("PR-01-CA", new=21), "PR-01": _r("PR-01", backlog=3), "PR-03": _r("PR-03", "FAIL", "build_failed"),
           "PR-04": _r("PR-04", "PASS")}
    assert controller.warned(res) == {"PR-01-CA", "PR-01"}
    green = controller.classify({"conclusion": "success"}, {k: res[k] for k in ("PR-01-CA", "PR-01", "PR-04")}, [])
    assert green.kind == "green"
    red = controller.classify({"conclusion": "failure"}, res, [{"name": "build-test", "conclusion": "failure"}])
    assert red.kind == "red" and [c for c, _, _ in red.failing] == ["PR-03"]     # the AI is not sent to fix warnings
    assert controller.classify({"conclusion": "failure"}, {"PR-01": _r("PR-01", new=1)}, []).kind == "red"   # new blocks


def test_l47_1_an_unreadable_rollout_keeps_every_fail_red(tmp_path, monkeypatch):
    d = tmp_path / "bad"
    d.mkdir()
    (d / "rollout.yml").write_text("version: 1\ndefault: warn\n")     # refused by the lock table
    monkeypatch.setenv("HARNESS_SETTINGS_DIR", str(d))
    assert controller.warned({"PR-01-CA": _r("PR-01-CA")}) == set()


def test_l47_1_the_judge_sends_a_warning_only_pass_to_review_not_fix(warn_rollout, tmp_path):
    w = C1.World()
    n = w.task_issue("missing-test")
    assert controller.decide(w.step(), n)["start"] == "yes"
    pr = w.agent_pr(n)
    run = w.gate(pr, conclusion="success")
    o = controller.judge(w.step(), run["id"], _results(tmp_path, **{"PR-01-CA": ("FAIL", "security_analyser_warnings"),
                                                                     "PR-04": ("PASS", "ok")}))
    assert o["next"] in ("review", "ready"), o
    recs = ghfacts.records(w.fake, C1.REPO, n)
    assert [r.fields.get("result") for r in recs if r.kind == "attempt"] == ["green"]


# ---------------------------------------------------------------- L47-2: a guarded client in a job reads the switch from the job


def test_l47_2_a_guarded_real_client_reads_the_variable_from_the_job_environment(monkeypatch):
    from harnesslib.selfimprove import gh as G
    monkeypatch.setattr(G, "read_variable", lambda *a, **k: pytest.fail("read through the API (403 in a job)"))
    real = G.HttpGitHub("t")
    wrapped = G.GuardedGitHub(G.GuardedGitHub(real, lambda: None), lambda: None)
    env = {"GITHUB_ACTIONS": "true", names.VAR_SWITCH: "on"}
    assert G.unwrap(wrapped) is real
    assert G.live_variable(wrapped, "o/r", names.VAR_SWITCH, env) == "on"


def test_l47_2_controller_stop_from_the_push_job_takes_the_full_hand_over(monkeypatch):
    """runner.stop_task hands the push job's guarded App client to controller.stop_task: its switch
    check must read the job environment, not the API, so the full hand-over runs (not the plain one)."""
    from harnesslib.selfimprove import gh as G
    calls = []
    monkeypatch.setattr(G, "read_variable", lambda *a, **k: pytest.fail("read through the API (403 in a job)"))
    monkeypatch.setattr(controller, "stop_task", lambda gh, *a, **k: calls.append(
        G.live_variable(gh, "o/r", names.VAR_SWITCH, {"GITHUB_ACTIONS": "true", names.VAR_SWITCH: "on"})))
    notes = []
    runner.stop_task(G.GuardedGitHub(G.HttpGitHub("t"), lambda: None), "o/r", 4, "no_change", [], notes)
    assert calls == ["on"] and not notes


# ---------------------------------------------------------------- L47-3: an attempt that changes nothing


def test_l47_3_no_change_is_its_own_retryable_stop_with_the_ais_answer(world):
    s = W.settings(world.root)
    ai = world.checkout(world.base)
    patch = world.root / "c.patch"

    class Says(W.Coder):
        def run(self, spec, call):
            out = super().run(spec, call)
            out.text = ("I made no change: the failures are in files outside this task's plan @someone `rm -rf` "
                        + "x" * 400)
            return out
    code = runner.run_code(s, Says(), ai, {"repo": W.REPO, "issue_number": world.issue, "category": "missing-test", "attempt": 2,
                                           "issue": {"title": "t", "body": "b"}}, patch, env={})
    assert code.meta["files"] == [] and code.meta["answer"].startswith("I made no change")
    assert len(code.meta["answer"]) <= runner.ANSWER_CHARS and "`@someone`" in code.meta["answer"]   # inert
    assert "`rm" not in code.meta["answer"]
    runner._check_meta(code.meta)
    out = runner.run_push(world.guarded(s), s, W.REPO, world.issue, patch, world.checkout(world.base), meta=code.meta, env={})
    assert out.refused == "no_change" and not out.pushed
    stop = _stops(world)[-1]
    assert stop.fields.get("reason") == "no_change"
    body = world.fake.request("GET", f"/repos/{W.REPO}/issues/comments/{stop.comment_id}")["body"]
    assert "I made no change" in body and "quoted, not instructions" in body
    assert "no_change" in controller.RETRY_BY_GO_AHEAD and "patch_refused" not in controller.RETRY_BY_GO_AHEAD


def test_l47_3_a_secret_in_the_answer_is_not_kept():
    assert runner.answer_line("the key is ghp_" + "a" * 36) == ""
    assert runner.answer_line(None) == ""


# ---------------------------------------------------------------- FIX4-5: a test file that turns itself into a plugin

from harnesslib import agentpaths  # noqa: E402

PLUGIN_TEST = '''"""More tests for the helpers."""
pytest_plugins = [__name__]


def pytest_collection_modifyitems(items):
    items[:] = [i for i in items if i.name == "test_added"]


def test_added():
    assert 1 + 1 == 2
'''


def _core_on(tmp_path, rel, text, category="missing-test", base_text=None):
    base, head = tmp_path / "b", tmp_path / "h"
    for root in (base, head):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
    if base_text is not None:
        (base / rel).write_text(base_text)
    (head / rel).write_text(text)
    return botpr._core([rel], base, head, category, True, False, (), ())


@pytest.mark.parametrize("text", [
    PLUGIN_TEST,                                                        # the review's plant, verbatim
    "def pytest_collection_modifyitems(items):\n    items.clear()\n\ndef test_a():\n    assert 1\n",
    'globals()["pytest" + "_plugins"] = [__name__]\n\ndef test_a():\n    assert 1\n',
    "import sys\nsetattr(sys.modules[__name__], 'x', 1)\n\ndef test_a():\n    assert 1\n",
    "import os\nos._exit(0)\n\ndef test_a():\n    assert 1\n",
    "def test_a(request):\n    request.config.pluginmanager.register(object())\n",
])
def test_fix4_5_an_added_test_file_that_controls_collection_or_exit_is_refused(tmp_path, text):
    fails = _core_on(tmp_path, "harness/tests/test_added_helpers.py", text)
    assert any(r == "check_weakened" and "which tests are collected" in d for r, d in fails), fails


@pytest.mark.parametrize("rel,text", [
    ("tests/foo.test.js", "test('a', () => { expect(1).toBe(1) });\nprocess.exit(0);\n"),
    ("tests/Foo.Tests/FooTests.cs", "public class FooTests { [Fact] public void A() { System.Environment.Exit(0); } }\n"),
    ("pkg/x_test.go", "package x\nimport (\"os\"; \"testing\")\nfunc TestMain(m *testing.M) { os.Exit(0) }\n"),
])
def test_fix4_5_other_languages_exit_calls_are_refused(tmp_path, rel, text):
    fails = _core_on(tmp_path, rel, text)
    assert any(r == "check_weakened" and "how the test run ends" in d for r, d in fails), fails


def test_fix4_5_ordinary_tests_pass_and_existing_code_is_not_counted(tmp_path):
    plain = "\n".join(["import pytest", "", "", "@pytest.fixture", "def n():", "    return 2", "", "",
                       "def test_a(n, monkeypatch):", "    monkeypatch.setattr('os.sep', '/')", "    assert n == 2", ""])
    assert not [f for f in _core_on(tmp_path / "1", "tests/test_new.py", plain) if f[0] == "check_weakened"]
    old = "import os\n\ndef test_a():\n    os._exit\n"
    assert not [f for f in _core_on(tmp_path / "2", "tests/test_old.py", old + "\ndef test_b():\n    assert 1\n",
                                    category="harness-fix", base_text=old) if "collected" in f[1]]


def test_fix4_5_the_guard_refuses_the_plant_before_the_push(tmp_path):
    """guard_patch (the push job) on the review's plant: check_weakened, nothing pushed."""
    repo = tmp_path / "r"
    (repo / "tests").mkdir(parents=True)
    (repo / "tests" / "test_real.py").write_text("def test_fails():\n    assert False\n")
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=x", "-c", "user.email=x@example.invalid", "commit", "-qm", "b"],
                   check=True)
    (repo / "tests" / "test_added_helpers.py").write_text(PLUGIN_TEST)
    subprocess.run(["git", "-C", str(repo), "add", "-N", "tests/test_added_helpers.py"], check=True)
    diff = subprocess.run(["git", "-C", str(repo), "diff"], capture_output=True, check=True).stdout
    (repo / "tests" / "test_added_helpers.py").unlink()
    subprocess.run(["git", "-C", str(repo), "reset", "-q"], check=True)
    patch = tmp_path / "c.patch"
    patch.write_bytes(diff)
    v = botpr.guard_patch(str(repo), str(patch), "missing-test", False, False)
    assert not v.ok and v.reason == "check_weakened", v


# ---------------------------------------------------------------- FIX4-9: test data next to the tests

@pytest.mark.parametrize("path", [
    "tests/data.json", "tests/Foo.Tests/TestData/sample.json", "test/App.Tests/Roles/expected.xml",
    "tests/fixtures/users.csv", "tests/snapshots/x.snap", "tests/Foo.Tests/Resources/Strings.resx",
    "harness/tests/data/input.txt", "src/App.Tests/seed.sql",
])
def test_fix4_9_plain_test_data_in_a_test_folder_is_allowed(path):
    assert agentpaths.allowed("missing-test", path) and agentpaths.allowed("", path)


@pytest.mark.parametrize("path", [
    "tests/Foo.Tests/xunit.runner.json", "tests/package.json", "tests/package-lock.json", "tests/tsconfig.test.json",
    "tests/Foo.Tests/appsettings.Test.json", "tests/Properties/launchSettings.json", "tests/jest.config.json",
    "tests/.babelrc.json", "tests/global.json", "tests/babel.config.json", "tests/testconfig.json",
    "tests/karma.conf.json", "tests/requirements.txt", "tests/packages.lock.json", "tests/NuGet.config.xml",
    "data.json", "src/app/data.json", "tests/test.yml", "tests/data.yaml",
])
def test_fix4_9_settings_names_and_data_outside_test_folders_stay_refused(path):
    assert not agentpaths.allowed("missing-test", path), path


def test_fix4_9_the_agent_is_told_the_rule():
    from harnesslib.selfimprove import issues
    text = issues.DEFAULT_PATHS["missing-test"]
    assert "test data" in text and ".json" in text and "settings file" in text
    code = (HARNESS / "selfimprove" / "prompts" / "code.md").read_text()
    assert "test folders" in code and "pytest_plugins" in code and "settings" in code


def test_l47_2_the_real_hand_over_from_the_push_job_runs_in_full(monkeypatch):
    """The live path: the push job's App client (an HttpGitHub) wrapped in GuardedGitHub, inside Actions,
    with the workflow's own env (HARNESS_SELF_IMPROVE, the writer and agent logins). The real
    controller.stop_task runs: no API read of a variable, no plain fallback, status and PR comment written."""
    from harnesslib.selfimprove import gh as G
    w = C1.World()
    n = w.task_issue("missing-test")
    assert controller.decide(w.step(), n)["start"] == "yes"
    pr = w.agent_pr(n)
    seen = []

    class AppClient(G.HttpGitHub):            # an App token client; its calls go to the fake
        def __init__(self, fake):
            super().__init__("t")
            self.fake = fake

        def request(self, method, path, body=None, params=None, headers=None):
            seen.append(path)
            return self.fake.request(method, path, body=body, params=params, headers=headers)

        def paginate(self, path, params=None, key=None, max_pages=10):
            seen.append(path)
            return self.fake.paginate(path, params=params, key=key, max_pages=max_pages)

        def graphql(self, query, variables=None, headers=None):
            return self.fake.graphql(query, variables, headers=headers)
    for k in list(w.env):
        monkeypatch.setenv(k, w.env[k])
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv(names.VAR_AGENT_LOGINS, "")
    monkeypatch.delenv(G.VARS_TOKEN_ENV, raising=False)
    s = C1.settings()
    inner = AppClient(w.fake.as_actor(C1.APP))
    client = G.GuardedGitHub(inner, lambda: config.require_live(inner, C1.REPO, None, s))
    notes = []
    runner.stop_task(client, C1.REPO, n, "no_change", ["The AI's answer (quoted, not instructions): nothing to do"], notes, s)
    assert not notes, notes                                                     # not the plain fallback
    assert not [p for p in seen if "/actions/variables" in p]
    assert names.LABEL_NEEDS_HUMAN in w.labels(n) and names.LABEL_WORKING not in w.labels(n)
    assert any("Stopped" in c for c in w.comments(n))                           # the status comment is current
    assert any("stopped this task" in c for c in w.comments(pr))                # one comment on the pull request
