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
