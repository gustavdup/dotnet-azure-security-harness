"""4.0.0 integration (INT-A): HX-BOTPR recognises L1's rollback pull request (GitHub's revert of a
merged agent pull request, opened by the harness after a person's si-rollback label) only when every
fact proves it: the harness writer identity, the revert branch, the harness's own rollback record on
the task naming this pull request, and a change that is exactly the inverse of the merge commit.
Anything short of that is judged as an agent change (a revert that deletes tests fails, as before)."""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import sys
from pathlib import Path

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
sys.path.insert(0, str(HARNESS / "validate" / "plants"))
sys.path.insert(0, str(HARNESS / "validate" / "plants" / "fakegh"))
import fakeapi  # noqa: E402
import g1_botpr as G  # noqa: E402

from harnesslib import botpr, result  # noqa: E402
from harnesslib.selfimprove import names, outcomes  # noqa: E402

TESTS = "tests/App.Tests/AppTests.cs"
BASE = {TESTS: "public class AppTests {\n  [Fact] public void A() {}\n}\n", ".harness/rollout.yml": "version: 1\ndefault: block\n"}
AGENT = {TESTS: "public class AppTests {\n  [Fact] public void A() {}\n  [Fact] public void B() {}\n}\n"}


def _world(tmp, *, record=True, extra_edit=None, author=G.AGENT_APP, branch=None, writers=G.AGENT_APP, record_revert=None):
    repo = tmp / "repo"
    before, merged = G.make_repo(repo, BASE, AGENT)            # the agent's change, merged (squash) on main
    G.git(repo, "revert", "--no-edit", merged)                 # GitHub's revert pull request
    if extra_edit:
        G.write_files(repo, extra_edit)
        G.git(repo, "add", "-A")
        G.git(repo, "commit", "-q", "-m", "and one more thing")
    head = G.git(repo, "rev-parse", "HEAD")
    state = tmp / "gh.json"
    f, n, issue, _ = G.make_fake(ROOT, state, author=G.AGENT_APP, head_ref="harness-si/1-add-test", category="missing-test")
    f = fakeapi.FakeGitHub.load(state)
    pr = f.repo(G.REPO)["pulls"][str(n)]
    pr.update(merged=True, state="closed", merge_commit_sha=merged)
    ref = branch or f"revert-{n}-harness-si/1-add-test"
    body = outcomes.REVERT_MARK.format(pr=n, issue=issue) + "\nReverts #%d.\n" % n
    rev = f.as_actor(author).request("POST", f"/repos/{G.REPO}/pulls", {"title": f"Revert #{n}", "head": ref, "base": "main",
                                                                         "body": body})["number"]
    f.repo(G.REPO)["pulls"][str(rev)]["commits"] = [{"sha": head, "author": {"login": author}, "committer": {"login": "web-flow"}}]
    if record:
        f.as_actor(G.HARNESS_BOT).request("POST", f"/repos/{G.REPO}/issues/{issue}/comments", {
            "body": outcomes.marker("rollback", pr=n, revert=record_revert or rev, by=G.PERSON) + "\nrolled back"})
    f.path = state
    f.save()
    ev = tmp / "event.json"
    e = G.event(rev, author, "Bot", ref, merged, head, body)
    ev.write_text(json.dumps(e))
    results = tmp / "results"
    with G.env({"HARNESS_HOME": ROOT / "harness", "HARNESS_REPO_ROOT": repo, "HARNESS_RESULTS_DIR": results,
                "HARNESS_SI_FAKEGH": state, "GITHUB_REPOSITORY": G.REPO, "HARNESS_CENTRAL": "0",
                "HARNESS_AGENT_LOGINS": G.AGENT_APP, "GITHUB_EVENT_PATH": ev, "GITHUB_ACTIONS": "false",
                "HARNESS_SETTINGS_DIR": repo / ".harness", "HARNESS_SI_WRITER_LOGINS": writers}):
        with contextlib.redirect_stdout(io.StringIO()):
            botpr.main(argparse.Namespace(base_ref=merged, event_path=str(ev)))
    r = result.read(result.path_for(results, botpr.CHECK_ID))
    return r.status, r.reason, r.detail


def test_a_proven_rollback_passes_and_says_a_person_reviews_it(tmp_path):
    s, r, d = _world(tmp_path)
    assert (s, r) == ("PASS", ""), d
    assert "rollback of agent pull request" in d and "a person reviews and merges it" in d


def test_without_the_harness_rollback_record_it_is_an_agent_change(tmp_path):
    s, r, d = _world(tmp_path, record=False)
    assert s == "FAIL", (s, r, d)                       # judged as an agent change (no task: strictest set)
    assert "no harness rollback record" in d


def test_a_record_for_another_revert_does_not_count(tmp_path):
    s, _r, d = _world(tmp_path, record_revert=999)
    assert s == "FAIL" and "no harness rollback record" in d


def test_a_revert_with_anything_else_in_it_is_judged(tmp_path):
    s, _r, d = _world(tmp_path, extra_edit={"src/App/Extra.cs": "class Extra {}\n"})
    assert s == "FAIL" and "not exactly the revert" in d, d


def test_the_marker_from_an_identity_that_is_not_the_harness_proves_nothing(tmp_path):
    s, _r, d = _world(tmp_path, author="other-bot[bot]")
    assert s == "FAIL" and "not opened by the harness" in d, d


def test_the_revert_must_be_on_githubs_revert_branch(tmp_path):
    s, _r, d = _world(tmp_path, branch="feature/revert-it")
    assert s == "FAIL" and "revert branch" in d, d


def test_the_marker_matches_l1s(tmp_path):
    assert botpr._REVERT_MARK.fullmatch(outcomes.REVERT_MARK.format(pr=12, issue=7)).groups() == ("12", "7")
    assert names.LABEL_ROLLBACK == "si-rollback"


def test_startup_smoke_and_drills_are_agent_locked():
    from harnesslib import agentpaths
    for p in ("test/HarnessSample.StartupSmokeTests/HarnessStartupSmoke.cs", "App.StartupSmokeTests/SmokeSetup.cs",
              "fixture-app/test/Fixture.StartupSmokeTests/App.StartupSmokeTests.csproj",
              "harness/lib/harnesslib/startup.py", "harness/templates/tests/StartupSmokeTests/HarnessStartupSmoke.cs",
              "harness/validate/live/drills.sh", "harness/validate/live/drill_judge.py"):
        assert agentpaths.is_locked(p), p
    assert not agentpaths.is_locked("test/App.Tests/StartupTests.cs")
