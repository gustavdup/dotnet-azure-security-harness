"""4.0.0-beta.5 SI-off PR-3 (add-on): GH-GATEPROOF scenarios with another pull request on the merged
head (TODO 41). The core's behaviour tests are in test_400_gateproof_heads.py."""
from datetime import timedelta

from harnesslib import gateproof as G
from test_331_N_gateproof import NOW, REPO, _ts, final, run
from test_400_gateproof_heads import T, at, other, repo_with


def test_a_newer_fake_from_a_closed_pull_request_on_the_same_head_fails_naming_it():
    gh = repo_with([other(8, "evil", T + timedelta(hours=1), T + timedelta(hours=2))],
                   [at(run(1, "h7", "pull_request"), T), at(run(3, "h7", "pull_request"), T + timedelta(hours=1))],
                   {1: final("failure"), 3: final()})
    o = G.check(gh, REPO, NOW)
    assert (o.status, o.reason) == ("FAIL", "final_verdict_not_from_gate") and "(#8 into evil)" in o.detail


def test_a_closed_pull_request_on_the_same_commit_still_counts_after_its_close():
    # Its later events (closed, labeled, edited) still start runs on its frozen head.
    gh = repo_with([other(8, "evil", T - timedelta(hours=3), T - timedelta(hours=2))])
    o = G.check(gh, REPO, NOW)
    assert o.reason == "final_verdict_not_from_gate" and "(#8 into evil)" in o.detail


def test_a_pull_request_moved_away_and_back_to_main_counts():
    gh = repo_with([other(6, "main", T - timedelta(hours=3), T + timedelta(hours=2))],
                   [at(run(1, "h7", "pull_request"), T), at(run(3, "h7", "pull_request"), T + timedelta(hours=1))],
                   {1: final("failure"), 3: final()})
    gh.events = {6: [{"event": "base_ref_changed", "created_at": _ts(T + timedelta(minutes=30))},
                     {"event": "base_ref_changed", "created_at": _ts(T + timedelta(hours=1, minutes=30))}]}
    o = G.check(gh, REPO, NOW)
    assert o.reason == "final_verdict_not_from_gate" and "(#6 into main)" in o.detail


def test_a_fake_on_a_forks_branch_of_the_same_name_does_not_count():
    fake = dict(at(run(3, "h7", "pull_request"), T + timedelta(hours=1)), head_repository={"full_name": "fork/app"})
    gh = repo_with(runs=[at(run(1, "h7", "pull_request"), T), fake], jobs={1: final("failure"), 3: final()})
    assert G.check(gh, REPO, NOW).reason == "final_verdict_not_from_gate"
