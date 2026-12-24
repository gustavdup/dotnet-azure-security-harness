"""GH-GATEPROOF (core): which gate runs count for a merged pull request when its head is shared
(4.0.0-beta.5, TODO 41 and 42). Behaviour only; the scenario plants live with the add-on."""
from datetime import timedelta

from harnesslib import gateproof as G
from test_331_N_gateproof import HEAD_REF, NOW, REPO, _ts, final, good_repo, pr, run

MERGED = NOW - timedelta(hours=5)
T = MERGED - timedelta(hours=10)        # the merged pull request's gate run


def other(num, base, opened, closed=None, ref=HEAD_REF, owner="acme", sha="h7"):
    """Another pull request from the head (owner:ref) into base; sha: its head (frozen at close)."""
    return {"number": num, "head": {"sha": sha, "ref": ref, "label": f"{owner}:{ref}", "repo": {"full_name": f"{owner}/app"}},
            "base": {"ref": base}, "created_at": _ts(opened), "closed_at": _ts(closed) if closed else None}


def at(r, when, prs=()):
    r["created_at"] = _ts(when)
    r["pull_requests"] = [{"number": n, "base": {"ref": b}} for n, b in prs]
    return r


def repo_with(siblings=(), runs=None, jobs=None):
    gh = good_repo()
    gh.siblings = list(siblings)
    gh.runs["h7"] = runs if runs is not None else [at(run(1, "h7", "pull_request"), T)]
    gh.jobs = jobs or {1: final()}
    return gh


def test_only_runs_on_the_pull_requests_own_head_branch_and_repository_count():
    for change in ({"head_branch": "copy"}, {"head_repository": {"full_name": "other/app"}}, {"head_repository": None}):
        extra = dict(at(run(3, "h7", "pull_request"), T + timedelta(hours=1)), **change)
        gh = repo_with(runs=[at(run(1, "h7", "pull_request"), T), extra], jobs={1: final("failure"), 3: final()})
        o = G.check(gh, REPO, NOW)
        assert (o.status, o.reason) == ("FAIL", "final_verdict_not_from_gate") and "failed" in o.detail, change
        gh.runs["h7"] = [extra]
        assert "made on another branch or repository" in G.check(gh, REPO, NOW).detail, change
    gh = repo_with(runs=[dict(at(run(1, "h7", "pull_request"), T), head_repository={"full_name": REPO.upper()})])
    assert G.check(gh, REPO, NOW).status == "PASS"


def test_another_pull_request_from_the_head_created_before_the_deciding_run_fails_naming_it():
    for closed in (None, T + timedelta(hours=1)):
        gh = repo_with([other(8, "staging", T - timedelta(hours=1), closed)])
        o = G.check(gh, REPO, NOW)
        assert (o.status, o.reason) == ("FAIL", "final_verdict_not_from_gate") and "(#8 into staging)" in o.detail, closed


def test_another_pull_request_from_the_head_created_after_the_deciding_run_passes():
    for closed in (None, T + timedelta(hours=2)):
        gh = repo_with([other(8, "staging", T + timedelta(minutes=1), closed)])
        assert G.check(gh, REPO, NOW).status == "PASS", closed


def test_a_closed_pull_request_with_another_head_commit_counts_only_up_to_its_close():
    long_ago = T - timedelta(days=200)
    gh = repo_with([other(8, "staging", long_ago, long_ago + timedelta(days=1), sha="old")])
    assert G.check(gh, REPO, NOW).status == "PASS"
    gh.siblings[0]["closed_at"] = _ts(T - timedelta(minutes=5))                 # within the margin
    assert G.check(gh, REPO, NOW).reason == "final_verdict_not_from_gate"
    for sha in ("h7", None):                                                     # the same commit, or unknown
        gh = repo_with([other(8, "staging", long_ago, long_ago + timedelta(days=1), sha=sha)])
        assert G.check(gh, REPO, NOW).reason == "final_verdict_not_from_gate", sha


def test_pull_requests_into_the_default_branch_count_only_when_they_ever_changed_base():
    gh = repo_with([other(6, "main", T - timedelta(hours=3), T - timedelta(hours=2))])
    assert G.check(gh, REPO, NOW).status == "PASS"
    gh.events = {6: [{"event": "base_ref_changed", "created_at": _ts(T - timedelta(hours=2, minutes=30))}]}
    assert G.check(gh, REPO, NOW).reason == "final_verdict_not_from_gate"


def test_events_are_read_only_for_pull_requests_that_pass_the_time_tests():
    gh = repo_with([other(n, "main", T + timedelta(hours=1)) for n in range(20, 30)]
                   + [other(n, "main", T - timedelta(days=99), T - timedelta(days=98), sha="old") for n in range(30, 40)])
    assert G.check(gh, REPO, NOW).status == "PASS"
    assert [p for p in gh.paths if "/events?" in p] == [f"/repos/{REPO}/issues/7/events?per_page=100"]


def test_missing_times_count_as_overlapping():
    gh = repo_with([other(8, "staging", T + timedelta(hours=1))])
    del gh.runs["h7"][0]["created_at"]
    assert G.check(gh, REPO, NOW).reason == "final_verdict_not_from_gate"
    gh = repo_with([other(8, "staging", T + timedelta(hours=1))])
    gh.siblings[0]["created_at"] = None
    assert G.check(gh, REPO, NOW).reason == "final_verdict_not_from_gate"


def test_unreadable_listings_are_error_never_a_pass():
    for fail in ("&head=", "/issues/6/events?"):
        gh = repo_with([other(6, "main", T - timedelta(hours=1))])
        gh.fail = fail
        assert G.check(gh, REPO, NOW).status == "ERROR", fail
    for drop in ("ref", "repo"):
        gh = repo_with()
        del gh.pulls[0]["head"][drop]
        o = G.check(gh, REPO, NOW)
        assert (o.status, o.reason) == ("ERROR", "github_api_error") and "no head branch or head repository" in o.detail


def test_the_heads_pull_requests_are_read_only_for_a_pass_and_by_label():
    gh = repo_with()
    G.check(gh, REPO, NOW)
    assert [p for p in gh.paths if "&head=" in p] == [f"/repos/{REPO}/pulls?state=all&head=acme%3A{HEAD_REF}&per_page=100"]
    gh = repo_with(jobs={1: final("failure")})
    G.check(gh, REPO, NOW)
    assert not [p for p in gh.paths if "&head=" in p]
    assert pr(7, "h7", "m7")["head"]["label"] == f"acme:{HEAD_REF}"


def test_a_hotfix_head_with_a_later_pull_request_into_develop_passes():
    # GitHub lists the open #9 on #7's run too; that entry says nothing about the run.
    gh = repo_with([other(9, "develop", T + timedelta(hours=1))],
                   [at(run(1, "h7", "pull_request"), T, [(9, "develop")]),
                    at(run(3, "h7", "pull_request"), T + timedelta(hours=1), [(9, "develop")])],
                   {1: final(), 3: [{"name": "Branch verdict", "conclusion": "success"}]})
    assert G.check(gh, REPO, NOW).status == "PASS"


def test_a_run_naming_the_merged_pull_request_with_another_base_is_left_out():
    gh = repo_with(runs=[at(run(1, "h7", "pull_request"), T, [(7, "staging"), (9, "develop")])])
    o = G.check(gh, REPO, NOW)
    assert o.reason == "final_verdict_not_from_gate" and "made for another base branch" in o.detail


def test_without_a_pull_request_head_verdict_reads_runs_as_before():
    gh = repo_with(runs=[at(run(1, "h7", "pull_request", branch="any"), T, [(9, "develop")])])
    assert G.head_verdict(gh, REPO, "h7") == "PASS"
    assert G.head_verdict(gh, REPO, "h7", "main", 7) == "PASS"     # an entry for #9 only: not left out
    assert not [p for p in gh.paths if "&head=" in p]
