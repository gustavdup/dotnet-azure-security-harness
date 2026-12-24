"""4.0.0-beta.5 SI-off PR-3: GH-GATEPROOF on a head shared by more than one pull request (TODO 41)
and on a hotfix head with an open pull request into another branch (TODO 42)."""
from datetime import timedelta

from harnesslib import gateproof as G
from test_331_N_gateproof import HEAD_REF, NOW, REPO, Gh, _ts, final, good_repo, pr, run

MERGED = NOW - timedelta(hours=5)
T = MERGED - timedelta(hours=10)        # the merged pull request's real gate run


def other(num, base, opened, closed=None, ref=HEAD_REF, owner="acme"):
    """Another pull request from the head (owner:ref) into base."""
    return {"number": num, "head": {"sha": "h7", "ref": ref, "label": f"{owner}:{ref}", "repo": {"full_name": f"{owner}/app"}},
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


# --------------------------------------------------------------------------- TODO 41


def test_a_newer_fake_from_a_closed_pull_request_on_the_same_head_fails_naming_it():
    gh = repo_with([other(8, "evil", T + timedelta(hours=1), T + timedelta(hours=2))],
                   [at(run(1, "h7", "pull_request"), T), at(run(3, "h7", "pull_request"), T + timedelta(hours=1))],
                   {1: final("failure"), 3: final()})
    o = G.check(gh, REPO, NOW)
    assert (o.status, o.reason) == ("FAIL", "final_verdict_not_from_gate")
    assert "#7 head h7" in o.detail and "(#8 into evil)" in o.detail and "another pull request from the same head" in o.detail


def test_a_green_run_made_while_another_pull_request_from_the_head_was_open_never_passes():
    # Even when every run is green: nothing in a run says which base branch's workflow file it ran.
    gh = repo_with([other(8, "evil", T - timedelta(hours=1), T + timedelta(hours=1))])
    assert G.check(gh, REPO, NOW).reason == "final_verdict_not_from_gate"
    gh.siblings[0]["closed_at"] = None                               # still open
    assert G.check(gh, REPO, NOW).reason == "final_verdict_not_from_gate"


def test_a_pull_request_from_the_head_opened_after_the_run_does_not_matter():
    for closed in (None, T + timedelta(hours=2)):
        gh = repo_with([other(8, "evil", T + timedelta(minutes=1), closed)])
        assert G.check(gh, REPO, NOW).status == "PASS", closed


def test_a_pull_request_from_the_head_closed_before_the_run_still_counts():
    # A closed pull request still starts runs (closed, labeled, edited): its close time bounds nothing.
    gh = repo_with([other(8, "evil", T - timedelta(hours=3), T - timedelta(hours=2))])
    o = G.check(gh, REPO, NOW)
    assert o.reason == "final_verdict_not_from_gate" and "(#8 into evil)" in o.detail


def test_a_pull_request_from_the_head_now_into_main_counts_when_it_ever_changed_base():
    gh = repo_with([other(6, "main", T - timedelta(hours=3), T - timedelta(hours=2))])
    assert G.check(gh, REPO, NOW).status == "PASS"                           # never retargeted
    gh.events = {6: [{"event": "base_ref_changed", "created_at": _ts(T - timedelta(hours=2, minutes=30))}]}
    o = G.check(gh, REPO, NOW)
    assert o.reason == "final_verdict_not_from_gate" and "(#6 into main)" in o.detail
    gh.fail = "/issues/6/events?"
    assert G.check(gh, REPO, NOW).status == "ERROR"


def test_pull_requests_into_the_default_branch_or_from_another_head_are_not_siblings():
    gh = repo_with([other(6, "main", T - timedelta(hours=1), T + timedelta(hours=1)),
                    other(8, "evil", T - timedelta(hours=1), ref="other"),
                    other(9, "evil", T - timedelta(hours=1), owner="fork")])
    assert G.check(gh, REPO, NOW).status == "PASS"


def test_a_run_or_sibling_without_a_creation_time_is_taken_as_overlapping():
    gh = repo_with([other(8, "evil", T + timedelta(hours=1))])
    del gh.runs["h7"][0]["created_at"]
    assert G.check(gh, REPO, NOW).reason == "final_verdict_not_from_gate"
    gh = repo_with([other(8, "evil", T + timedelta(hours=1))])
    gh.siblings[0]["created_at"] = None
    assert G.check(gh, REPO, NOW).reason == "final_verdict_not_from_gate"


def test_only_runs_on_the_pull_requests_own_head_branch_and_repository_count():
    for change in ({"head_branch": "copy"}, {"head_repository": {"full_name": "fork/app"}}, {"head_repository": None}):
        fake = dict(at(run(3, "h7", "pull_request"), T + timedelta(hours=1)), **change)
        gh = repo_with(runs=[at(run(1, "h7", "pull_request"), T), fake], jobs={1: final("failure"), 3: final()})
        o = G.check(gh, REPO, NOW)
        assert (o.status, o.reason) == ("FAIL", "final_verdict_not_from_gate") and "failed" in o.detail, change
        gh.runs["h7"] = [fake]
        assert "made on another branch or repository" in G.check(gh, REPO, NOW).detail, change
    # The head repository is matched without regard to case, as GitHub does.
    gh = repo_with(runs=[dict(at(run(1, "h7", "pull_request"), T), head_repository={"full_name": REPO.upper()})])
    assert G.check(gh, REPO, NOW).status == "PASS"


def test_a_merged_pull_request_without_a_head_branch_or_repository_is_error_never_a_pass():
    for drop in ("ref", "repo"):
        gh = repo_with()
        del gh.pulls[0]["head"][drop]
        o = G.check(gh, REPO, NOW)
        assert (o.status, o.reason) == ("ERROR", "github_api_error") and "no head branch or head repository" in o.detail


def test_an_unreadable_listing_of_the_heads_pull_requests_is_error():
    gh = repo_with()
    gh.fail = "&head="
    assert G.check(gh, REPO, NOW).status == "ERROR"


def test_the_heads_pull_requests_are_read_only_for_a_pass_and_by_label():
    gh = repo_with()
    G.check(gh, REPO, NOW)
    assert [p for p in gh.paths if "&head=" in p] == [f"/repos/{REPO}/pulls?state=all&head=acme%3A{HEAD_REF}&per_page=100"]
    gh = repo_with(jobs={1: final("failure")})
    G.check(gh, REPO, NOW)
    assert not [p for p in gh.paths if "&head=" in p]


# --------------------------------------------------------------------------- TODO 42


def test_a_hotfix_head_with_an_open_pull_request_into_develop_keeps_its_real_run():
    # GitHub lists #9 (open, into develop) on #7's run too; that says nothing about the run.
    gh = repo_with([other(9, "develop", T + timedelta(hours=1))],
                   [at(run(1, "h7", "pull_request"), T, [(9, "develop")]),
                    at(run(3, "h7", "pull_request"), T + timedelta(hours=1), [(9, "develop")])],
                   {1: final(), 3: [{"name": "Branch verdict", "conclusion": "success"}]})
    assert G.check(gh, REPO, NOW).status == "PASS"


def test_a_run_naming_the_merged_pull_request_with_another_base_is_still_left_out():
    # 3.3.1 F-03 is unchanged: the run's own entry says it was made while #7 targeted evil.
    gh = repo_with(runs=[at(run(1, "h7", "pull_request"), T, [(7, "evil"), (9, "develop")])])
    o = G.check(gh, REPO, NOW)
    assert o.reason == "final_verdict_not_from_gate" and "made for another base branch" in o.detail


def test_without_a_pull_request_head_verdict_reads_runs_as_before():
    # The display callers (no pull request): no head or sibling reads.
    gh = repo_with(runs=[at(run(1, "h7", "pull_request", branch="any"), T, [(9, "develop")])])
    assert G.head_verdict(gh, REPO, "h7") == "PASS"
    assert G.head_verdict(gh, REPO, "h7", "main", 7) == "PASS"   # no entry for #7: no fallback to #9's base
    assert not [p for p in gh.paths if "&head=" in p]


def test_the_merged_fixture_is_its_own_pull_request_in_the_heads_listing():
    gh = repo_with()
    assert [p["number"] for p in G._siblings(gh, REPO, f"acme:{HEAD_REF}", 7, "main")] == []
    assert pr(7, "h7", "m7")["head"]["label"] == f"acme:{HEAD_REF}"
