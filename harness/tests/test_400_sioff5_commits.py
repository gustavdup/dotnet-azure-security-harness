"""SI-off readiness PR-5 (G3, GATE-9): a pull request with more than 250 commits.

GitHub's pulls/{n}/commits stops at 250 commits without saying so. prclass.commits reads the rest
through the paginated compare API, and fails closed (ApiError) when the list stays short. Both
callers (prclass.classify and botpr.gather) judge only a complete list."""
from __future__ import annotations

import pytest

from test_400_b5a_fakes import AGENT, BASE, HEAD, REPO, FakeGh, commit, commits_route, event, rules_route
from harnesslib import botpr
from harnesslib import prclass
from harnesslib.ghread import ApiError
from harnesslib.selfimprove.gh import GitHubError

BASE_REF = "feature/v4"
COMPARE = f"/repos/{REPO}/compare/{BASE}...{HEAD}"     # the event's base and head commits, never a branch name


@pytest.fixture(autouse=True)
def _agents(monkeypatch):
    monkeypatch.setenv("HARNESS_AGENT_LOGINS", AGENT)


def shas(n):
    """n commit ids, the last one the event's head."""
    return [f"{i + 1:040x}" for i in range(n - 1)] + [HEAD]


def compare_route(gh, every, total=None):
    """The compare API: total_commits plus the commits, paged by page/per_page."""
    def answer(params):
        page, per = int(params.get("page", 1)), int(params.get("per_page", 100))
        return {"total_commits": len(every) if total is None else total, "commits": every[(page - 1) * per: page * per]}
    gh.routes[COMPARE] = answer


def big_pr(n, agent_at=None, compare=True, total=None, compare_list=None):
    every = [commit(s, author=AGENT if i == agent_at else "alice") for i, s in enumerate(shas(n))]
    gh = FakeGh()
    commits_route(gh, every[:prclass.COMMIT_CAP])          # what GitHub gives: the first 250 only
    if compare:
        compare_route(gh, every if compare_list is None else compare_list, total)
    rules_route(gh, "fix/thing", protected=False)
    ev = event(base_ref=BASE_REF)
    ev["pull_request"]["commits"] = n
    return gh, ev, every


def test_an_agent_commit_past_the_cap_is_found():
    gh, ev, _ = big_pr(300, agent_at=279)
    cls, why = prclass.classify(ev, gh)
    assert cls == "agent" and any("agent as author or committer" in w for w in why), why
    assert any(p == COMPARE for p, _ in gh.calls)


def test_a_persons_clean_300_commit_pr_is_a_persons():
    gh, ev, every = big_pr(300)
    assert prclass.commits(gh, REPO, 7, ev) == every
    cls, why = prclass.classify(ev, gh)
    assert cls == "person", why


def test_under_the_cap_the_compare_api_is_not_read():
    gh = FakeGh()
    commits_route(gh, [commit(s) for s in shas(12)])
    ev = event(base_ref=BASE_REF)
    ev["pull_request"]["commits"] = 12
    assert len(prclass.commits(gh, REPO, 7, ev)) == 12
    assert not any("/compare/" in p for p, _ in gh.calls)


@pytest.mark.parametrize("case", ["no-route", "short-pages", "total-below-event", "error"])
def test_a_short_list_fails_closed(case):
    if case == "no-route":
        gh, ev, _ = big_pr(300, compare=False)
    elif case == "short-pages":
        gh, ev, every = big_pr(300, compare=False)
        compare_route(gh, every[:250], total=300)        # pages stop short of total_commits
    elif case == "total-below-event":
        gh, ev, every = big_pr(300, compare=False)
        compare_route(gh, every[:260])                   # complete by its own count, short of the event's 300
    else:
        gh, ev, _ = big_pr(300, compare=False)
        gh.routes[COMPARE] = GitHubError(502, "bad gateway")
    with pytest.raises(ApiError) as exc:
        prclass.commits(gh, REPO, 7, ev)
    assert "GitHub's cap is 250" in str(exc.value)
    cls, why = prclass.classify(ev, gh)
    assert cls == "agent" and any("could not be read" in w and "cap" in w for w in why), why


def test_more_than_the_compare_ceiling_fails_closed():
    gh, ev, every = big_pr(300, compare=False)
    compare_route(gh, every, total=prclass.COMPARE_MAX_PAGES * 100 + 1)
    with pytest.raises(ApiError, match="cannot be read"):
        prclass.commits(gh, REPO, 7, ev)


def test_no_event_count_and_a_full_page_reads_the_compare_api():
    gh, ev, every = big_pr(300)
    del ev["pull_request"]["commits"]
    assert prclass.commits(gh, REPO, 7, ev) == every


def test_event_count_above_the_list_under_the_cap_reads_the_compare_api():
    # 200 listed but the event says 300: never judged on the 200.
    gh, ev, every = big_pr(300)
    commits_route(gh, every[:200])
    assert prclass.commits(gh, REPO, 7, ev) == every


def test_botpr_gather_reads_past_the_cap_on_a_promotion():
    gh, ev, _ = big_pr(300)
    rules_route(gh, "fix/thing", protected=True)          # a promotion: gather reads the commits itself
    facts = botpr.gather(gh, REPO, ev, [], None, [AGENT])
    assert facts.agent_class == "person" and not botpr.applies(facts, [AGENT])


@pytest.mark.parametrize("promotion", [False, True])
def test_botpr_gather_is_an_error_on_a_short_list(promotion):
    # A person's pull request whose commits cannot all be read: a clear ERROR, not an agent verdict on
    # part of the list (and not a person's either, even on a promotion).
    gh, ev, every = big_pr(300, compare=False)
    rules_route(gh, "fix/thing", protected=promotion)
    compare_route(gh, every[:250], total=300)
    with pytest.raises(botpr.FactsError, match="GitHub's cap is 250"):
        botpr.gather(gh, REPO, ev, [], None, [AGENT])


def test_botpr_gather_on_a_reserved_branch_is_judged_without_the_commits():
    gh, ev, _ = big_pr(300, compare=False)
    ev["pull_request"]["head"]["ref"] = "harness-si/5-fix"
    facts = botpr.gather(gh, REPO, ev, [], None, [AGENT])
    assert facts.agent_class == "agent" and botpr.applies(facts, [AGENT])


def test_botpr_gather_raises_when_its_own_read_is_short(monkeypatch):
    gh, ev, _ = big_pr(300)
    monkeypatch.setattr(prclass, "classify", lambda *a, **k: (prclass.PERSON, ["promotion: fix/thing"]))
    gh.routes[COMPARE] = GitHubError(502, "bad gateway")
    with pytest.raises(botpr.FactsError, match="could not be read in full"):
        botpr.gather(gh, REPO, ev, [], None, [AGENT])


# ------------------------------------------------------------------ review of #345 (MF1, S1, S2)


def test_the_compare_is_between_the_events_base_and_head_commits_never_a_branch():
    gh, ev, every = big_pr(300)
    gh.routes[f"/repos/{REPO}/compare/{BASE_REF}...{HEAD}"] = GitHubError(500, "a branch name is never read")
    assert prclass.commits(gh, REPO, 7, ev) == every
    assert not any(f"/compare/{BASE_REF}" in p for p, _ in gh.calls)


def test_no_base_commit_in_the_event_fails_closed():
    gh, ev, _ = big_pr(300)
    ev["pull_request"]["base"]["sha"] = "main"
    with pytest.raises(ApiError, match="names no base and head commit"):
        prclass.commits(gh, REPO, 7, ev)


def test_duplicates_at_the_right_length_fail_closed():
    # A base that moved mid-read: one commit twice and one missing, at the length total_commits says.
    gh, ev, every = big_pr(300, agent_at=150, compare=False)
    shifted = every[:150] + [every[149]] + every[151:]     # commit 150 (the agent's) gone, 149 twice
    assert len(shifted) == 300
    compare_route(gh, shifted, total=300)
    with pytest.raises(ApiError, match="299 unique"):
        prclass.commits(gh, REPO, 7, ev)


def test_a_total_above_the_events_count_fails_closed():
    gh, ev, every = big_pr(300, compare=False)
    extra = [commit(f"{i + 1000:040x}") for i in range(5)]
    compare_route(gh, extra + every)                       # complete by its own count, 305 against the event's 300
    with pytest.raises(ApiError, match="not complete"):
        prclass.commits(gh, REPO, 7, ev)


def test_a_compare_without_the_head_commit_fails_closed():
    gh, ev, every = big_pr(300, compare=False)
    compare_route(gh, every[:-1] + [commit("f" * 40)])
    with pytest.raises(ApiError, match="without the head commit"):
        prclass.commits(gh, REPO, 7, ev)


def test_under_the_cap_a_head_that_moved_fails_closed():
    # The event is for head A; the author force-pushed B, and pulls/{n}/commits now lists B's commits.
    gh = FakeGh()
    commits_route(gh, [commit("1" * 40), commit("2" * 40)])
    gh.routes[f"/repos/{REPO}/pulls/7/commits"][-1]["sha"] = "e" * 40           # B, not the event's head
    ev = event(base_ref=BASE_REF)
    ev["pull_request"]["commits"] = 2
    with pytest.raises(ApiError, match="head moved"):
        prclass.commits(gh, REPO, 7, ev)
    rules_route(gh, "fix/thing", protected=False)
    assert prclass.classify(ev, gh)[0] == "agent"           # fail closed for every caller
    with pytest.raises(botpr.FactsError, match="head moved"):
        botpr.gather(gh, REPO, ev, [], None, [AGENT])


def test_under_the_cap_a_count_that_differs_reads_the_pinned_compare():
    gh, ev, every = big_pr(40)
    commits_route(gh, every + [commit("e" * 40)])          # 41 listed now, the event counted 40
    assert prclass.commits(gh, REPO, 7, ev) == every
