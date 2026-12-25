"""4.0.0-beta.5 PR A: the agent-PR rule (P10, MF3) and the one acceptance rule (MF4, S1, SM1),
both on a fake read-only GitHub API."""
from __future__ import annotations

import pytest

from test_400_b5a_fakes import AGENT, HEAD, REPO, FakeGh, accept_routes, commit, commits_route, event, rules_route
from harnesslib import botpr
from harnesslib import prclass as agentpr
from harnesslib.integrity import accept
from harnesslib.selfimprove.gh import GitHubError

LABEL = "harness-integrity-change"


@pytest.fixture(autouse=True)
def _agents(monkeypatch):
    monkeypatch.setenv("HARNESS_AGENT_LOGINS", AGENT)


def gh_with(commits, **kw):
    gh = FakeGh()
    commits_route(gh, commits)
    return gh


# ------------------------------------------------------------------ classify


def test_person_with_one_agent_authored_commit_is_agent():
    gh = gh_with([commit("1" * 40), commit("2" * 40, author=AGENT)])
    rules_route(gh, "fix/thing", protected=False)
    cls, why = agentpr.classify(event(), gh)
    assert cls == "agent" and any("agent as author or committer" in w for w in why)


def test_one_agent_committed_commit_is_agent():
    gh = gh_with([commit("1" * 40, author="alice", committer=AGENT)])
    rules_route(gh, "fix/thing", protected=False)
    assert agentpr.classify(event(), gh)[0] == "agent"


@pytest.mark.parametrize("configured,seen", [("harness-si-test", "harness-si-test[bot]"),
                                             ("harness-si-test[bot]", "harness-si-test")])
def test_both_spellings(monkeypatch, configured, seen):
    monkeypatch.setenv("HARNESS_AGENT_LOGINS", configured)
    gh = gh_with([commit(author=seen)])
    rules_route(gh, "fix/thing", protected=False)
    assert agentpr.classify(event(), gh)[0] == "agent"
    assert agentpr.classify(event(author=seen, atype="User"), FakeGh())[0] == "agent"


def test_250_commits_is_agent():
    gh = gh_with([commit(f"{i:040x}") for i in range(250)])
    rules_route(gh, "fix/thing", protected=False)
    cls, why = agentpr.classify(event(), gh)
    assert cls == "agent" and any("cap" in w for w in why)


def test_commit_list_error_is_agent():
    gh = FakeGh({f"/repos/{REPO}/pulls/7/commits": GitHubError(502, "bad gateway")})
    rules_route(gh, "fix/thing", protected=False)
    cls, why = agentpr.classify(event(), gh)
    assert cls == "agent" and any("could not be read" in w for w in why)


def test_promotion_from_protected_branch_is_person():
    gh = gh_with([commit(author=AGENT)] + [commit(f"{i:040x}") for i in range(249)])
    rules_route(gh, "feature/v4", protected=True)
    cls, why = agentpr.classify(event(head_ref="feature/v4", base_ref="main"), gh)
    assert cls == "person" and why[0] == "promotion: feature/v4"


def test_same_promotion_without_rules_is_agent():
    gh = gh_with([commit(author=AGENT)])
    rules_route(gh, "feature/v4", protected=False)
    assert agentpr.classify(event(head_ref="feature/v4", base_ref="main"), gh)[0] == "agent"


def test_promotion_from_a_fork_or_reserved_branch_is_never_person():
    gh = gh_with([commit(author=AGENT)])
    rules_route(gh, "feature/v4", protected=True)
    assert agentpr.classify(event(head_ref="feature/v4", base_ref="main", head_repo="mallory/harness"), gh)[0] == "agent"
    rules_route(gh, "harness-si/5-x", protected=True)
    assert agentpr.classify(event(head_ref="harness-si/5-x", base_ref="main"), gh)[0] == "agent"


def test_agent_author_is_never_a_promotion():
    gh = gh_with([commit(author=AGENT)])
    rules_route(gh, "feature/v4", protected=True)
    assert agentpr.classify(event(author=AGENT, atype="Bot", head_ref="feature/v4", base_ref="main"), gh)[0] == "agent"


def test_dependabot_rules():
    dep = dict(author="dependabot[bot]", atype="Bot", head_ref="dependabot/pip/x")
    gh = gh_with([commit(author="dependabot[bot]", committer="web-flow"), commit("2" * 40, "dependabot[bot]", "dependabot[bot]")])
    assert agentpr.classify(event(**dep), gh)[0] == "dependabot"
    gh = gh_with([commit(author="dependabot[bot]"), commit("2" * 40, author="alice", committer="alice")])
    assert agentpr.classify(event(**dep), gh)[0] == "agent"



def test_m3_dependabots_name_without_githubs_signature_is_not_dependabot():
    """Review of #330, M3: the logins come from the commit e-mail; only the verified signature counts."""
    dep = dict(author="dependabot[bot]", atype="Bot", head_ref="dependabot/pip/x")
    spoofed = commit("2" * 40, "dependabot[bot]", "dependabot[bot]", verified=False)
    cls, why = agentpr.classify(event(**dep), gh_with([commit(author="dependabot[bot]", committer="web-flow"), spoofed]))
    assert cls == "agent" and any("verified signature" in w for w in why)
    no_field = {k: v for k, v in spoofed.items() if k != "commit"}
    assert agentpr.classify(event(**dep), gh_with([no_field]))[0] == "agent"


def test_other_bot_author_is_agent():
    assert agentpr.classify(event(author="renovate[bot]", atype="Bot"), FakeGh())[0] == "agent"


def test_agent_commit_already_on_default_branch_is_not_counted():
    gh = gh_with([commit("9" * 40, author=AGENT), commit()])          # the second is the head commit
    rules_route(gh, "link-main", protected=False)
    gh.routes[f"/repos/{REPO}/compare/main...{'9' * 40}"] = {"status": "behind"}
    assert agentpr.classify(event(head_ref="link-main", base_ref="feature/v4"), gh)[0] == "person"
    gh.routes[f"/repos/{REPO}/compare/main...{'9' * 40}"] = GitHubError(500, "x")
    assert agentpr.classify(event(head_ref="link-main", base_ref="feature/v4"), gh)[0] == "agent"


def test_plain_person_pr():
    gh = gh_with([commit()])
    assert agentpr.classify(event(), gh) == ("person", ["the author alice is a person and no commit is an agent's"])


# ------------------------------------------------------------------ botpr and PR-06 use classify (PR325b-S4)


def test_botpr_applies_uses_classify_answer():
    f = botpr.PrFacts(repo=REPO, pr_number=7, author_login="alice", author_type="User", head_ref="fix/x")
    f.agent_class = "agent"
    assert botpr.applies(f, [])
    f.agent_class = "person"
    f.commit_authors = [AGENT]            # a promotion: classify's answer wins
    assert not botpr.applies(f, [AGENT])
    f.head_ref = "harness-si/5-x"         # a reserved branch is always an agent's
    assert botpr.applies(f, [])


def test_botpr_gather_records_the_class():
    gh = gh_with([commit(author="alice", committer=AGENT)])
    rules_route(gh, "fix/thing", protected=False)
    facts = botpr.gather(gh, REPO, event(), [], None, [AGENT])
    assert facts.agent_class == "agent" and botpr.applies(facts, [AGENT])


# ------------------------------------------------------------------ acceptance


def person_gh(**kw):
    gh = gh_with([commit()])
    accept_routes(gh, LABEL, **kw)
    return gh


def test_accepted_write_user_after_newest_run():
    a = accept.accepted(LABEL, HEAD, person_gh(), event())
    assert a.ok and a.login == "bob" and "accepted by bob" in a.line()


def test_refused_triage_user():
    a = accept.accepted(LABEL, HEAD, person_gh(role="triage"), event())
    assert not a.ok and "no write access" in a.reason


@pytest.mark.parametrize("actor,atype", [("harness-si-test[bot]", "Bot"), ("some-app", "Organization")])
def test_refused_app_or_bot(actor, atype):
    assert not accept.accepted(LABEL, HEAD, person_gh(actor=actor, actor_type=atype), event()).ok


def test_refused_on_agent_pr():
    gh = person_gh()
    a = accept.accepted(LABEL, HEAD, gh, event(author=AGENT, atype="Bot"))
    assert not a.ok and "agent" in a.reason


def test_refused_label_before_newest_run():
    a = accept.accepted(LABEL, HEAD, person_gh(labeled_at="2026-12-24T09:59:00Z"), event())
    assert not a.ok and "before the newest gate run" in a.reason


def test_refused_push_back_to_an_older_commit_sm1():
    """X ran, Y ran, a person labels Y, a push back to X starts a new run for X: not accepted."""
    runs = ("2026-12-24T10:00:00Z", "2026-12-24T10:20:00Z")      # X's first run, X's run after the push back
    a = accept.accepted(LABEL, HEAD, person_gh(labeled_at="2026-12-24T10:10:00Z", runs=runs), event())
    assert not a.ok and "before the newest gate run" in a.reason


def test_refused_no_run_yet():
    a = accept.accepted(LABEL, HEAD, person_gh(runs=()), event())
    assert not a.ok and "no gate run" in a.reason


def test_refused_label_removed():
    a = accept.accepted(LABEL, HEAD, person_gh(on_pr=False), event())
    assert not a.ok and "not on the pull request" in a.reason


def test_still_accepted_after_unrelated_label():
    other = {"id": 2, "event": "labeled", "label": {"name": "docs"}, "created_at": "2026-12-24T11:00:00Z",
             "actor": {"login": "carol", "type": "User"}}
    assert accept.accepted(LABEL, HEAD, person_gh(extra_events=[other]), event()).ok


def test_newest_labeled_event_decides():
    """An older label by a writer, then a newer one by a bot after a remove: the bot's decides."""
    later = {"id": 3, "event": "labeled", "label": {"name": LABEL}, "created_at": "2026-12-24T10:30:00Z",
             "actor": {"login": "harness-si-test[bot]", "type": "Bot"}}
    assert not accept.accepted(LABEL, HEAD, person_gh(extra_events=[later]), event()).ok


def test_refused_events_over_page_cap():
    gh = person_gh()
    many = [{"id": i, "event": "commented", "created_at": "2026-12-24T09:00:00Z"} for i in range(100 * 30)]
    gh.routes[f"/repos/{REPO}/issues/7/events"] = many + [{"id": 99999, "event": "labeled", "label": {"name": LABEL},
                                                          "created_at": "2026-12-24T10:05:00Z",
                                                          "actor": {"login": "bob", "type": "User"}}]
    a = accept.accepted(LABEL, HEAD, gh, event())
    assert not a.ok and "pages" in a.reason


@pytest.mark.parametrize("route", ["/issues/7/labels", "/issues/7/events", "/collaborators/bob/permission",
                                   "/actions/workflows/gate.yml/runs"])
def test_refused_any_failed_read(route):
    gh = person_gh()
    gh.routes[f"/repos/{REPO}{route}"] = GitHubError(500, "boom")
    a = accept.accepted(LABEL, HEAD, gh, event())
    assert not a.ok and "read failed" in a.reason


def test_dependabot_needs_the_pin_rule():
    dep = event(author="dependabot[bot]", atype="Bot", head_ref="dependabot/github_actions/x")
    gh = FakeGh()
    commits_route(gh, [commit(author="dependabot[bot]", committer="web-flow")])
    accept_routes(gh, LABEL)
    assert accept.accepted(LABEL, HEAD, gh, dep, dependabot_ok=True).ok
    assert not accept.accepted(LABEL, HEAD, gh, dep, dependabot_ok=False).ok


def test_accept_never_writes():
    gh = person_gh()
    accept.accepted(LABEL, HEAD, gh, event())
    assert gh.calls and all(isinstance(p, str) for p, _ in gh.calls)   # FakeGh raises on any write



@pytest.mark.parametrize("env", ["HARNESS_FULL_DRAFT_AUTHORS", "HARNESS_AGENT_LOGINS"])
def test_a_label_by_a_full_draft_author_or_agent_login_is_not_a_persons(monkeypatch, env):
    # #324 R1: the same "person" as the pin check's rollback rule.
    monkeypatch.setenv(env, "bob")
    a = accept.accepted(LABEL, HEAD, person_gh(), event())
    assert not a.ok and "not a person" in a.reason


def test_s6_a_base_move_after_the_label_needs_it_again():
    moved = {"id": 9, "event": "base_ref_changed", "created_at": "2026-12-24T11:00:00Z",
             "actor": {"login": "alice", "type": "User"}}
    gh = person_gh()
    accept_routes(gh, LABEL, extra_events=[moved])
    a = accept.accepted(LABEL, HEAD, gh, event(base_ref="main"))
    assert not a.ok and "another base" in a.reason
    earlier = dict(moved, created_at="2026-12-24T10:01:00Z")
    gh = person_gh()
    accept_routes(gh, LABEL, extra_events=[earlier])
    assert accept.accepted(LABEL, HEAD, gh, event(base_ref="main")).ok


def test_s6_write_access_reads_the_permission_field():
    gh = person_gh()
    gh.routes[f"/repos/{REPO}/collaborators/bob/permission"] = {"permission": "write", "role_name": "custom-release"}
    assert accept.writer(gh, REPO, "bob")
    gh.routes[f"/repos/{REPO}/collaborators/bob/permission"] = {"permission": "read", "role_name": "triage"}
    assert not accept.writer(gh, REPO, "bob")
