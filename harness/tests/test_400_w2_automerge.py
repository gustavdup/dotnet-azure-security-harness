"""4.0.0 group W2: Dependabot auto-merge never takes an agent pull request (plan 3.7 point 5).

The fix for a broken Dependabot update is the agent's own pull request (harness-si/dep-<n>, started
from Dependabot's commit, opened by the harness App or the coding agent). Auto-merge is for Dependabot's
own pull requests only: the workflow's jobs run only when both the pull request author and the actor
are Dependabot, and the decision refuses any other author and any commit that is not Dependabot's.
"""
from pathlib import Path

import pytest
import yaml

from harnesslib import updates

ROOT = Path(__file__).resolve().parents[2]
WF = ROOT / ".github" / "workflows" / "dependabot-auto-merge.yml"
CFG = ROOT / "harness" / "config" / "updates.yml"
REQ = {(updates.REQUIRED_CHECK, updates.GITHUB_ACTIONS_APP_ID)}   # the gate required and bound to Actions
AGENTS = ("Copilot", "acme-harness[bot]", "claude[bot]", "github-actions[bot]", "machine-user")


@pytest.fixture
def cfg(tmp_path):
    """The shipped updates.yml with auto-merge of patch updates on for the GitHub Actions job."""
    text = CFG.read_text()
    marker = "    ecosystem: github-actions\n    directories: [\"/\"]\n    auto_merge: \"off\""
    assert marker in text
    f = tmp_path / "updates.yml"
    f.write_text(text.replace(marker, marker.replace('"off"', '"patch"')))
    return updates.load_updates(f)


def test_the_workflow_runs_only_for_dependabot_as_author_and_actor():
    jobs = yaml.safe_load(WF.read_text())["jobs"]
    gate = "github.event.pull_request.user.login == 'dependabot[bot]' && github.actor == 'dependabot[bot]'"
    assert jobs["config"]["if"] == gate
    assert jobs["labels"]["if"] == gate
    # merge needs config, so it is skipped with it for any other author.
    assert jobs["merge"]["needs"] == ["config"]
    assert jobs["merge"]["if"] == "needs.config.outputs.enabled == 'true'"


@pytest.mark.parametrize("author", AGENTS)
def test_an_agent_authored_pull_request_is_never_auto_merged(cfg, author):
    # Control: the same update from Dependabot is allowed by this config.
    ok = updates.decide(cfg, updates.DEPENDABOT_LOGIN, "github-actions", "/", "version-update:semver-patch", REQ)
    assert ok.allow, ok.reason
    no = updates.decide(cfg, author, "github-actions", "/", "version-update:semver-patch", REQ)
    assert not no.allow and "not a Dependabot pull request" in no.reason


def _commit(author, committer="web-flow", verified=True):
    return {"sha": "c" * 40, "author": {"login": author}, "committer": {"login": committer},
            "commit": {"verification": {"verified": verified}}}


@pytest.mark.parametrize("agent", AGENTS)
def test_a_fix_on_dependabots_commit_with_an_agent_commit_is_refused(agent):
    dep = _commit(updates.DEPENDABOT_LOGIN, sorted(updates.DEPENDABOT_COMMITTERS)[0])
    assert updates.foreign_commits([dep]) == ""
    why = updates.foreign_commits([dep, _commit(agent)])
    assert why and "not Dependabot's own" in why
