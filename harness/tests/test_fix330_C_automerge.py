"""fix-330 M5: auto-merge is never turned on (and is turned off) when a commit on a Dependabot pull
request is not Dependabot's own."""
import sys
from pathlib import Path

import yaml

from harnesslib import updates as U

REPO = Path(__file__).resolve().parents[2]
WF = REPO / ".github" / "workflows" / "dependabot-auto-merge.yml"


def _commit(sha="a" * 40, author="dependabot[bot]", committer="web-flow", verified=True):
    return {"sha": sha, "author": {"login": author} if author else None, "committer": {"login": committer} if committer else None,
            "commit": {"verification": {"verified": verified}}}


def test_dependabot_only_commits_pass():
    assert U.foreign_commits([_commit(), _commit("b" * 40)]) == ""


def test_person_commit_refuses():
    why = U.foreign_commits([_commit(), _commit("b" * 40, author="someone")])
    assert why and "bbbbbbbbbbbb" in why and "someone" in why


def test_update_branch_merge_by_person_refuses():
    # The "Update branch" button: author the person, committer web-flow, signed by GitHub.
    assert U.foreign_commits([_commit(), _commit("c" * 40, author="someone", committer="web-flow")])


def test_forged_author_email_refuses():
    # Author mapped to dependabot[bot] by e-mail, but committed and pushed by a person.
    assert U.foreign_commits([_commit(committer="someone")])
    assert U.foreign_commits([_commit(verified=False)])
    assert U.foreign_commits([_commit(author=None)])


def test_unreadable_or_empty_refuses():
    assert U.foreign_commits(None)
    assert U.foreign_commits([])
    assert U.foreign_commits(["x"])


def test_pr_commits_pages_and_fails_closed():
    pages = {"/repos/o/r/pulls/7/commits?per_page=100": (200, [_commit()], "/next"), "/next": (200, [_commit("b" * 40)], None)}
    got = U.pr_commits(lambda p: pages[p], "o/r", "7")
    assert [c["sha"][0] for c in got] == ["a", "b"]
    bad = {"/repos/o/r/pulls/7/commits?per_page=100": (200, [_commit()], "/next"), "/next": (502, None, None)}
    assert U.pr_commits(lambda p: bad[p], "o/r", "7") is None


def test_cli_refuses_without_pr_number(tmp_path, monkeypatch, capsys):
    """The CLI: an allowed decision is turned into a refusal when the commits cannot be read."""
    from harnesslib import __main__ as M

    data = yaml.safe_load((REPO / "harness" / "config" / "updates.yml").read_text())
    data["jobs"]["nuget"]["auto_merge"] = "patch"
    (tmp_path / "updates.yml").write_text(yaml.safe_dump(data))
    monkeypatch.setattr(M, "S", lambda name: tmp_path / name)
    monkeypatch.setattr(M, "gh_get", lambda path: (200, [{"type": "required_status_checks", "parameters": {
        "required_status_checks": [{"context": "Final verdict", "integration_id": 15368}]}}]) if "/rules/" in path else (404, None))
    monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    nuget_dir = data["jobs"]["nuget"]["directories"][0]
    args = ["automerge", "--author", "dependabot[bot]", "--ecosystem", "nuget", "--directory", nuget_dir,
            "--update-type", "version-update:semver-patch", "--base", "main"]

    def run(extra, pages):
        monkeypatch.setattr(M, "gh_get_page", lambda path: pages.get(path, (404, None, None)))
        monkeypatch.setattr(sys, "argv", ["harnesslib", *args, *extra])
        M.main()
        return capsys.readouterr()

    out = run([], {})
    assert "allow=false" in out.out and "commits" in out.err
    ok = {"/repos/o/r/pulls/7/commits?per_page=100": (200, [_commit()], None)}
    assert "allow=true" in run(["--pr", "7"], ok).out
    mixed = {"/repos/o/r/pulls/7/commits?per_page=100": (200, [_commit(), _commit("d" * 40, author="someone")], None)}
    out = run(["--pr", "7"], mixed)
    assert "allow=false" in out.out and "someone" in out.err
