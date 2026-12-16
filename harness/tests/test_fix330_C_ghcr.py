"""fix-330 M19: the ghcr cleanup's protect list fails closed."""
import subprocess

import pytest

from harnesslib import ghcr as G

D1, D2 = "sha256:" + "1" * 64, "sha256:" + "2" * 64


def git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=True)


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "h"
    wf = root / ".github" / "workflows"
    wf.mkdir(parents=True)
    git(tmp_path, "init", "-q", "-b", "main", str(root))
    git(root, "config", "user.email", "t@example.invalid")
    git(root, "config", "user.name", "t")
    for tag, digest in (("v1.0.0", D1), ("v1.0.1", D2)):
        (wf / "pr-gate.yml").write_text(f"env:\n  HARNESS_IMAGE: 'ghcr.io/o/r:{tag[1:]}@{digest}' # harness-image\n")
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", tag)
        git(root, "tag", "-a", tag, "-m", tag)
    return root


def test_tag_pins_reads_every_tag(repo):
    assert G.tag_pins(str(repo)) == {"v1.0.0": {D1}, "v1.0.1": {D2}}


def test_complete_list_has_no_problems(repo):
    assert G.protect_problems(G.tag_pins(str(repo)), {"v1.0.0", "v1.0.1"}) == []
    assert G.protect_problems({}, set()) == []                         # no release yet


def test_missing_unreadable_or_empty_tags_fail_closed(repo):
    pins = G.tag_pins(str(repo))
    assert G.protect_problems(pins, None)                              # tags could not be listed
    assert G.protect_problems(pins, {"v1.0.0", "v1.0.1", "v1.0.2"})    # a tag not fetched
    assert G.protect_problems({}, {"v1.0.0"})                          # a checkout without tags
    pins["v1.0.1"] = set()
    assert G.protect_problems(pins, {"v1.0.0", "v1.0.1"})              # a tag that pins nothing


def test_cli_stops_before_listing_when_tags_are_missing(repo, tmp_path, monkeypatch, capsys):
    """Plant: a checkout without tags (the scenario in the review). Nothing is listed or deleted."""
    monkeypatch.setenv("GH_TOKEN", "x")
    calls = []

    def api(method, path, token):
        calls.append((method, path))
        if "/versions" in path:
            return 200, [], ""
        if path.startswith("/users/"):
            return 200, {"type": "User"}, ""
        if "/git/matching-refs/tags/v" in path:
            return 200, [{"ref": "refs/tags/v1.0.0"}, {"ref": "refs/tags/v1.0.1"}], ""
        return 404, None, ""
    monkeypatch.setattr(G, "_api", api)
    bare = tmp_path / "notags"
    subprocess.run(["git", "clone", "-q", "--no-tags", str(repo), str(bare)], check=True)
    args = ["--owner", "o", "--package", "r", "--repo", "o/r", "--git"]
    assert G.main([*args, str(bare), "--apply"]) == 2
    assert G.main([*args, str(bare)]) == 2
    assert not any("/versions" in p or m == "DELETE" for m, p in calls)
    assert "not complete" in capsys.readouterr().err
    calls.clear()
    assert G.main([*args, str(repo)]) == 0                             # all tags present: lists
    assert any("/versions" in p for _, p in calls)


def test_cli_stops_when_the_tag_list_cannot_be_read(repo, monkeypatch):
    monkeypatch.setenv("GH_TOKEN", "x")
    monkeypatch.setattr(G, "_api", lambda m, p, t: (403, None, "") if "matching-refs" in p else (200, {"type": "User"}, ""))
    assert G.main(["--owner", "o", "--package", "r", "--repo", "o/r", "--git", str(repo)]) == 2
