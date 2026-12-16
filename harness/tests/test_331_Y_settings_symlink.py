"""3.3.1 group Y (final review F-01): a pull request cannot fake a first install by turning the settings
folder into a symlink. The settings folder is taken by the path the caller names; a symlink on that
path, in the checkout or on the base commit, is a configuration error."""
import os
import shutil

import pytest
import yaml

from harnesslib import __main__ as M
from harnesslib import paths
from harnesslib import policy as P
from test_331_A2_scope import BASE_FILES, _git, _sln, repo  # noqa: F401  (repo is a fixture)


def _as_the_workflow_runs(repo, monkeypatch):
    # The caller is unchanged (settings-dir: .harness); paths.settings_dir() resolves the link.
    monkeypatch.setenv("HARNESS_SETTINGS_DIR", ".harness")
    monkeypatch.setenv("HARNESS_REPO_ROOT", str(repo))
    monkeypatch.setattr(M, "SETTINGS", paths.settings_dir())


def test_a_symlinked_settings_folder_is_a_configuration_error_not_a_first_install(repo, monkeypatch):
    shutil.move(str(repo / ".harness"), str(repo / "hx"))
    os.symlink("hx", repo / ".harness")
    (repo / "hx" / "app.yml").write_text(yaml.safe_dump({"version": 1, "solution": "Small.sln", "infra_dir": "none",
                                                         "security_test_projects": ["Nope.*"]}))
    (repo / "Small.sln").write_text(_sln("src/App/App.csproj"))
    repo.change({})
    _as_the_workflow_runs(repo, monkeypatch)
    with pytest.raises(P.PolicyError, match="symlink"):
        M._app()
    with pytest.raises(P.PolicyError, match="symlink"):
        M._base_settings_raw("app.yml", repo.base)
    # The removed-test compare is never skipped quietly either.
    with pytest.raises(P.PolicyError):
        M._removed_tests("security")


def test_the_base_scope_applies_whenever_the_base_has_the_folder_by_path(repo, monkeypatch):
    # Without a link the pull request's narrowed app.yml is ignored: the base commit's applies.
    repo.change({".harness/app.yml": yaml.safe_dump({"version": 1, "solution": "Small.sln", "infra_dir": "none"}),
                 "Small.sln": _sln("src/App/App.csproj")})
    _as_the_workflow_runs(repo, monkeypatch)
    assert M._base_settings_raw("app.yml", repo.base)[0] == "file"
    assert M._app().solution == "App.sln"


def test_a_symlinked_member_of_the_settings_folder_is_refused(repo, monkeypatch):
    (repo / "elsewhere.yml").write_text("version: 1\n")
    (repo / ".harness" / "suppressions.yml").unlink(missing_ok=True)
    os.symlink("../elsewhere.yml", repo / ".harness" / "suppressions.yml")
    repo.change({})
    _as_the_workflow_runs(repo, monkeypatch)
    with pytest.raises(P.PolicyError, match="suppressions.yml in the settings folder is a symlink"):
        M._app()


def test_a_settings_folder_that_is_a_symlink_on_the_base_commit_is_refused(tmp_path, monkeypatch):
    root = tmp_path / "r"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    (root / "hx").mkdir()
    (root / "hx" / "app.yml").write_text(BASE_FILES[".harness/app.yml"])
    os.symlink("hx", root / ".harness")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "base")
    base = _git(root, "rev-parse", "HEAD")
    monkeypatch.setattr(M, "REPO", root)
    # The pull request makes .harness a plain folder again; the base commit's .harness is a link.
    os.remove(root / ".harness")
    (root / ".harness").mkdir()
    monkeypatch.setenv("HARNESS_SETTINGS_DIR", ".harness")
    monkeypatch.setattr(M, "SETTINGS", root / ".harness")
    with pytest.raises(P.PolicyError, match="on the base commit is a symlink"):
        M._base_settings_raw("app.yml", base)


def test_an_absent_settings_folder_on_the_base_is_still_a_first_install(repo, monkeypatch):
    _git(repo, "rm", "-rq", "--cached", ".harness")
    _git(repo, "commit", "-qm", "no settings")
    base = _git(repo, "rev-parse", "HEAD")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "settings back")
    _as_the_workflow_runs(repo, monkeypatch)
    assert M._base_settings_raw("app.yml", base) == ("absent", None)


def test_the_baseline_is_read_by_the_unresolved_path_too(repo, monkeypatch):
    _as_the_workflow_runs(repo, monkeypatch)
    assert M._base_baseline_text("checkov", repo.base) is not None
