"""Three roots (paths.py): harness code (HOME), product repo (REPO), product settings (SETTINGS)."""
import shutil
from pathlib import Path

import pytest

from harnesslib import aggregate as A
from harnesslib import paths
from harnesslib import policy as P
from harnesslib import result as R

HARNESS = Path(__file__).resolve().parent.parent


@pytest.fixture
def product(tmp_path, monkeypatch):
    """A product repo with its own .harness/ and the harness tree somewhere else (as from the image)."""
    home = tmp_path / "runner-temp" / "harness"
    shutil.copytree(HARNESS / "config", home / "config")
    (home / "SOURCE").parent.mkdir(parents=True, exist_ok=True)
    (home / "SOURCE").write_text("example-owner/dotnet-azure-security-harness\n")
    repo = tmp_path / "product"
    (repo / ".harness").mkdir(parents=True)
    monkeypatch.setenv("HARNESS_HOME", str(home))
    monkeypatch.setenv("HARNESS_REPO_ROOT", str(repo))
    monkeypatch.setenv("HARNESS_SETTINGS_DIR", ".harness")
    return home, repo


def _cli(product):
    """The command module pointed at the product layout (module globals are set at import)."""
    import harnesslib.__main__ as M
    home, repo = product
    mp = pytest.MonkeyPatch()
    mp.setattr(M, "SETTINGS", repo / ".harness")
    mp.setattr(M, "CENTRAL", home / "config")
    _UNDO.append(mp)
    return M


_UNDO: list = []


@pytest.fixture(autouse=True)
def _undo():
    yield
    while _UNDO:
        _UNDO.pop().undo()


def test_settings_first_then_harness_default(product):
    home, repo = product
    assert paths.setting("estate.yml") == home / "config" / "estate.yml"
    (repo / ".harness" / "estate.yml").write_text("version: 1\n")
    assert paths.setting("estate.yml") == (repo / ".harness" / "estate.yml").resolve()


def test_a_product_repo_cannot_bring_its_own_checks_or_fix_hints(product):
    home, repo = product
    (repo / ".harness" / "checks.yml").write_text("version: 1\nworkflows: {pr-gate: {checks: []}}\n")
    assert paths.setting("checks.yml") == home / "config" / "checks.yml"
    assert paths.setting("fix-hints.yml") == home / "config" / "fix-hints.yml"
    M = _cli(product)
    assert M.S("checks.yml") == home / "config" / "checks.yml"


def test_source_and_mode(product, tmp_path, monkeypatch):
    home, repo = product
    assert not paths.is_workspace()
    assert paths.source_label("3.0.0") == "example-owner/dotnet-azure-security-harness@3.0.0"
    monkeypatch.setenv("HARNESS_HOME", str(repo / "harness"))
    assert paths.is_workspace() and paths.source_label("3.0.0") == "workspace@3.0.0"


def test_product_guard_may_only_add_allowlists(product):
    home, repo = product
    M = _cli(product)
    (repo / ".harness" / "guard.yml").write_text('version: 1\nkey_file_allowlist: ["certs/dev.pfx"]\n')
    g = M._guard()
    assert "certs/dev.pfx" in g["key_file_allowlist"] and g["key_file_extensions"]
    (repo / ".harness" / "guard.yml").write_text('version: 1\nkey_file_extensions: []\n')
    with pytest.raises(P.PolicyError, match="only harness_anonymous_allowlist and key_file_allowlist"):
        M._guard()


def test_central_only_checks_are_not_expected_in_a_product_run(tmp_path, config_dir):
    reg = P.load_registry(config_dir / "checks.yml")
    ids = lambda central: {c.id for c in reg.expected("pr-gate", "pull_request", {"central": central})}  # noqa: E731
    assert "HX-SELFTEST" in ids(True) and "HX-SELFTEST" not in ids(False)
    assert "HX-SELFTEST" not in {c.id for c in reg.off_by_tier("pr-gate", "pull_request", {"central": False})}


def test_aggregate_reads_registry_from_the_harness_and_settings_from_the_product(tmp_path, config_dir):
    """A thinner checks.yml in the settings folder is ignored when central_dir is given."""
    settings = tmp_path / "settings"
    settings.mkdir()
    (settings / "checks.yml").write_text("version: 1\nworkflows: {pr-gate: {checks: []}}\n")
    res = tmp_path / "res"
    R.finish(res, "PR-04", "PASS", "ok", 1, 1)
    from test_aggregate import NOW, _baselines
    v = A.aggregate(res, settings, "pr-gate", "pull_request", {"central": False}, now=NOW,
                    repo_root=_baselines(config_dir), central_dir=config_dir)
    assert v.overall == "FAIL"
    assert any(r.check_id == "PR-01" and r.reason == "missing_result" for r in v.rows)


def test_central_mode_is_never_decided_by_files_in_the_checkout(product, monkeypatch):
    """3.0.0 called a product repo with a leftover 2.x harness/ folder (harness/config/checks.yml and
    harness/tests) the harness repo. Now only GitHub's contexts (HARNESS_CENTRAL, set by the harness
    step) or the image's SOURCE decide."""
    home, repo = product
    (repo / "harness" / "config").mkdir(parents=True, exist_ok=True)
    (repo / "harness" / "config" / "checks.yml").write_text("version: 1\n")
    (repo / "harness" / "tests").mkdir(parents=True, exist_ok=True)
    monkeypatch.delenv("HARNESS_CENTRAL", raising=False)
    monkeypatch.setenv("GITHUB_REPOSITORY", "someone/product")
    assert not paths.is_central()
    monkeypatch.setenv("GITHUB_REPOSITORY", "example-owner/dotnet-azure-security-harness")   # the image's SOURCE
    assert paths.is_central()
    monkeypatch.setenv("HARNESS_CENTRAL", "0")
    assert not paths.is_central()
    monkeypatch.setenv("HARNESS_CENTRAL", "1")
    monkeypatch.setenv("GITHUB_REPOSITORY", "someone/product")
    assert paths.is_central()
