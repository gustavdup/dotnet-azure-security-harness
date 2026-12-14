"""harness/config/app.yml: the one place that says where the app lives."""
from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from harnesslib import __main__ as M
from harnesslib import app as A
from harnesslib.policy import PolicyError

REPO = Path(__file__).resolve().parents[2]

SLN = """
Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "App.Web", "src\\App.Web\\App.Web.csproj", "{1}"
EndProject
Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "App.Tests", "test\\App.Tests\\App.Tests.csproj", "{2}"
EndProject
Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "App.SecurityTests", "test\\App.SecurityTests\\App.SecurityTests.csproj", "{3}"
EndProject
Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "App.Bench", "perf\\App.Bench\\App.Bench.csproj", "{4}"
EndProject
"""
TEST_CSPROJ = '<Project><ItemGroup><PackageReference Include="Microsoft.NET.Test.Sdk" Version="1" /></ItemGroup></Project>'


def _repo(tmp_path, app_dir: str, app_yml: dict | None):
    root = tmp_path / "repo"
    base = root / app_dir if app_dir != "." else root
    (root / "harness" / "config").mkdir(parents=True)
    if app_yml is not None:
        (root / "harness" / "config" / "app.yml").write_text(yaml.safe_dump(app_yml))
    base.mkdir(parents=True, exist_ok=True)
    (base / "App.sln").write_text(SLN)
    (base / "src/App.Web").mkdir(parents=True)
    (base / "src/App.Web/App.Web.csproj").write_text("<Project />")
    for p in ("test/App.Tests/App.Tests.csproj", "test/App.SecurityTests/App.SecurityTests.csproj",
              "perf/App.Bench/App.Bench.csproj"):
        (base / p).parent.mkdir(parents=True, exist_ok=True)
        (base / p).write_text(TEST_CSPROJ)
    return root


def test_no_app_yml_means_the_repo_root(tmp_path):
    root = _repo(tmp_path, ".", None)
    app = A.load(root)
    assert (app.root, app.solution, app.global_json, app.infra_dir) == (".", "App.sln", "global.json", "infra")
    assert A.env_lines(app) == ["APP_ROOT=.", "APP_SOLUTION=App.sln", "APP_GLOBAL_JSON=global.json", "APP_INFRA_DIR=infra"]


def test_app_in_a_subfolder(tmp_path):
    root = _repo(tmp_path, "app", {"version": 1, "root": "app", "infra_dir": "deploy/bicep"})
    app = A.load(root)
    assert app.solution == "app/App.sln" and app.global_json == "app/global.json" and app.infra_dir == "app/deploy/bicep"
    assert "APP_SOLUTION=App.sln" in A.env_lines(app)   # relative to APP_ROOT: dotnet runs there


@pytest.mark.parametrize("bad", [{"root": "../elsewhere"}, {"root": "/abs"}, {"root": "missing"},
                                 {"infra_dir": "../x"}, {"solution": "Nope.sln"}, {"colour": "blue"},
                                 {"nuget_config": "NuGet.Config"}, {"test_globs": []}])
def test_bad_app_yml_is_a_configuration_error(tmp_path, bad):
    root = _repo(tmp_path, ".", {"version": 1, **bad})
    with pytest.raises(PolicyError):
        A.load(root)


def test_test_projects_are_found_from_a_solution_in_a_subfolder(tmp_path, monkeypatch):
    # .sln project paths are relative to the .sln folder; the harness returns them repo-relative
    root = _repo(tmp_path, "app", {"version": 1, "root": "app", "test_globs": ["test/**/*.csproj"]})
    monkeypatch.setattr(M, "REPO", root)
    monkeypatch.setattr(M, "SETTINGS", root / "harness" / "config")
    monkeypatch.setattr(M, "CENTRAL", root / "harness" / "config")
    sec, unit = M._test_projects()
    assert sec == ["app/test/App.SecurityTests/App.SecurityTests.csproj"]
    assert unit == ["app/test/App.Tests/App.Tests.csproj"]        # perf/ is outside test_globs


def test_default_test_globs_take_every_test_project(tmp_path, monkeypatch):
    root = _repo(tmp_path, ".", None)
    monkeypatch.setattr(M, "REPO", root)
    monkeypatch.setattr(M, "SETTINGS", root / "harness" / "config")
    monkeypatch.setattr(M, "CENTRAL", root / "harness" / "config")
    sec, unit = M._test_projects()
    assert unit == ["perf/App.Bench/App.Bench.csproj", "test/App.Tests/App.Tests.csproj"]


def test_glob_match():
    assert M._glob_match("test/A/A.csproj", "test/**/*.csproj")
    assert M._glob_match("A.csproj", "**/*.csproj")
    assert not M._glob_match("perf/A/A.csproj", "test/**/*.csproj")


def test_this_repo_app_yml_loads():
    try:
        app = A.load(REPO)
    except PolicyError as exc:
        if not any(REPO.rglob("*.sln")):
            pytest.skip(f"no application in this checkout (a harness-only copy): {exc}")
        raise
    assert (REPO / app.solution).is_file() and (REPO / app.global_json).is_file() and (REPO / app.infra_dir).is_dir()
    if app.anonymous_allowlist_file:
        assert (REPO / app.anonymous_allowlist_file).is_file(), "app.yml anonymous_allowlist_file does not exist"


# --------------------------------------------------------------------------- one place

# Where code and config may not name the app's location: it comes from app.yml.
CODE = [".github/workflows", ".github/actions", "harness/lib", "harness/validate", "harness/config",
        "harness/azure/setup.sh", "harness/report", ".github/dependabot.yml", ".github/CODEOWNERS",
        "harness/versions.yml", "harness/github/repo-baseline/baseline.toml"]
APP_NAMES = re.compile(r"HarnessSample|sample-app")
HARD_CODED = re.compile(r"""-d\s+infra\b|--dir\s+infra\b|["']infra/\*\*|grep\s+-qx\s+'?global\.json|"[A-Za-z]+\.sln\"""")


def _files():
    for entry in CODE:
        p = REPO / entry
        for f in ([p] if p.is_file() else sorted(x for x in p.rglob("*") if x.is_file())):
            if f.name == "app.yml" or "__pycache__" in f.parts or f.suffix == ".md":
                continue
            yield f


def test_app_location_comes_only_from_app_yml():
    bad = []
    for f in _files():
        lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
        for i, line in enumerate(lines):
            marked = "TEST REPO" in line or (i > 0 and "TEST REPO" in lines[i - 1])
            if APP_NAMES.search(line) and not marked:
                bad.append(f"{f.relative_to(REPO)}:{i + 1}: names the sample app; read it from harness/config/app.yml "
                           "(or mark a value this repo needs with # TEST REPO)")
            if HARD_CODED.search(line):
                bad.append(f"{f.relative_to(REPO)}:{i + 1}: hard-coded app path; use APP_* from app-env or harnesslib.app")
    assert not bad, "\n".join(bad)


def test_the_guard_sees_what_it_should():
    assert APP_NAMES.search("dotnet restore HarnessSample.sln")
    assert HARD_CODED.search('docker run checkov -d infra --framework bicep')
    assert HARD_CODED.search("grep -qx 'global.json'")
    assert not HARD_CODED.search('-d "$APP_INFRA_DIR"')


# --------------------------------------------------------------------------- PR-03 accepted advisories

def test_dependency_review_allow_takes_only_active_pr03_ghsas(tmp_path, monkeypatch, capsys):
    cfg = tmp_path / "harness" / "config"
    cfg.mkdir(parents=True)
    rows = [
        {"id": "EX-1", "check": "PR-03", "finding": "GHSA-aaaa-bbbb-cccc", "reason": "r", "owner": "[Dev lead]",
         "approved_by": "[Security owner]", "severity": "high", "created": "2026-12-14", "expires": "2027-01-13"},
        {"id": "EX-2", "check": "PR-03", "finding": "GHSA-dddd-eeee-ffff", "reason": "r", "owner": "[Dev lead]",
         "approved_by": "[Security owner]", "expires": "2026-12-01"},             # expired: not passed on
        {"id": "EX-3", "check": "PR-01", "finding": "GHSA-gggg-hhhh-iiii", "reason": "r", "owner": "[Dev lead]",
         "approved_by": "[Security owner]", "expires": "2027-01-13"},             # another check
    ]
    (cfg / "suppressions.yml").write_text(yaml.safe_dump({"version": 1, "suppressions": rows}))
    monkeypatch.setattr(M, "SETTINGS", cfg)
    monkeypatch.setattr(M, "CENTRAL", cfg)
    monkeypatch.setattr(M, "_today", lambda: __import__("datetime").date(2026, 12, 15))
    M.cmd_dependency_review_allow(None)
    assert capsys.readouterr().out.strip() == "GHSA-aaaa-bbbb-cccc"
