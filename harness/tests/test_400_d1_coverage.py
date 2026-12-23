"""4.0.0 group D1: HX-COVERAGE and the coverage detector (plan 3.4). Synthetic repos only: each test
builds a small product repo and a small harness tree (the real capability table, made-up reusable
workflows) in tmp_path. Nothing here reads the harness repo's own workflows or names its gaps."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from harnesslib import app as appcfg
from harnesslib import coverage as cov
from harnesslib import result
from harnesslib.policy import PolicyError
from harnesslib.selfimprove import config, detect, detect_coverage
from harnesslib.selfimprove.model import RISK, Category, LockedClass

HARNESS = Path(__file__).resolve().parents[1]
CAPS = HARNESS / "config" / cov.CAPABILITIES_FILE
SHA = "0123456789abcdef0123456789abcdef01234567"
HX = "acme/harness"

GATE_WF = """\
name: gate
on:
  workflow_call:
    inputs:
      settings-dir: {type: string, default: .harness}
jobs:
  sast:
    runs-on: ubuntu-24.04
    steps:
      - name: scan
        run: |
          mkdir -p "$RUNNER_TEMP/semgrep" "$RUNNER_TEMP/checkov" "$RUNNER_TEMP/zizmor" "$RUNNER_TEMP/gitleaks"
          echo "zizmor and checkov run elsewhere" > "$RUNNER_TEMP/zizmor/zizmor.json"
          python -m tool parse-semgrep --report "$RUNNER_TEMP/semgrep/semgrep.json"
          docker run --rm -v "$PWD":/src -v "$HARNESS_HOME":/harness:ro -w /src "$SEMGREP_IMAGE" sh -c \\
            'semgrep scan --config p/csharp --config p/secrets --config /harness/rules --metrics=off --json'
  iac:
    runs-on: ubuntu-24.04
    steps:
      - env:
          CANARY: /harness/canary/a.bicep
        run: |
          docker run --rm -v "$PWD":/repo -v "$HARNESS_HOME":/harness:ro -w /repo "$CHECKOV_IMAGE" -f "$CANARY" --framework bicep
          mkdir -p "$RUNNER_TEMP/checkov"
          docker run --rm -v "$PWD":/repo -v "$HARNESS_HOME":/harness:ro -w /repo "$CHECKOV_IMAGE" -d "$APP_INFRA_DIR" --framework bicep \
            -o json > "$RUNNER_TEMP/checkov/checkov.json"
          python -m tool parse-checkov --dir "$APP_INFRA_DIR" --report "$RUNNER_TEMP/checkov/checkov.json"
  deps:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/dependency-review-action@{sha}
      - run: dotnet restore "$APP_SOLUTION"
  secrets:
    runs-on: ubuntu-24.04
    steps:
      - run: docker run --rm "$GITLEAKS_IMAGE" dir /repo
""".replace("{sha}", SHA)

SCAN_WF = """\
on:
  workflow_call: {}
jobs:
  analyze:
    runs-on: ubuntu-24.04
    steps:
      - uses: github/codeql-action/init@{sha}
        with:
          languages: csharp
          build-mode: none
""".replace("{sha}", SHA)

CALLER = """\
on: [pull_request]
jobs:
  gate:
    uses: acme/harness/.github/workflows/sec-gate.yml@{sha}
  scan:
    uses: acme/harness/.github/workflows/code-scan.yml@{sha}
""".replace("{sha}", SHA)


def _w(root: Path, rel: str, text: str = "x\n") -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


@pytest.fixture
def hx(tmp_path) -> Path:
    """A harness tree: <tmp>/hx/harness (home, with the real capability table) and its workflows."""
    home = tmp_path / "hx" / "harness"
    (home / "config").mkdir(parents=True)
    shutil.copy(CAPS, home / "config" / cov.CAPABILITIES_FILE)
    _w(home, "rules/extra.yml", "rules:\n  - id: r1\n    languages: [csharp]\n    pattern: x\n")
    _w(tmp_path / "hx", ".github/workflows/sec-gate.yml", GATE_WF)
    _w(tmp_path / "hx", ".github/workflows/code-scan.yml", SCAN_WF)
    return home


def product(tmp_path: Path, caller: bool = True, dependabot: str | None = "nuget") -> Path:
    """A .NET product repo that calls the harness workflows and has a Dependabot entry for nuget."""
    repo = tmp_path / "app"
    _w(repo, "App.sln", "Microsoft Visual Studio Solution File\n")
    for i in range(4):
        _w(repo, f"src/Api/C{i}.cs", f"class C{i} {{}}\n")
    _w(repo, "infra/main.bicep", "param x string\n")
    if caller:
        _w(repo, ".github/workflows/gate.yml", CALLER)
    if dependabot:
        _w(repo, ".github/dependabot.yml",
           f"version: 2\nupdates:\n  - package-ecosystem: {dependabot}\n    directory: /\n"
           "  - package-ecosystem: github-actions\n    directory: /\n")
    return repo


def _git(repo: Path) -> None:
    git = ["git", "-C", str(repo)]
    subprocess.run(git + ["init", "-q"], check=True)
    subprocess.run(git + ["add", "-A"], check=True)


def gaps(repo: Path, home: Path, **kw):
    app = appcfg.load(repo, config_dir=repo / ".harness")
    return cov.inventory(repo, home, app, harness_repo=kw.pop("harness_repo", HX), **kw)


def ids(rep) -> list[str]:
    return [g.identity for g in rep.gaps]


def lang_files(repo: Path, ext: str, n: int, folder: str = "svc", text: str = "x\n"):
    for i in range(n):
        _w(repo, f"{folder}/f{i}{ext}", text)


# ------------------------------------------------------------------------------------- baseline


def test_a_covered_repo_has_no_gaps(tmp_path, hx):
    rep = gaps(product(tmp_path), hx)
    assert rep.gaps == [] and rep.items >= 2 and not rep.coverage.incomplete
    tools = {u.tool for u in rep.coverage.uses}
    assert {"semgrep", "checkov", "codeql", "dependency-review", "dotnet-restore", "gitleaks"} <= tools
    # The canary scan points outside the repo: only the infra_dir scan counts.
    assert [u.scope for u in rep.coverage.uses if u.tool == "checkov"] == [["infra"]]
    # A harness command that only reads a scanner's report is not a scanner run.
    assert all(u.where == "harness:sec-gate.yml" for u in rep.coverage.uses if u.tool != "codeql")


def test_rule_files_count_their_languages(tmp_path, hx):
    rep = gaps(product(tmp_path), hx)
    semgrep = [u for u in rep.coverage.uses if u.tool == "semgrep"]
    assert semgrep and semgrep[0].covers["languages"] == {"csharp"}


# ------------------------------------------------------------------------------------ languages


def test_new_language_through_harness_callers_is_a_new_gate(tmp_path, hx):
    repo = product(tmp_path)
    lang_files(repo, ".go", 4)
    rep = gaps(repo, hx)
    assert ids(rep) == ["coverage:language:go:code-scanning"]
    g = rep.gaps[0]
    assert g.count == 4 and g.tools == ["codeql", "semgrep"] and not g.in_repo and g.where == []
    s = detect_coverage.to_signal(g, "acme/app", False, HX)
    assert s.category == Category.NEW_GATE.value and s.target_repo == HX and RISK[Category(s.category)].value == "high"


def test_new_language_with_own_code_scan_is_repo_config(tmp_path, hx):
    repo = product(tmp_path)
    _w(repo, ".github/workflows/codeql.yml", "on: {push: {}}\njobs:\n  a:\n    runs-on: x\n    steps:\n"
       f"      - uses: github/codeql-action/init@{SHA}\n        with:\n          languages: csharp\n")
    lang_files(repo, ".go", 3)
    rep = gaps(repo, hx)
    g = rep.gaps[0]
    assert g.identity == "coverage:language:go:code-scanning" and g.in_repo and g.where == [".github/workflows/codeql.yml"]
    s = detect_coverage.to_signal(g, "acme/app", False, HX)
    assert s.category == Category.REPO_CONFIG.value and s.target_repo == ""


@pytest.mark.parametrize("languages", ["csharp, go", "csharp\n go", "${{ matrix.language }}"])
def test_language_listed_in_the_scan_is_covered(tmp_path, hx, languages):
    repo = product(tmp_path)
    _w(repo, ".github/workflows/codeql.yml",
       "on: [push]\njobs:\n  a:\n    runs-on: x\n    strategy:\n      matrix:\n        language: [csharp, go]\n    steps:\n"
       f"      - uses: github/codeql-action/init@{SHA}\n        with:\n          languages: {json.dumps(languages)}\n")
    lang_files(repo, ".go", 5)
    assert gaps(repo, hx).gaps == []


def test_code_scan_without_languages_detects_them_itself(tmp_path, hx):
    repo = product(tmp_path)
    _w(repo, ".github/workflows/codeql.yml", f"on: [push]\njobs:\n  a:\n    runs-on: x\n    steps:\n"
       f"      - uses: github/codeql-action/init@{SHA}\n")
    lang_files(repo, ".rs", 4)
    assert gaps(repo, hx).gaps == []


def test_default_setup_counts_as_coverage(tmp_path, hx):
    repo = product(tmp_path)
    lang_files(repo, ".kt", 4)
    assert ids(gaps(repo, hx)) == ["coverage:language:kotlin:code-scanning"]
    assert gaps(repo, hx, default_setup=["java-kotlin"]).gaps == []


def test_a_workflow_that_only_runs_when_called_is_not_coverage(tmp_path, hx):
    repo = product(tmp_path)
    _w(repo, ".github/workflows/lib.yml", "on: {workflow_call: {}}\njobs:\n  a:\n    runs-on: x\n    steps:\n"
       f"      - uses: github/codeql-action/init@{SHA}\n        with: {{languages: go}}\n")
    lang_files(repo, ".go", 3)
    assert ids(gaps(repo, hx)) == ["coverage:language:go:code-scanning"]
    _w(repo, ".github/workflows/use.yml", "on: [push]\njobs:\n  a:\n    uses: ./.github/workflows/lib.yml\n")
    assert gaps(repo, hx).gaps == []


def test_threshold_vendored_generated_and_excluded_paths(tmp_path, hx):
    repo = product(tmp_path)
    lang_files(repo, ".rb", 2, folder="tools")
    rep = gaps(repo, hx)
    # Below min_files: no language gap, but the folder is reported as files only the secrets scan reads.
    assert ids(rep) == ["coverage:files:tools:ruby:code-scanning"]
    _w(repo, ".harness/app.yml", "version: 1\ncoverage:\n  min_files: 2\n")
    assert ids(gaps(repo, hx)) == ["coverage:language:ruby:code-scanning"]
    _w(repo, ".harness/app.yml", "version: 1\ncoverage:\n  exclude: ['tools/**']\n")
    assert gaps(repo, hx).gaps == []
    _w(repo, ".harness/app.yml", "version: 1\n")
    _w(repo, ".gitattributes", "tools/** linguist-generated\n")
    assert gaps(repo, hx).gaps == []
    (repo / ".gitattributes").unlink()
    shutil.move(str(repo / "tools"), str(repo / "vendor"))
    assert gaps(repo, hx).gaps == []


def test_interpreter_line_names_the_language(tmp_path, hx):
    repo = product(tmp_path)
    for i in range(3):
        _w(repo, f"bin/run{i}", "#!/usr/bin/env ruby\nputs 1\n")
    _git(repo)                                 # tracked: a bin/ folder in the index is source
    assert ids(gaps(repo, hx)) == ["coverage:language:ruby:code-scanning"]


def test_build_output_counts_only_without_a_git_index(tmp_path, hx):
    repo = product(tmp_path)
    lang_files(repo, ".rb", 3, folder="out/gen")
    assert gaps(repo, hx).gaps == []           # no git index: a build folder is left out
    _git(repo)
    assert ids(gaps(repo, hx)) == ["coverage:language:ruby:code-scanning"]   # tracked on purpose


def test_a_tool_name_outside_a_command_is_not_a_run():
    run = ("docker", "podman")
    heads = cov._heads('mkdir -p "$RUNNER_TEMP/checkov" && docker run --rm -v "$PWD":/r -w /r "$CHECKOV_IMAGE" -d infra', run)
    assert heads[0].startswith("mkdir") and heads[-1] == "checkov -d infra"
    assert cov._heads("python -m x parse-checkov --report a/checkov.json", run) == ["python -m x parse-checkov --report a/checkov.json"]
    assert cov._heads("docker run --rm bridgecrew/checkov:3.2 -f a.tf", run)[-1] == "checkov -f a.tf"
    assert any(h.startswith("semgrep scan") for h in cov._heads("docker run img sh -c 'git x && semgrep scan --config p/go'", run))


def test_markup_and_data_are_not_source(tmp_path, hx):
    repo = product(tmp_path)
    for i in range(5):
        _w(repo, f"docs/p{i}.md")
        _w(repo, f"conf/c{i}.json", "{}")
    assert gaps(repo, hx).gaps == []


# ------------------------------------------------------------------------------ infrastructure


def test_terraform_outside_the_scanned_framework_is_a_new_gate(tmp_path, hx):
    repo = product(tmp_path)
    _w(repo, "infra/main.tf", 'resource "a" "b" {}\n')
    rep = gaps(repo, hx)
    assert "coverage:infrastructure:terraform:iac-scan" in ids(rep)
    g = next(g for g in rep.gaps if g.area == "infrastructure")
    assert "checkov" in g.tools and not g.in_repo
    assert detect_coverage.to_signal(g, "acme/app", False, HX).category == Category.NEW_GATE.value


def test_terraform_outside_the_scanned_folder_is_repo_config(tmp_path, hx):
    repo = product(tmp_path)
    _w(repo, ".github/workflows/iac.yml", "on: [push]\njobs:\n  a:\n    runs-on: x\n    steps:\n"
       "      - run: checkov -d infra --framework terraform bicep\n")
    _w(repo, "infra/main.tf", 'resource "a" "b" {}\n')
    assert [i for i in ids(gaps(repo, hx)) if "infrastructure" in i] == []
    _w(repo, "deploy/net.tf", 'resource "a" "c" {}\n')
    rep = gaps(repo, hx)
    g = next(g for g in rep.gaps if g.area == "infrastructure")
    assert g.identity == "coverage:infrastructure:terraform:iac-scan" and g.paths == ["deploy/net.tf"]
    assert g.in_repo and "outside the scanned folders" in g.detail
    assert detect_coverage.to_signal(g, "acme/app", False, HX).category == Category.REPO_CONFIG.value


def test_signature_decides_json_and_yaml_infrastructure(tmp_path, hx):
    repo = product(tmp_path)
    _w(repo, "k8s/app.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: a}\n")
    _w(repo, "conf/other.yaml", "apiVersion: 1\nname: not-kubernetes\n")
    rep = gaps(repo, hx)
    g = [g for g in rep.gaps if g.area == "infrastructure"]
    assert [x.identity for x in g] == ["coverage:infrastructure:kubernetes:iac-scan"] and g[0].paths == ["k8s/app.yaml"]


# ----------------------------------------------------------------------------------- ecosystems


def test_new_ecosystem_needs_dependabot_and_a_gate(tmp_path, hx):
    repo = product(tmp_path)
    _w(repo, "mix.exs", "defmodule X do\nend\n")
    _w(repo, "mix.lock", "%{}\n")
    rep = gaps(repo, hx)
    eco = [g for g in rep.gaps if g.area == "ecosystem"]
    assert [g.identity for g in eco] == ["coverage:ecosystem:mix:dependabot", "coverage:ecosystem:mix:gate"]
    dep, gate = eco
    assert dep.in_repo and detect_coverage.to_signal(dep, "acme/app", False, HX).category == Category.REPO_CONFIG.value
    assert detect_coverage.to_signal(dep, "acme/app", False, HX).allowed_paths == [".github/dependabot.yml", ".harness/updates.yml"]
    assert gate.tools and not gate.in_repo
    assert detect_coverage.to_signal(gate, "acme/app", False, HX).category == Category.NEW_GATE.value


def test_ecosystem_with_dependabot_and_a_gate_is_covered(tmp_path, hx):
    repo = product(tmp_path, dependabot="cargo")
    _w(repo, ".github/dependabot.yml", "version: 2\nupdates:\n  - {package-ecosystem: cargo, directory: /}\n"
       "  - {package-ecosystem: nuget, directory: /}\n  - {package-ecosystem: github-actions, directory: /}\n")
    _w(repo, "Cargo.toml", "[package]\n")
    assert [i for i in ids(gaps(repo, hx)) if "ecosystem" in i] == []


def test_dependabot_folders_exact_glob_and_recursive(tmp_path, hx):
    repo = product(tmp_path)
    _w(repo, "apps/a/Cargo.toml")
    _w(repo, "apps/b/Cargo.toml")
    _w(repo, ".github/dependabot.yml", "version: 2\nupdates:\n  - {package-ecosystem: cargo, directory: /apps/a}\n"
       "  - {package-ecosystem: nuget, directory: /}\n  - {package-ecosystem: github-actions, directory: /}\n")
    g = next(g for g in gaps(repo, hx).gaps if g.identity == "coverage:ecosystem:cargo:dependabot")
    assert g.paths == ["apps/b/Cargo.toml"] and g.count == 1
    _w(repo, ".github/dependabot.yml", "version: 2\nupdates:\n  - {package-ecosystem: cargo, directories: ['/apps/*']}\n"
       "  - {package-ecosystem: nuget, directory: /}\n  - {package-ecosystem: github-actions, directory: /}\n")
    assert [i for i in ids(gaps(repo, hx)) if "ecosystem" in i] == []
    # nuget is recursive: the root entry covers projects in any folder.
    assert "coverage:ecosystem:nuget:dependabot" not in ids(gaps(repo, hx))


def test_no_dependabot_file_lists_every_ecosystem(tmp_path, hx):
    repo = product(tmp_path, dependabot=None)
    _w(repo, "src/Api/Api.csproj", "<Project />\n")
    got = ids(gaps(repo, hx))
    assert "coverage:ecosystem:nuget:dependabot" in got and "coverage:ecosystem:github-actions:dependabot" in got


# ------------------------------------------------------------------------------------ pipelines


def test_workflow_with_secrets_outside_the_harness_is_a_locked_issue(tmp_path, hx):
    repo = product(tmp_path)
    _w(repo, ".github/workflows/deploy.yml", "on: [push]\njobs:\n  a:\n    runs-on: x\n    steps:\n"
       "      - run: echo deploy\n        env: {TOKEN: '${{ secrets.DEPLOY_TOKEN }}'}\n")
    _w(repo, ".github/workflows/plain.yml", "on: [push]\njobs:\n  a:\n    runs-on: x\n    steps:\n"
       "      - run: echo '${{ secrets.GITHUB_TOKEN }}'\n")
    rep = gaps(repo, hx)
    g = [g for g in rep.gaps if g.area == "pipeline"]
    assert len(g) == 1 and g[0].paths == [".github/workflows/deploy.yml"]
    s = detect_coverage.to_signal(g[0], "acme/app", False, HX)
    assert s.locked_class == LockedClass.WORKFLOW_HARDENING.value and s.issue_only
    # A pipeline scan of workflows covers it.
    _w(repo, ".github/workflows/lint.yml", "on: [push]\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: zizmor .\n")
    assert [g for g in gaps(repo, hx).gaps if g.area == "pipeline"] == []


def test_cloud_login_and_other_ci_files(tmp_path, hx):
    repo = product(tmp_path)
    _w(repo, ".github/workflows/cd.yml", "on: [push]\njobs:\n  a:\n    runs-on: x\n    steps:\n"
       f"      - uses: azure/login@{SHA}\n")
    _w(repo, "Jenkinsfile", "pipeline {}\n")
    got = [g.identity for g in gaps(repo, hx).gaps if g.area == "pipeline"]
    assert len(got) == 2 and any(":jenkins:" in i for i in got)


def test_caller_with_secrets_is_covered_by_the_harness(tmp_path, hx):
    repo = product(tmp_path)
    _w(repo, ".github/workflows/gate.yml", CALLER + "    secrets: {AZ: '${{ secrets.AZ }}'}\n")
    assert [g for g in gaps(repo, hx).gaps if g.area == "pipeline"] == []


# ------------------------------------------------------------------- build scope, tests, entries


def test_build_scope_projects_and_solutions(tmp_path, hx):
    repo = product(tmp_path)
    _w(repo, "App.sln", 'Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "Api", "src\\Api\\Api.csproj", "{1}"\n'
       'Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "Api.Tests", "test\\Api.Tests\\Api.Tests.csproj", "{2}"\n')
    _w(repo, "src/Api/Api.csproj", "<Project />\n")
    _w(repo, "test/Api.Tests/Api.Tests.csproj", '<Project><PackageReference Include="Microsoft.NET.Test.Sdk" /></Project>\n')
    _w(repo, "tools/Uploader/Uploader.csproj", "<Project />\n")
    _w(repo, "Other.sln", "x\n")
    _w(repo, ".harness/app.yml", "version: 1\nsolution: App.sln\ntest_globs: ['tests/**/*.csproj']\n")
    got = [g.identity for g in gaps(repo, hx).gaps if g.area == "build-scope"]
    assert got == ["coverage:build-scope:other.sln:build", "coverage:build-scope:test-api.tests-api.tests.csproj:test-globs",
                   "coverage:build-scope:tools-uploader-uploader.csproj:build"]
    _w(repo, ".harness/app.yml", "version: 1\nsolution: App.sln\nprojects_not_built: [tools/Uploader/Uploader.csproj]\n")
    got = [g.identity for g in gaps(repo, hx).gaps if g.area == "build-scope"]
    assert got == ["coverage:build-scope:other.sln:build"]


def test_critical_path_without_a_marked_test(tmp_path, hx):
    repo = product(tmp_path)
    _w(repo, "src/Api/TokenAuthController.cs", "class TokenAuthController { void Authenticate() {} }\n")
    _w(repo, ".harness/app.yml", "version: 1\ncritical_paths:\n  - name: sign-in\n    files: ['src/**/TokenAuth*.cs']\n"
       "    contains: ['Authenticate']\n    example: examples/SignInTests.cs\n")
    rep = gaps(repo, hx)
    g = [g for g in rep.gaps if g.area == "critical-path"]
    assert [x.identity for x in g] == ["coverage:critical-path:sign-in:test"] and g[0].where == ["examples/SignInTests.cs"]
    s = detect_coverage.to_signal(g[0], "acme/app", False, HX)
    assert s.category == Category.MISSING_TEST.value and RISK[Category(s.category)].value == "low"
    _w(repo, "test/Api.Tests/SignIn.cs", '[Trait("Harness", "critical:sign-in")] class SignIn {}\n')
    assert [g for g in gaps(repo, hx).gaps if g.area == "critical-path"] == []


def test_critical_path_with_no_code_is_no_gap(tmp_path, hx):
    repo = product(tmp_path)
    _w(repo, ".harness/app.yml", "version: 1\ncritical_paths:\n  - name: tenants\n    files: ['src/**/Tenant*.cs']\n")
    assert [g for g in gaps(repo, hx).gaps if g.area == "critical-path"] == []


def test_entry_points_no_test_names(tmp_path, hx):
    repo = product(tmp_path)
    _w(repo, "src/Web/Web.csproj", "<Project />\n")
    _w(repo, "src/Web/OrdersController.cs", "public class OrdersController : ControllerBase {}\n")
    _w(repo, "src/Web/UsersAppService.cs", "public class UsersAppService {}\n")
    _w(repo, "test/Web.Tests/Web.Tests.csproj", '<Project><PackageReference Include="Microsoft.NET.Test.Sdk" /></Project>\n')
    _w(repo, "test/Web.Tests/UsersTests.cs", "class UsersTests { UsersAppService s; }\n")
    g = [g for g in gaps(repo, hx).gaps if g.area == "entry-point"]
    assert [x.identity for x in g] == ["coverage:entry-point:web:test"] and g[0].paths == ["src/Web/OrdersController.cs"]
    assert detect_coverage.to_signal(g[0], "acme/app", False, HX).category == Category.MISSING_TEST.value


# ---------------------------------------------------------------------- resolution and failure


def test_unreadable_harness_workflow_invents_no_tool_gaps(tmp_path, hx):
    repo = product(tmp_path)
    (hx.parent / ".github" / "workflows" / "code-scan.yml").unlink()
    lang_files(repo, ".go", 4)
    _w(repo, "mix.exs")
    rep = gaps(repo, hx)
    assert rep.coverage.incomplete and ids(rep) == ["coverage:ecosystem:mix:dependabot"]
    out = detect.run(_ctx(repo, hx), ["coverage"])
    assert out.signals == [] and out.failed and "IncompleteInventory" in out.failed[0]


def test_reusable_workflow_of_another_owner_is_not_the_harness(tmp_path, hx):
    repo = product(tmp_path)
    _w(repo, ".github/workflows/gate.yml", CALLER.replace("acme/harness", "other/thing"))
    rep = gaps(repo, hx)
    assert not rep.coverage.uses and not rep.coverage.incomplete and rep.coverage.unresolved
    assert "coverage:language:csharp:code-scanning" in ids(rep)


def test_harness_workflows_dir_from_the_environment(tmp_path, hx, monkeypatch):
    repo = product(tmp_path)
    moved = tmp_path / "wf"
    shutil.move(str(hx.parent / ".github" / "workflows"), str(moved))
    assert gaps(repo, hx).coverage.incomplete
    monkeypatch.setenv("HARNESS_WORKFLOWS_DIR", str(moved))
    assert gaps(repo, hx).gaps == []


def test_unknown_setting_value_is_noted_not_guessed(tmp_path, hx):
    repo = product(tmp_path)
    _w(repo, ".github/workflows/codeql.yml", "on: [push]\njobs:\n  a:\n    runs-on: x\n    steps:\n"
       f"      - uses: github/codeql-action/init@{SHA}\n        with: {{languages: '${{{{ vars.LANGS }}}}'}}\n")
    rep = gaps(repo, hx)
    assert any("cannot be read" in u for u in rep.coverage.unresolved) and rep.gaps == []


def test_capability_table_errors_are_configuration_errors(tmp_path, hx):
    f = hx / "config" / cov.CAPABILITIES_FILE
    text = f.read_text()
    f.write_text(text.replace("  go:          { kind: programming,", "  go:          { kind: programming, extra: 1,", 1))
    with pytest.raises(PolicyError, match="exactly the keys"):
        cov.load_capabilities(hx)
    f.write_text(text.replace("{ languages: [go], ecosystems", "{ languages: [nolang], ecosystems", 1))
    with pytest.raises(PolicyError, match="unknown"):
        cov.load_capabilities(hx)


def test_identity_items_are_clean():
    assert cov.clean_item("Tools/Up Loader/X.csproj") == "tools-up-loader-x.csproj"
    assert cov.clean_item("") == "root"
    assert cov.Gap("language", "go", "code-scanning").identity == "coverage:language:go:code-scanning"


# ----------------------------------------------------------------------------- main and detect


def _main(repo: Path, home: Path, monkeypatch, out: Path | None = None) -> tuple[int, result.Result]:
    monkeypatch.setenv("HARNESS_HOME", str(home))
    monkeypatch.setenv("HARNESS_RESULTS_DIR", str(repo.parent / "results"))
    monkeypatch.setenv("HARNESS_REPO_ROOT", str(repo))
    monkeypatch.delenv("HARNESS_SETTINGS_DIR", raising=False)
    rc = cov.main(argparse.Namespace(out=str(out) if out else "", repo_root=str(repo)))
    return rc, result.read(result.path_for(repo.parent / "results", cov.CHECK_ID))


def test_main_pass_fail_and_out(tmp_path, hx, monkeypatch):
    repo = product(tmp_path)
    rc, r = _main(repo, hx, monkeypatch)
    assert rc == 0 and r.status == "PASS" and r.total == r.passed >= 1
    lang_files(repo, ".go", 4)
    rc, r = _main(repo, hx, monkeypatch, tmp_path / "gaps.json")
    assert rc == 0 and r.status == "FAIL" and r.reason == "coverage_gaps" and r.new_findings == 1
    data = json.loads((tmp_path / "gaps.json").read_text())
    assert [g["identity"] for g in data["gaps"]] == ["coverage:language:go:code-scanning"]
    found = result.read_findings(tmp_path / "findings", cov.CHECK_ID)
    assert found and found[0]["file"].startswith("svc/")


def test_main_error_when_the_inventory_cannot_be_made(tmp_path, hx, monkeypatch):
    repo = product(tmp_path)
    (hx / "config" / cov.CAPABILITIES_FILE).write_text("version: 1\n")
    rc, r = _main(repo, hx, monkeypatch)
    assert rc == 2 and r.status == "ERROR" and r.reason == "inventory_failed"


def test_main_error_when_a_called_workflow_is_unreadable(tmp_path, hx, monkeypatch):
    repo = product(tmp_path)
    (hx.parent / ".github" / "workflows" / "sec-gate.yml").unlink()
    rc, r = _main(repo, hx, monkeypatch)
    assert rc == 2 and r.status == "ERROR" and r.reason == "inventory_incomplete"


def test_main_runs_without_a_solution(tmp_path, hx, monkeypatch):
    repo = tmp_path / "app"
    lang_files(repo, ".go", 3)
    rc, r = _main(repo, hx, monkeypatch)
    assert rc == 0 and r.status == "FAIL"


class _DefaultSetup:
    def __init__(self, langs):
        self.langs = langs

    def request(self, method, path, body=None, params=None, headers=None):
        assert method == "GET" and path == "/repos/acme/app/code-scanning/default-setup"
        return {"state": "configured", "languages": self.langs}


def _ctx(repo, home, gh=None, central=False):
    return detect.DetectContext(repo="acme/app", repo_root=repo, harness_home=home, settings=config.load(),
                                is_harness_repo=central, harness_repo=HX if not central else "acme/app", gh=gh)


def test_detect_returns_valid_coverage_signals(tmp_path, hx):
    repo = product(tmp_path)
    lang_files(repo, ".go", 4)
    out = detect.run(_ctx(repo, hx), ["coverage"])
    assert not out.failed and not out.not_run
    assert [s.identity for s in out.signals] == ["coverage:language:go:code-scanning"]
    s = out.signals[0]
    assert s.kind == "coverage" and s.target_repo == HX and s.title.startswith("Coverage: 4 go files")
    assert s.data["tools"] == ["codeql", "semgrep"] and len(s.evidence) == 4
    # Read through the default setup: covered.
    assert detect.run(_ctx(repo, hx, gh=_DefaultSetup(["go"])), ["coverage"]).signals == []


def test_detect_waits_under_the_default_start_policy(tmp_path, hx):
    repo = product(tmp_path)
    lang_files(repo, ".go", 4)
    s = detect_coverage.detect(_ctx(repo, hx))[0]
    settings = config.load()
    assert settings.start == "low-risk" and not settings.starts_on_its_own(s.category)


def test_detect_in_the_harness_repo_uses_harness_categories(tmp_path, hx):
    repo = product(tmp_path)
    _w(repo, ".github/workflows/codeql.yml", "on: [push]\njobs:\n  a:\n    runs-on: x\n    steps:\n"
       f"      - uses: github/codeql-action/init@{SHA}\n        with: {{languages: csharp}}\n")
    lang_files(repo, ".go", 4)
    _w(repo, "lib/m.zig")
    for i in range(3):
        _w(repo, f"zz/f{i}.zig")
    sigs = {s.identity: s for s in detect_coverage.detect(_ctx(repo, hx, central=True))}
    go = sigs["coverage:language:go:code-scanning"]
    assert go.category == Category.HARNESS_FIX.value and go.target_repo == "" and go.allowed_paths == [".github/workflows/code-scan-extra.yml", "harness/CHANGELOG.md"]
    # No known tool reads it: a new gate.
    assert sigs["coverage:language:zig:code-scanning"].category == Category.NEW_GATE.value


def test_cli_command_writes_the_result(tmp_path, hx):
    repo = product(tmp_path)
    lang_files(repo, ".go", 4)
    env = {**os.environ, "PYTHONPATH": str(HARNESS / "lib"), "HARNESS_HOME": str(hx),
           "HARNESS_RESULTS_DIR": str(tmp_path / "res"), "HARNESS_REPO_ROOT": str(repo)}
    env.pop("HARNESS_SETTINGS_DIR", None)
    p = subprocess.run([sys.executable, "-m", "harnesslib", "coverage", "--out", str(tmp_path / "o.json")],
                       cwd=repo, env=env, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    assert result.read(tmp_path / "res" / "HX-COVERAGE.result").status == "FAIL"
    assert json.loads((tmp_path / "o.json").read_text())["gaps"][0]["area"] == "language"
