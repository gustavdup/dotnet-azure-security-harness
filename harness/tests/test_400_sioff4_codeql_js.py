"""4.0.0-beta.5 SI-off readiness PR-4 (row C1): CodeQL for JavaScript and TypeScript in product repos.

- codeql.yml's `javascript` job finds tracked JavaScript, TypeScript and Vue files (the extensions
  tool-capabilities.yml lists for them), outside node_modules and bower_components. With none, the
  `analyze-javascript` job is skipped, never failed.
- `analyze-javascript` names its language literally (javascript-typescript), so HX-COVERAGE and the
  agent-added scan rules can read it, and uses the C# job's pins, build mode and query suite.
- A product repo with JavaScript that calls the harness codeql.yml has no JavaScript coverage gap.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from harnesslib import app as appcfg
from harnesslib import coverage as cov

ROOT = Path(__file__).resolve().parents[2]
HARNESS = ROOT / "harness"
CODEQL = ROOT / ".github" / "workflows" / "codeql.yml"
CALLER = HARNESS / "templates" / "caller" / "codeql.yml"
CAPS = HARNESS / "config" / cov.CAPABILITIES_FILE
SHA = "0123456789abcdef0123456789abcdef01234567"


def _wf(path: Path) -> dict:
    return yaml.safe_load(path.read_text())


def _jobs() -> dict:
    return _wf(CODEQL)["jobs"]


def _w(root: Path, rel: str, text: str = "x\n") -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


# ------------------------------------------------------------------------------- the find step


def _find(tmp_path: Path, files: list[str]) -> str:
    """Run the find step on a git repo holding these files; its GITHUB_OUTPUT line."""
    repo = tmp_path / "repo"
    repo.mkdir()
    for f in files:
        _w(repo, f)
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    subprocess.run(git + ["init", "-q"], check=True)
    subprocess.run(git + ["add", "-A"], check=True)
    subprocess.run(git + ["commit", "-q", "--allow-empty", "-m", "fixture"], check=True)
    step = next(s for s in _jobs()["javascript"]["steps"] if s.get("id") == "find")
    script = tmp_path / "find.py"
    script.write_text(step["run"])
    out = tmp_path / "out"
    out.write_text("")
    env = {"PATH": os.environ["PATH"], "GITHUB_OUTPUT": str(out)}
    subprocess.run([sys.executable, "-I", str(script)], env=env, cwd=repo, check=True, capture_output=True, text=True)
    return out.read_text().strip()


@pytest.mark.parametrize("files,found", [
    (["src/Web/wwwroot/js/app.js"], "true"),
    (["src/Web/Views/Home/Index.cshtml", "src/Web/wwwroot/view-resources/Home/Index.min.js"], "true"),
    (["client/main.ts"], "true"),
    (["client/App.vue"], "true"),
    (["tools/build.MJS"], "true"),
    (["src/Api/Program.cs", "README.md", "src/Web/wwwroot/css/site.css"], "false"),
    (["node_modules/x/index.js", "src/bower_components/y/y.js", "src/Api/Program.cs"], "false"),
    (["src/node_modules_extra/z.js"], "true"),
    ([], "false"),
])
def test_the_find_step_sees_javascript_and_typescript_only(tmp_path, files, found):
    assert _find(tmp_path, files) == f"found={found}"


def test_the_find_step_uses_the_capability_table_extensions():
    caps = yaml.safe_load(CAPS.read_text())
    covered = caps["tools"]["codeql"]["values"]["javascript-typescript"]["languages"]
    exts = {e for lang in covered for e in caps["languages"][lang]["extensions"]}
    step = next(s for s in _jobs()["javascript"]["steps"] if s.get("id") == "find")
    line = next(ln for ln in step["run"].splitlines() if ln.startswith("EXTENSIONS = "))
    assert set(eval(line.split("=", 1)[1])) == exts   # noqa: S307 - a literal tuple from our own workflow


# -------------------------------------------------------------------------------- the job shape


def test_the_javascript_analysis_runs_only_when_the_repo_holds_javascript():
    jobs = _jobs()
    find, an = jobs["javascript"], jobs["analyze-javascript"]
    assert find["needs"] == ["scope"] and "needs.scope.outputs.run == 'true'" in find["if"]
    assert "vars.HARNESS_CODE_SECURITY == 'true'" in find["if"]
    assert find["permissions"] == {"contents": "read"}
    assert find["outputs"]["found"] == "${{ steps.find.outputs.found }}"
    co = find["steps"][0]["with"]
    assert co["persist-credentials"] is False and co["filter"] == "blob:none"
    assert an["needs"] == ["scope", "javascript"]
    for cond in ("vars.HARNESS_CODE_SECURITY == 'true'", "needs.scope.outputs.run == 'true'",
                 "needs.javascript.outputs.found == 'true'"):
        assert cond in an["if"]


def test_the_javascript_analysis_matches_the_csharp_job():
    jobs = _jobs()
    cs, js = jobs["analyze"], jobs["analyze-javascript"]
    assert [s["uses"] for s in cs["steps"]] == [s["uses"] for s in js["steps"]]
    assert all("@" in s["uses"] and len(s["uses"].split("@")[1]) == 40 for s in js["steps"])
    assert cs["permissions"] == js["permissions"] and cs["runs-on"] == js["runs-on"]
    init = {**js["steps"][1]["with"]}
    assert init == {"languages": "javascript-typescript", "build-mode": "none", "queries": "security-extended"}
    assert js["steps"][2]["with"] == {"category": "/language:javascript-typescript"}
    assert js["steps"][0]["with"] == {"persist-credentials": False}
    # The C# job is unchanged.
    assert cs["steps"][1]["with"]["languages"] == "csharp" and cs["steps"][2]["with"] == {"category": "/language:csharp"}


def test_the_caller_template_needs_nothing_new():
    job = _wf(CALLER)["jobs"]["harness"]
    assert "with" not in job and job["permissions"] == {"contents": "read", "actions": "read", "security-events": "write"}


# ------------------------------------------------------------------------------------- coverage


def test_a_repo_with_javascript_calling_the_harness_codeql_has_no_javascript_gap(tmp_path):
    home = tmp_path / "hx" / "harness"
    (home / "config").mkdir(parents=True)
    shutil.copy(CAPS, home / "config" / cov.CAPABILITIES_FILE)
    shutil.copy(CODEQL, _w(tmp_path / "hx", ".github/workflows/codeql.yml"))
    repo = tmp_path / "app"
    _w(repo, "App.sln", "Microsoft Visual Studio Solution File\n")
    for i in range(3):
        _w(repo, f"src/Api/C{i}.cs", f"class C{i} {{}}\n")
        _w(repo, f"src/Web/wwwroot/js/v{i}.js", "var x = 1;\n")
    _w(repo, "src/Web/wwwroot/js/t.ts", "let y = 2;\n")
    caller = CALLER.read_text().replace("OWNER/HARNESS", "acme/harness").replace("CHANGE-ME-40-char-commit-sha", SHA)
    _w(repo, ".github/workflows/codeql.yml", caller)
    app = appcfg.load(repo, config_dir=repo / ".harness")
    rep = cov.inventory(repo, home, app, harness_repo="acme/harness")
    langs = [g.identity for g in rep.gaps if g.identity.startswith("coverage:language:")]
    assert langs == [], langs
    js = [u for u in rep.coverage.uses if u.tool == "codeql" and "javascript" in u.covers["languages"]]
    assert js and {"javascript", "typescript"} <= js[0].covers["languages"]
    assert not rep.coverage.unresolved
