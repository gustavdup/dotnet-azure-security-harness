"""4.0.0-beta.5 SI-off readiness PR-4 (row C1): CodeQL for JavaScript and TypeScript in product repos.

- codeql.yml's `javascript` job finds tracked JavaScript, TypeScript and Vue files (the extensions
  tool-capabilities.yml lists for them), outside node_modules and bower_components. With none, the
  `analyze-javascript` job is skipped, never failed.
- `analyze-javascript` names its language literally (javascript-typescript), so HX-COVERAGE can read
  it, and uses the C# job's pins, build mode and query suite.
- A product repo with JavaScript that calls the harness codeql.yml has no JavaScript coverage gap.
"""
from __future__ import annotations

import ast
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
    return _run_find(tmp_path, files)[0]


def _run_find(tmp_path: Path, files: list[str]) -> tuple[str, str]:
    """(GITHUB_OUTPUT text, stdout) of the find step, run with the step's own shell line."""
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
    assert step["shell"] == "python3 -I {0}"
    r = subprocess.run([sys.executable, "-I", str(script)], env=env, cwd=repo, check=True, capture_output=True, text=True)
    return out.read_text().strip(), r.stdout


@pytest.mark.parametrize("files,found", [
    (["src/Web/wwwroot/js/app.js"], "true"),
    (["src/Web/wwwroot/view-resources/Home/Index.js"], "true"),
    # CodeQL leaves minified files out and fails with no source seen: a minified-only repo skips.
    (["src/Web/Views/Home/Index.cshtml", "src/Web/wwwroot/view-resources/Home/Index.min.js"], "false"),
    (["src/Web/wwwroot/lib/jquery/jquery.MIN.js", "src/Web/wwwroot/lib/x/x-min.js"], "false"),
    (["src/Web/wwwroot/lib/jquery/jquery.min.js", "src/Web/wwwroot/js/app.js"], "true"),
    # Folders that look vendored are still analysed (CodeQL reads them).
    (["src/lib/app.js"], "true"),
    (["vendor/x.js"], "true"),
    (["dist/x.js"], "true"),
    (["test/x.spec.ts"], "true"),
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
    assert set(_literal(step, "EXTENSIONS")) == exts


def _literal(step: dict, name: str):
    line = next(ln for ln in step["run"].splitlines() if ln.startswith(f"{name} = "))
    return ast.literal_eval(line.split("=", 1)[1].strip())


def test_the_find_step_skips_what_codeql_skips_and_nothing_else():
    step = next(s for s in _jobs()["javascript"]["steps"] if s.get("id") == "find")
    assert _literal(step, "SKIP") == {"node_modules", "bower_components"}
    assert set(_literal(step, "MINIFIED")) == {".min.js", "-min.js"}
    caps = yaml.safe_load(CAPS.read_text())
    assert "**/*.min.js" in caps["skip_paths"]


@pytest.mark.parametrize("name", [
    "!a\n::add-mask::true\n.js",
    "!a\r::add-mask::true\r.js",
    "!a\r\n::set-output name=found::false\n.js",
    "a $(touch pwned) `id`.js",
])
def test_a_file_name_never_reaches_the_log(tmp_path, name):
    """A name with a line break could start a workflow command (::add-mask::true would drop the found
    output and skip the analysis). Only the count is printed."""
    out, stdout = _run_find(tmp_path, [name, "src/b.js"])
    assert out == "found=true"
    assert stdout.count("\n") == 1 and "::" not in stdout and "add-mask" not in stdout, stdout
    assert stdout.strip() == "2 JavaScript or TypeScript file(s): CodeQL analyses them"
    assert not (tmp_path / "repo" / "pwned").exists()


# -------------------------------------------------------------------------------- the job shape


def test_the_javascript_analysis_runs_only_when_the_repo_holds_javascript():
    jobs = _jobs()
    find, an = jobs["javascript"], jobs["analyze-javascript"]
    assert find["needs"] == ["scope"] and "needs.scope.outputs.run == 'true'" in find["if"]
    assert "vars.HARNESS_CODE_SECURITY == 'true'" in find["if"]
    assert find["permissions"] == {"contents": "read"}
    assert find["outputs"]["found"] == "${{ steps.find.outputs.found }}"
    assert find["steps"][0]["with"] == {"persist-credentials": False, "filter": "blob:none", "sparse-checkout": ".github"}
    assert find["if"] == "vars.HARNESS_CODE_SECURITY == 'true' && needs.scope.outputs.run == 'true'"
    assert an["needs"] == ["scope", "javascript"]
    # Fails closed: only an explicit found=false skips; a missing output runs the analysis.
    assert an["if"] == ("vars.HARNESS_CODE_SECURITY == 'true' && needs.scope.outputs.run == 'true' && "
                        "needs.javascript.outputs.found != 'false'")
    for job in (find, an):
        assert "continue-on-error" not in job
        assert not any("continue-on-error" in s for s in job["steps"])


def test_the_javascript_analysis_matches_the_csharp_job():
    jobs = _jobs()
    cs, js = jobs["analyze"], jobs["analyze-javascript"]
    assert [s["uses"] for s in cs["steps"]] == [s["uses"] for s in js["steps"]]
    assert all("@" in s["uses"] and len(s["uses"].split("@")[1]) == 40 for s in js["steps"])
    assert cs["permissions"] == js["permissions"] and cs["runs-on"] == js["runs-on"]
    init = {**js["steps"][1]["with"]}
    assert init == {"languages": "javascript-typescript", "build-mode": "none", "queries": "security-extended"}
    assert js["steps"][2]["with"] == {"category": "harness-codeql/javascript-typescript"}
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


# ------------------------------------------------------------------- EST-07 hold (scan-holds.yml)

from datetime import date, datetime, timezone  # noqa: E402

from harnesslib import estate, scanholds  # noqa: E402
from harnesslib.policy import PolicyError  # noqa: E402

JS_CAT = "harness-codeql/javascript-typescript"
GITHUB_CAT = "/language:javascript-typescript"   # default setup and a team's own CodeQL


def _alert(n, cat=JS_CAT, key=".github/workflows/codeql.yml:harness/analyze-javascript", created="2026-12-28T08:00:00Z",
           sev="high"):
    return {"number": n, "created_at": created, "rule": {"id": "js/x", "security_severity_level": sev},
            "most_recent_instance": {"analysis_key": key, "category": cat}}


def _est07(alerts, now, windows):
    def gh_get(path):
        if "code-scanning/alerts?state=open" in path:
            return 200, alerts
        return 200, []
    return estate.github_alerts(gh_get, "o/r", {"code_security": True}, now, {}, set(), gh_pages=None,
                                scan_windows=windows, today=now.date())


def _product_windows():
    return scanholds.Windows(scanholds.load_central(HARNESS / "config"), central=False)


def test_the_shipped_hold_covers_the_javascript_analysis_for_56_days():
    h = scanholds.load_central(HARNESS / "config")
    (hold,) = [x for x in h.holds if x.where == "every"]
    js = _jobs()["analyze-javascript"]["steps"][2]["with"]["category"]
    assert hold.category == js == JS_CAT
    assert hold.start == date(2026, 12, 28) and hold.until == date(2027, 2, 22)
    new = date(2026, 12, 28)
    assert h.until(JS_CAT, date(2027, 2, 21), new) == date(2027, 2, 22) and h.until(JS_CAT, date(2027, 2, 22), new) is None
    assert h.until(JS_CAT, date(2027, 1, 1), date(2026, 12, 27)) is None   # older than the start date
    assert h.until(JS_CAT, date(2027, 1, 1), None) is None                 # creation date unknown
    assert h.until("/language:csharp", date(2027, 1, 1), new) is None
    assert h.until(GITHUB_CAT, date(2027, 1, 1), new) is None


def test_est07_holds_existing_javascript_alerts_in_a_product_repo_then_counts_them():
    w = _product_windows()
    alerts = [_alert(1), _alert(2, sev="critical")]
    o = _est07(alerts, datetime(2027, 2, 1, tzinfo=timezone.utc), w)   # both overdue without the hold
    assert o.status == "PASS", o
    assert "held until 2027-02-22 (new code scanning language" in o.detail and "#1 overdue" in o.detail
    assert any(n.startswith("held until 2027-02-22") for n in o.notice)
    o = _est07(alerts, datetime(2027, 2, 10, tzinfo=timezone.utc), w)
    assert o.status == "PASS" and "new code scanning language: in 12 days (2027-02-22) its 2 open" in o.detail
    assert any(n.startswith("new code scanning language: in 12 days") for n in o.notice)
    o = _est07(alerts, datetime(2027, 2, 22, 1, tzinfo=timezone.utc), w)
    assert o.status == "FAIL" and "code scanning #1 high" in o.detail and "#2 critical" in o.detail


def test_est07_other_categories_keep_their_deadlines():
    w = _product_windows()
    now = datetime(2027, 2, 1, tzinfo=timezone.utc)
    for cat in ("/language:csharp", "/language:javascript", GITHUB_CAT, "harness-codeql/javascript-typescript/x",
                ".github/workflows/x.yml:scan/language:javascript-typescript", "", None):
        o = _est07([_alert(5, cat=cat)], now, w)
        assert o.status == "FAIL" and "#5" in o.detail, cat


@pytest.mark.parametrize("key", [
    "dynamic/github-code-scanning/codeql:analyze",            # GitHub default setup
    ".github/workflows/team-own-codeql.yml:analyze",          # a team's own JavaScript CodeQL
    ".github/workflows/codeql.yml:harness/analyze-javascript",  # even under the harness caller's path
])
def test_est07_never_holds_default_setup_or_a_teams_own_javascript_alerts(key):
    """r13 I2: an alert under GitHub's own /language:javascript-typescript category, overdue or not, keeps its
    deadline: the hold is for the harness's own category only."""
    w = _product_windows()
    o = _est07([_alert(7, cat=GITHUB_CAT, key=key, created="2027-01-02T00:00:00Z", sev="critical")],
               datetime(2027, 2, 1, tzinfo=timezone.utc), w)
    assert o.status == "FAIL" and "code scanning #7 critical" in o.detail and "held until" not in o.detail


def test_est07_never_holds_an_alert_that_existed_before_the_start_date():
    """r13 I2: an overdue alert created before 2026-12-28 stays a FAIL, even in the harness category (an
    earlier run under it, or a moved category); one created on the start date or later is held."""
    w = _product_windows()
    now = datetime(2027, 1, 20, tzinfo=timezone.utc)
    old = _alert(8, created="2026-12-01T00:00:00Z", sev="critical")
    edge = _alert(9, created="2026-12-27T23:59:59Z")
    new = _alert(10, created="2026-12-28T00:00:00Z", sev="critical")
    o = _est07([old, edge, new], now, w)
    assert o.status == "FAIL" and "code scanning #8 critical" in o.detail and "#9 high" not in o.detail   # #9 not yet due
    assert "held until 2027-02-22 (new code scanning language" in o.detail and "#10" in o.detail
    o = _est07([_alert(11, created="2026-12-20T00:00:00Z")], datetime(2027, 2, 1, tzinfo=timezone.utc), w)
    assert o.status == "FAIL" and "#11 high" in o.detail
    assert w.alert_until(_alert(12, created="not a date"), date(2027, 1, 5)) is None
    assert w.alert_until({"number": 13, "most_recent_instance": {"category": JS_CAT}}, date(2027, 1, 5)) is None


def test_without_the_file_nothing_is_held(tmp_path):
    w = scanholds.Windows(scanholds.load_central(tmp_path))
    o = _est07([_alert(1)], datetime(2027, 2, 1, tzinfo=timezone.utc), w)
    assert o.status == "FAIL"


def test_the_harness_repo_keeps_the_python_hold_too():
    """4.0.0-beta.7 (plan J6): the extra python scan's hold moved from agent-added.yml to scan-holds.yml
    (where: harness), same end date; a product repo never holds those alerts."""
    w = scanholds.Windows(scanholds.load_central(HARNESS / "config"), central=True)
    py = _alert(3, cat=".github/workflows/code-scan-extra.yml:scan/language:python",
                key=".github/workflows/code-scan-extra.yml:scan", created="2026-12-23T08:00:00Z")
    o = _est07([_alert(1), py], datetime(2027, 2, 10, tzinfo=timezone.utc), w)
    assert o.status == "PASS", o
    assert "held until 2027-02-17 (new code scanning language" in o.detail and "#3" in o.detail
    assert "held until 2027-02-22 (new code scanning language" in o.detail
    o = _est07([py], datetime(2027, 2, 10, tzinfo=timezone.utc), _product_windows())
    assert o.status == "FAIL" and "#3" in o.detail


@pytest.mark.parametrize("text", [
    "version: 2\nholds: []\n",
    "version: 1\nholds: []\nextra: 1\n",
    "version: 1\nholds:\n  - {category: harness-codeql/javascript-typescript}\n",
    "version: 1\nholds:\n  - {category: javascript, start: 2026-12-28}\n",
    # GitHub's own category would hold default setup's and a team's alerts (r13 I2)
    "version: 1\nholds:\n  - {category: /language:javascript-typescript, start: 2026-12-28}\n",
    "version: 1\nholds:\n  - {category: harness-codeql/, start: 2026-12-28}\n",
    "version: 1\nholds:\n  - {category: harness-codeql/a/b, start: 2026-12-28}\n",
    "version: 1\nholds:\n  - {category: harness-codeql/x, start: soon}\n",
    "version: 1\nholds:\n  - {category: harness-codeql/x, start: 2026-12-28, until: 2030-01-01}\n",
    "version: 1\nholds:\n  - {category: harness-codeql/x, start: 2026-12-28}\n  - {category: harness-codeql/x, start: 2026-12-29}\n",
    # 4.0.0-beta.7: a workflow job's default category only with where: harness; where is every or harness
    "version: 1\nholds:\n  - {category: .github/workflows/x.yml:scan/language:python, start: 2026-12-23}\n",
    "version: 1\nholds:\n  - {category: harness-codeql/x, start: 2026-12-28, where: somewhere}\n",
    "version: 1\nholds:\n  - {category: /language:python, start: 2026-12-28, where: harness}\n",
])
def test_a_malformed_holds_file_is_a_configuration_error(tmp_path, text):
    (tmp_path / scanholds.FILE_NAME).write_text(text)
    with pytest.raises(PolicyError):
        scanholds.load_central(tmp_path)
