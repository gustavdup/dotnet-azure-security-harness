"""3.3.0 fix A2: the residual gaps after bucket A.

- Semgrep's default ignore list (test/, tests/, build/, vendor/, ...) left C# files out and the
  harness read that as a choice: the harness now writes its own root .semgrepignore before every scan
  (no default list), and a C# file an ignore pattern still leaves out is not scanned (ERROR).
- A partly parsed C# file was always a note: now only when every unparsed span is small.
- harness/validate/run-local.sh ran Python with the repo as working directory and the repo's own
  harness/lib, rules and scanner configs.
- HX-SUPPRESS let a numeric AnalysisLevel (5, 6.0, 8-recommended) through.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from harnesslib import analysers as AN
from harnesslib import scanners as S

ROOT = Path(__file__).resolve().parents[2]
HARNESS = ROOT / "harness"
WORKFLOWS = ROOT / ".github" / "workflows"
RUN_LOCAL = HARNESS / "validate" / "run-local.sh"
CA = yaml.safe_load((HARNESS / "config" / "guard.yml").read_text())["ca_security_rule_pattern"]


def parse(tmp_path, errors=(), skipped=(), scanned=("src/a.cs",), diff_aware=True, sources=None):
    """sources: repo-relative path -> text, written under tmp_path/repo and read back as Semgrep's input."""
    repo = tmp_path / "repo"
    for rel, text in (sources or {}).items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text)
    repo.mkdir(exist_ok=True)
    rep = tmp_path / "semgrep.json"
    rep.write_text(json.dumps({"results": [], "errors": list(errors),
                               "paths": {"scanned": list(scanned), "skipped": list(skipped)}}))
    return S.parse_semgrep(rep, diff_aware, set(), set(), read_source=S.read_repo_file(repo))


def span(line, col, end_line, end_col):
    return {"file": "x", "start": {"line": line, "col": col, "offset": 0}, "end": {"line": end_line, "col": end_col, "offset": 0}}


def partial(path, *spans):
    return {"code": 3, "level": "warn", "type": ["PartialParsing", [dict(s, path=path) for s in spans]],
            "message": f"Syntax error at line {path}", "path": path, "spans": list(spans)}


# --------------------------------------------------------------------------- default ignore list


@pytest.mark.parametrize("path", ["test/App.Tests/T.cs", "tests/T.cs", "src/Web/tests/Evil.cs", "src/Web/build/B.cs",
                                  "src/Web/vendor/V.cs"])
def test_cs_left_out_by_an_ignore_pattern_is_not_scanned(tmp_path, path):
    # Real Semgrep 1.188.0 output shape for the default list (no root .semgrepignore).
    out = parse(tmp_path, skipped=[{"path": path, "reason": "semgrepignore_patterns_match"}], scanned=[])
    for c in ("PR-02", "PR-02-HX", "PR-05"):
        assert out[c].status == "ERROR" and out[c].reason == "semgrep_file_not_scanned", (c, out[c])
        assert path in out[c].detail


def test_harness_exclude_and_other_files_stay_a_choice(tmp_path):
    out = parse(tmp_path, skipped=[{"path": "harness/x.cs", "reason": "cli_exclude_flags_match"},
                                   {"path": "docs/readme.md", "reason": "semgrepignore_patterns_match"},
                                   {"path": "a.py", "reason": "wrong_language"}])
    assert out["PR-02"].status == "PASS", out["PR-02"]


def test_ignorefile_command_writes_a_file_that_ignores_nothing(tmp_path):
    (tmp_path / ".semgrepignore").write_text("src/\n")      # a pull request's own file is replaced
    env = dict(os.environ, PYTHONPATH=str(HARNESS / "lib"), PYTHONSAFEPATH="1")
    p = subprocess.run([sys.executable, "-P", "-m", "harnesslib", "semgrep-ignorefile", "--dir", str(tmp_path)],
                       capture_output=True, text=True, env=env, cwd=tmp_path)
    assert p.returncode == 0, p.stderr
    text = (tmp_path / ".semgrepignore").read_text()
    assert text == S.SEMGREP_IGNORE_TEXT
    assert [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")] == []


def test_ignorefile_replaces_a_symlink_not_its_target(tmp_path):
    target = tmp_path / "elsewhere.txt"
    target.write_text("keep")
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / ".semgrepignore").symlink_to(target)
    env = dict(os.environ, PYTHONPATH=str(HARNESS / "lib"), PYTHONSAFEPATH="1")
    subprocess.run([sys.executable, "-P", "-m", "harnesslib", "semgrep-ignorefile", "--dir", str(tmp_path / "repo")],
                   check=True, env=env, cwd=tmp_path)
    assert target.read_text() == "keep"
    assert not (tmp_path / "repo" / ".semgrepignore").is_symlink()


@pytest.mark.parametrize("name", ["pr-gate.yml", "full-scan.yml"])
def test_workflows_write_the_ignore_file_before_semgrep(name):
    text = (WORKFLOWS / name).read_text()
    i = text.index("python -m harnesslib semgrep-ignorefile --dir . || exit 3")
    assert i < text.index("semgrep scan --config p/csharp"), name


# --------------------------------------------------------------------------- partial parsing


# Real Semgrep 1.188.0 shapes: the source line, and the span it reported on it.
PRIMARY_CTOR = "using System.Data.SqlClient;\npublic class Svc(SqlConnection c)\n{\n}\n"
LIST_PATTERN = "class C {\n  void N(object o) { if (o is [_, .. var rest]) { } }\n}\n"
PARTIAL_CLASS = "var app = 1;\npublic partial class Program\n"
RAW_DOLLAR = ('class Repo {\n  object C(DbContext db, string name) {\n'
              '    return db.Database.ExecuteSqlRaw($$"""SELECT * FROM T WHERE N = \'{{name}}\'""");\n  }\n}\n')


def test_small_spans_without_strings_are_a_note(tmp_path):
    errors = [partial("src/B.cs", span(2, 1, 2, 34)), partial("src/C.cs", span(2, 32, 2, 40)),
              partial("src/P.cs", span(2, 1, 2, 29))]
    skipped = [{"path": p, "reason": "analysis_failed_parser_or_internal_error"} for p in ("src/B.cs", "src/C.cs", "src/P.cs")]
    out = parse(tmp_path, errors=errors, skipped=skipped,
                sources={"src/B.cs": PRIMARY_CTOR, "src/C.cs": LIST_PATTERN, "src/P.cs": PARTIAL_CLASS})
    assert out["PR-02-HX"].status == "PASS", out["PR-02-HX"]
    assert "partly parsed" in out["PR-02-HX"].detail and "src/B.cs" in out["PR-02-HX"].detail


def test_one_character_raw_string_span_is_not_scanned(tmp_path):
    """Semgrep 1.188.0 reports the `$` of `$$\"\"\"...{{name}}...\"\"\"` as a 1-character span; the
    SQL injection in it was missed in one live file (another file with the same line was caught). A
    size cap alone would call it a note."""
    out = parse(tmp_path, errors=[partial("src/Repo.cs", span(3, 38, 3, 39))],
                skipped=[{"path": "src/Repo.cs", "reason": "analysis_failed_parser_or_internal_error"}],
                sources={"src/Repo.cs": RAW_DOLLAR})
    for c in ("PR-02", "PR-02-HX", "PR-05"):
        assert out[c].status == "ERROR" and out[c].reason == "semgrep_file_not_scanned", (c, out[c])


@pytest.mark.parametrize("spans", [
    [span(1, 1, 3, 2)],                            # several lines no rule saw
    [span(1, 1, 1, 1 + S.SEMGREP_PARTIAL_MAX_CHARS + 1)],
    [span(1, 1, 1, 5), span(2, 1, 3, 1)],          # one small, one large
    [span(9, 1, 9, 3)],                            # a line the file does not have
    [],                                            # no span listed: size unknown
])
def test_large_or_unknown_spans_are_not_scanned(tmp_path, spans):
    e = partial("src/Repo.cs", *spans)
    if not spans:
        e.pop("spans")
    out = parse(tmp_path, errors=[e], skipped=[{"path": "src/Repo.cs", "reason": "analysis_failed_parser_or_internal_error"}],
                sources={"src/Repo.cs": "x" * 200 + "\n" + "y" * 200 + "\n" + "z\n"})
    for c in ("PR-02", "PR-02-HX", "PR-05"):
        assert out[c].status == "ERROR" and out[c].reason == "semgrep_file_not_scanned", (c, out[c])
        assert "src/Repo.cs" in out[c].detail


@pytest.mark.parametrize("text", ['"a"', "'a'", "a + b", "$x", "@x", "`x`"])
def test_small_span_holding_a_string_or_concatenation_is_not_scanned(tmp_path, text):
    out = parse(tmp_path, errors=[partial("src/A.cs", span(1, 1, 1, 1 + len(text)))],
                sources={"src/A.cs": text + "\n"})
    assert out["PR-02-HX"].status == "ERROR", (text, out["PR-02-HX"])


def test_unreadable_source_is_not_scanned(tmp_path):
    out = parse(tmp_path, errors=[partial("src/Gone.cs", span(1, 1, 1, 5))])
    assert out["PR-02"].status == "ERROR"


def test_partial_parse_error_level_is_not_scanned(tmp_path):
    e = partial("src/A.cs", span(1, 1, 1, 2))
    e["level"] = "error"
    assert parse(tmp_path, errors=[e])["PR-02"].status == "ERROR"


# --------------------------------------------------------------------------- AnalysisLevel


@pytest.mark.parametrize("val", ["5", "5.0", "6", "8-recommended", "7.0-all", "latest-minimum", "none", "9-none",
                                 "", "$(MyLevel)", "previous"])
def test_analysis_level_below_latest_is_a_problem(val):
    files = {"src/A.csproj": f"<Project><PropertyGroup><AnalysisLevel>{val}</AnalysisLevel></PropertyGroup></Project>"}
    probs = AN.silencing_problems(files, CA, [])
    assert any("AnalysisLevel" in p for p in probs), (val, probs)


@pytest.mark.parametrize("val", ["latest", "Latest", "preview", "latest-recommended", "latest-all", "preview-default"])
def test_analysis_level_latest_or_preview_is_fine(val):
    files = {"Directory.Build.props": f"<Project><PropertyGroup><AnalysisLevel>{val}</AnalysisLevel></PropertyGroup></Project>"}
    assert AN.silencing_problems(files, CA, []) == []


# --------------------------------------------------------------------------- run-local.sh


def test_run_local_never_imports_or_reads_harness_files_from_the_repo():
    text = RUN_LOCAL.read_text()
    assert 'PYTHONPATH="$REPO/harness/lib"' not in text
    assert 'PYTHONPATH="$HARNESS_HOME/lib"' in text and "PYTHONSAFEPATH=1" in text
    assert 'h() { (cd "$REPO" && "$PY" -P -m harnesslib "$@"); }' in text
    code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    for bad in ("/repo/harness/", "--config harness/", "-f harness/", "CUSTOM=harness/", "--baseline harness/"):
        assert bad not in code, bad
    assert "--disable-nosem" in code and "--verbose --max-target-bytes 0" in code and "--quiet" not in code
    assert code.index("h semgrep-ignorefile") < code.index("semgrep scan")


def test_run_local_python_ignores_a_shadow_module_in_the_repo(tmp_path):
    """The repo's json.py / harnesslib/ must not be imported by the runner's `h` calls."""
    repo = tmp_path / "repo"
    (repo / "harnesslib").mkdir(parents=True)
    (repo / "harnesslib" / "__init__.py").write_text("raise SystemExit('SHADOW harnesslib imported')\n")
    (repo / "json.py").write_text("raise SystemExit('SHADOW json imported')\n")
    env = dict(os.environ, PYTHONPATH=str(HARNESS / "lib"), PYTHONSAFEPATH="1", PYTHONNOUSERSITE="1",
               HARNESS_HOME=str(HARNESS), HARNESS_REPO_ROOT=str(repo))
    p = subprocess.run(f'cd "{repo}" && "{sys.executable}" -P -m harnesslib image-pins', shell=True,
                       capture_output=True, text=True, env=env)
    assert p.returncode == 0 and "SHADOW" not in p.stdout + p.stderr, p.stdout + p.stderr
    assert "SEMGREP_IMAGE=" in p.stdout


def test_run_local_is_valid_bash():
    assert subprocess.run(["bash", "-n", str(RUN_LOCAL)]).returncode == 0
