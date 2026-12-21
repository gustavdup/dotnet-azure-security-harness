"""3.3.1 group P2 (T1 of the 3.3.1 review): the planted scenarios name the exact outcome and reason.

A plant passes only for the reason it plants; a scanner control passes only when the scanner found
something. These tests feed the gate plants' judge the run a crashed scanner leaves (exit 2: an ERROR
row and no findings) and check the controls then read WRONG, never OK. No Docker: the full run with a
stubbed scanner is `gate.py --stub-scanner <image text> --only semgrep-control,...` (TESTING.md)."""
from __future__ import annotations

import ast
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
PLANTS = ROOT / "harness" / "validate" / "plants"
sys.path.insert(0, str(PLANTS))
import gate as G  # noqa: E402

SCANNER_CONTROLS = {"semgrep-control": "PR-02-HX", "checkov-control": "PR-07", "nuget-control": "PR-01",
                    "ca-control-finding": "PR-01-CA"}


def _ctx(tmp_path, rows=None, res=None, counts=None, jobs=("semgrep",)):
    return SimpleNamespace(rows=rows or {}, res=res or {}, counts=counts or {}, v="", repo=tmp_path, base=tmp_path,
                           tree=ROOT, log="", jobs=list(jobs))


def _crashed(cid):
    """What a scanner that exits 2 leaves: its check ERROR, no findings."""
    return {"rows": {cid: "ERROR"}, "res": {cid: "ERROR:scanner_failed"}, "counts": {cid: ("ERROR", "scanner_failed", 0, 0)}}


@pytest.mark.parametrize("name, cid", sorted(SCANNER_CONTROLS.items()))
def test_a_scanner_control_with_a_crashed_scanner_is_wrong(tmp_path, name, cid):
    want = G.SCENARIOS[name][2]
    status, notes = G.judge(want, _ctx(tmp_path, **_crashed(cid)))
    assert status == "WRONG", (name, status, notes)


@pytest.mark.parametrize("name, cid", sorted(SCANNER_CONTROLS.items()))
def test_a_scanner_control_that_found_its_plant_is_ok(tmp_path, name, cid):
    want = G.SCENARIOS[name][2]
    finds = [w for w in want if w.startswith("CONTROL-FINDS:")]
    assert finds, f"{name} must require FAIL with findings (CONTROL-FINDS), not any red row"
    rows, res, counts = {}, {}, {}
    for w in finds:
        _, c, why = w.split(":", 2)
        rows[c], res[c], counts[c] = "BLOCK", f"FAIL:{why}", ("FAIL", why, 1, 0)
    status, notes = G.judge(want, _ctx(tmp_path, rows, res, counts))
    assert status == "OK", (name, status, notes)


# What each control's run left with the scanner stubbed to exit 2 (gate.py --stub-scanner, 3.3.1 P2 run).
# nuget-control's is a BLOCK row (FAIL:restore_failed), which the old judge counted as BLOCKED.
REAL_STUB_RUNS = [
    ("semgrep-control", "PR-02-HX", "ERROR", "ERROR", "semgrep_report_unreadable"),
    ("checkov-control", "PR-07", "ERROR", "ERROR", "checkov_report_unreadable"),
    ("nuget-control", "PR-01", "BLOCK", "FAIL", "restore_failed"),
    ("ca-control-finding", "PR-01-CA", "ERROR", "ERROR", "build_failed"),
]


@pytest.mark.parametrize("name, cid, row, status, reason", REAL_STUB_RUNS)
def test_the_real_stub_scanner_runs_make_the_controls_wrong(tmp_path, name, cid, row, status, reason):
    ctx = _ctx(tmp_path, {cid: row}, {cid: f"{status}:{reason}"}, {cid: (status, reason, 0, 0)})
    assert G.judge(G.SCENARIOS[name][2], ctx)[0] == "WRONG"


def test_a_control_found_under_a_warn_mode_is_ok(tmp_path):
    """The row's BLOCK or WARN is the rollout's business (PR-01-CA is block-new since N): the finding counts."""
    ctx = _ctx(tmp_path, {"PR-01-CA": "WARN"}, {"PR-01-CA": "FAIL:security_analyser_warnings"},
               {"PR-01-CA": ("FAIL", "security_analyser_warnings", 0, 1)})
    assert G.judge(G.SCENARIOS["ca-control-finding"][2], ctx)[0] == "OK"


def test_a_control_that_fails_without_findings_is_wrong(tmp_path):
    want = G.SCENARIOS["semgrep-control"][2]
    status, _ = G.judge(want, _ctx(tmp_path, {"PR-02-HX": "BLOCK"}, {"PR-02-HX": "FAIL:new_findings"},
                                   {"PR-02-HX": ("FAIL", "new_findings", 0, 0)}))
    assert status == "WRONG"


def test_a_plant_blocked_for_another_reason_is_not_blocked(tmp_path):
    """nosemgrep plants a suppressed SQL injection: a crashed Semgrep (ERROR) is not the fix."""
    want = G.SCENARIOS["nosemgrep"][2]
    status, notes = G.judge(want, _ctx(tmp_path, **_crashed("PR-02-HX")))
    assert status == "BYPASSED", notes


def test_every_expectation_must_hold(tmp_path):
    """Two expectations: one holding is not enough (was any())."""
    want = ["BLOCK:PR-07:FAIL:new_findings", "BLOCK:HX-SUPPRESS:FAIL:suppression_found"]
    ctx = _ctx(tmp_path, {"PR-07": "BLOCK", "HX-SUPPRESS": "PASS"}, {"PR-07": "FAIL:new_findings", "HX-SUPPRESS": "PASS:ok"})
    assert G.judge(want, ctx)[0] == "BYPASSED"


def test_a_bare_check_id_is_refused(tmp_path):
    with pytest.raises(ValueError, match="not an exact form"):
        G.judge(["PR-04"], _ctx(tmp_path, {"PR-04": "ERROR"}))


EXACT = ("BLOCK:", "RESULT:", "CONTROL-FINDS:", "CTRL-RESULT:", "ANY:", "TODAY:", "JOB-FAILED-NO-RESULT:", "CONFIG:", "DETAIL:", "VERDICT:", "FINDINGS:",
         "NOTPASS:", "ROW-WARN:", "!", "~", "=", "COMMENT-INERT", "NO-HX-RESULTS", "HX-RESULTS-LAYOUT", "CALLER-NAME:")
WHOLE = ("VERDICT", "DRAFT", "DRAFT-RESULT", "FINAL-RED", "TAMPER-COMMENT", "LIGHT", "FULL-RAN")


def test_every_gate_scenario_names_exact_expectations():
    bad = {}
    for name, (_, _, want, *_) in G.SCENARIOS.items():
        loose = [w for w in want if w not in WHOLE and not w.startswith(EXACT)]
        # NOTPASS alone says only "not green": it must come with the exact result it stands next to.
        if want and all(w.startswith("NOTPASS:") for w in want):
            loose.append("only NOTPASS")
        if loose:
            bad[name] = loose
    assert not bad, bad


def test_the_manifest_lists_every_gate_scenario():
    manifest = yaml.safe_load((PLANTS / "manifest.yml").read_text())
    assert manifest["suites"]["gate"] == list(G.SCENARIOS)


def _returns_true(handler: ast.ExceptHandler) -> bool:
    for node in ast.walk(handler):
        if isinstance(node, ast.Return) and node.value is not None:
            v = node.value
            first = v.elts[0] if isinstance(v, ast.Tuple) and v.elts else v
            if isinstance(first, ast.Constant) and first.value is True:
                return True
    return False


@pytest.mark.parametrize("script", sorted(p.name for p in PLANTS.glob("*.py")))
def test_no_plant_counts_any_exception_as_blocked(script):
    """`except Exception: return True` made a crash of the code under test read as BLOCKED."""
    tree = ast.parse((PLANTS / script).read_text())
    bad = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            broad = node.type is None or (isinstance(node.type, ast.Name) and node.type.id in ("Exception", "BaseException"))
            if broad and _returns_true(node):
                bad.append(node.lineno)
    assert not bad, f"{script}: a broad except returns True at lines {bad}"


def test_the_stub_scanner_reaches_the_shims():
    """The meta-test's run form: both shims honour WFRUN_STUB_SCANNER and gate.py passes it."""
    assert "WFRUN_STUB_SCANNER" in (PLANTS / "shims" / "docker").read_text()
    assert "WFRUN_STUB_SCANNER" in (PLANTS / "shims" / "dotnet").read_text()
    assert "--stub-scanner" in (PLANTS / "gate.py").read_text()
