"""3.4.0 S6: the per-repo jobs are named by what they do (repo-nightly, repo-watch), with no legacy
name left in the code, the workflows or the templates, and the run-freshness limits know all five
scheduled workflows."""
import re
import subprocess
from pathlib import Path

import pytest
import yaml

from harnesslib import checktable, collect, guards, notify, policy as P

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
WF = ROOT / ".github" / "workflows"
SCHEDULED = {"repo-nightly", "repo-watch", "estate-github", "estate-azure", "estate-watch"}
# Old workflow keys and files. The check id advisory-watch (and its dedup keys, result file, tool
# folder harness/github/advisory-watch) is not a workflow name and stays.
OLD = re.compile(r"nightly-estate|advisory-watch\.yml|harness-run-advisory-watch|advisory-watch-(state|tracked)-"
                 r"|harness-(notify|history)-advisory-watch|harness-state/advisory-watch")


def test_every_workflow_key_is_its_file_name_and_exists():
    wfs = yaml.safe_load((HARNESS / "config" / "checks.yml").read_text())["workflows"]
    assert SCHEDULED | {"pr-gate", "self-improve"} == set(wfs)   # self-improve: 4.0.0 (F0)
    for key, body in wfs.items():
        # 4.0.0: a section whose checks are all planned waits for its workflow file (self-improve, group W1).
        planned_only = all(c.get("planned") for c in body["checks"])
        assert body["file"] == f"{key}.yml" and ((WF / body["file"]).exists() or planned_only), key
    assert set(checktable.WORKFLOW_WHEN) == set(wfs)


def test_the_repo_watch_writes_the_advisory_watch_check_id():
    reg = P.load_registry(HARNESS / "config" / "checks.yml")
    assert reg.workflow_of("advisory-watch") == "repo-watch"
    assert reg.workflow_of("estate-watch") == "estate-watch"
    assert notify.WATCH_WORKFLOWS == {"repo-watch", "estate-watch"}


def test_wf01_knows_the_new_caller_file_names():
    assert {"repo-nightly.yml", "repo-watch.yml"} <= set(guards.HARNESS_WORKFLOWS)
    for f in guards.HARNESS_WORKFLOWS:
        assert (WF / f).exists(), f


def test_collector_rows_carry_the_repo_nightly_key():
    src = (HARNESS / "lib" / "harnesslib" / "collect.py").read_text()
    assert '"workflow": "repo-nightly"' in src and "nightly-estate" not in src
    assert collect  # imported: the module loads


def test_no_legacy_workflow_name_in_code_workflows_templates_or_plants():
    """Part A and Part B merged (3.4.0 M): harness/azure and all of harness/validate are scanned too.
    The history files (CHANGELOG, BUILD-NOTES) keep the old names on purpose."""
    out = subprocess.run(["git", "grep", "-n", "-E", OLD.pattern, "--", ".github", "harness/lib", "harness/bin",
                          "harness/config", "harness/templates", "harness/validate", "harness/report",
                          "harness/azure", "harness/github", "harness/setup-guide", ".claude", ".harness"],
                         cwd=ROOT, capture_output=True, text=True)
    if out.returncode == 128:
        pytest.skip("not a git checkout")
    assert out.stdout == "", out.stdout


@pytest.mark.parametrize("wf, central, limit", [
    ("repo-watch", False, 10), ("repo-watch", True, 30),     # the harness repo runs its repo watch once a day
    ("estate-watch", True, 10),                             # every 4 hours, harness repo only
    ("repo-nightly", False, 26), ("estate-github", True, 26), ("estate-azure", True, 26),
])
def test_report_freshness_limit_per_workflow(wf, central, limit):
    # Loaded by path under its own name: harness/report and harness/azure's dashboard generator are both
    # build_dashboard.py, and "report" is only importable when another test put harness/ on sys.path.
    import importlib.util   # noqa: PLC0415
    spec = importlib.util.spec_from_file_location("report_build_dashboard_s6", HARNESS / "report" / "build_dashboard.py")
    B = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(B)
    assert B.workflow_limit_hours(wf, central) == limit
