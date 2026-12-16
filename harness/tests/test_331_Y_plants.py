"""3.3.1 group Y (final review F-12): a plant that is found but warns inside a dated window is reported
WARNED, not BLOCKED, and only when its scenario declares it (ROW-WARN)."""
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
PLANTS = ROOT / "harness" / "validate" / "plants"
sys.path.insert(0, str(PLANTS))
import gate as G  # noqa: E402
import run as RUN  # noqa: E402


def _ctx(tmp_path, rows, res):
    return SimpleNamespace(rows=rows, res=res, counts={}, v="", repo=tmp_path, base=tmp_path, tree=ROOT, log="",
                           jobs=["build-test"])


WARN_SCENARIOS = ["a2-project-outside-solution", "a2-projects-not-built-same-pr", "a2-bicep-outside-infra-dir"]


@pytest.mark.parametrize("name", WARN_SCENARIOS)
def test_the_warn_window_plants_print_warned(tmp_path, name):
    want = G.SCENARIOS[name][2]
    cid = "PR-07" if "bicep" in name else "PR-01"
    reason = "bicep_outside_infra_dir" if "bicep" in name else "project_outside_solution"
    res = {cid: f"FAIL:{reason}", "PR-07-BASICAUTH": "FAIL:basic_auth_publishing_enabled"}
    assert G.judge(want, _ctx(tmp_path, {cid: "WARN"}, res))[0] == "WARNED"
    # A row that blocks is not what the scenario declares: never WARNED or BLOCKED.
    assert G.judge(want, _ctx(tmp_path, {cid: "BLOCK"}, res))[0] not in ("WARNED", "BLOCKED")


def test_a_plant_without_row_warn_never_prints_warned(tmp_path):
    for name, (_, _, want, *_) in G.SCENARIOS.items():
        if name not in WARN_SCENARIOS:
            assert not any(w.startswith("ROW-WARN:") for w in want), name


def test_the_twin_after_the_window_blocks(tmp_path):
    want = G.SCENARIOS["y-project-outside-solution-after-window"][2]
    assert G.judge(want, _ctx(tmp_path, {"PR-01": "BLOCK"}, {"PR-01": "FAIL:project_outside_solution"}))[0] == "BLOCKED"


def test_the_runner_accepts_warned_and_counts_it_apart():
    assert "WARNED" in RUN.GOOD and "BYPASSED" not in RUN.GOOD
