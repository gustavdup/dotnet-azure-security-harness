"""4.0.0-beta.4 FIX7-2: the planted suites run on every pull request (HX-SELFTEST), so a stale plant
or control fails the pull request that makes it stale, not the next release.

Every T2 suite of harness/validate/plants that needs no Docker runs here through run.py, in parallel
(one run.py per suite), except the ones in SLOW, which only `release-suite.sh` runs. A new suite from a
manifest.d fragment runs here without a change to this file.
"""
from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
PLANTS = HARNESS / "validate" / "plants"

# gate: Docker (wfrun.py), the full T2 only. baseline: about 3 minutes of recorded repo-baseline runs;
# release-suite.sh --quick and the full T2 run it.
SLOW = {"gate": "needs Docker (wfrun.py)", "baseline": "about 3 minutes; release-suite.sh --quick runs it"}


def _manifest():
    spec = importlib.util.spec_from_file_location("plants_run_fxr7o", PLANTS / "run.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.load_manifest()


MANIFEST, SCRIPTS = _manifest()
SUITES = sorted(s for s in SCRIPTS if s not in SLOW)


@pytest.fixture(scope="module")
def suite_runs(tmp_path_factory):
    work = tmp_path_factory.mktemp("plants")
    env = {k: v for k, v in os.environ.items() if not k.startswith("HARNESS_")}

    def one(suite: str):
        p = subprocess.run([sys.executable, str(PLANTS / "run.py"), "--tree", str(ROOT), "--suite", suite,
                            "--work", str(work / suite)], capture_output=True, text=True, env=env, timeout=600)
        return suite, p.returncode, p.stdout + p.stderr[-2000:]
    with ThreadPoolExecutor(max_workers=max(2, min(6, os.cpu_count() or 2))) as ex:
        return {s: (rc, out) for s, rc, out in ex.map(one, SUITES)}


def test_every_quick_suite_runs_here():
    # Only the suites named in SLOW are left to the release suite; each has a reason.
    assert set(SCRIPTS) - set(SUITES) == set(SLOW)
    assert "botpr" in SUITES and len(SUITES) >= 20


@pytest.mark.parametrize("suite", SUITES)
def test_planted_suite_passes(suite_runs, suite):
    rc, out = suite_runs[suite]
    assert rc == 0, out
    assert f"{suite:9s} PASS" in out and "T2 PASS" in out and "BYPASSED rows" not in out, out
