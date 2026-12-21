import shutil
import sys
from pathlib import Path

import pytest

HARNESS = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HARNESS / "lib"))
FIXTURES = Path(__file__).resolve().parent / "fixtures"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for k in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA", "HARNESS_PROBE", "TEAMS_WEBHOOK_URL",
              "AZURE_MONITOR_DCR_ENDPOINT", "AZURE_MONITOR_DCR_ID", "AZURE_MONITOR_TOKEN", "GITHUB_STEP_SUMMARY",
              "HARNESS_CENTRAL"):
        monkeypatch.delenv(k, raising=False)


@pytest.fixture
def config_dir(tmp_path):
    """A copy of the shipped harness/config, laid out as <repo>/harness/config, so tests can edit it."""
    root = tmp_path / "repo"
    dst = root / "harness" / "config"
    shutil.copytree(HARNESS / "config", dst)
    return dst


@pytest.fixture
def fixtures():
    return FIXTURES


# ---------------------------------------------------------------------------------------------- 3.4.0
# Old tests a parallel group breaks but does not own (plan 5.2): azure_split_pending/<group>.txt
# lists them, one per line, "<test id>  <reason>" (the id as pytest prints it, from harness/tests/ or
# from the repo root; a file name alone marks every test in that file). They run as strict expected
# failures on the feature branch: one that passes again fails until its line is removed. The owner
# group ports or deletes each test; G10 deletes the folder before VERSION says 3.4.0
# (test_340_cli.py::test_pending_folder_is_gone_at_release).
PENDING = Path(__file__).resolve().parent / "azure_split_pending"


def pending_tests() -> dict[str, str]:
    out: dict[str, str] = {}
    if not PENDING.is_dir():
        return out
    for f in sorted(PENDING.glob("*.txt")):
        for line in f.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            tid, _, reason = line.partition("  ")   # two spaces: a parametrized id may hold one
            out[tid.removeprefix("harness/tests/")] = f"{f.stem}: {reason.strip() or 'pending the 3.4.0 split'}"
    return out


def pytest_collection_modifyitems(config, items):
    pending = pending_tests()
    if not pending:
        return
    for item in items:
        nid = item.nodeid.split("harness/tests/", 1)[-1]
        reason = pending.get(nid) or pending.get(nid.split("::", 1)[0])
        if reason:
            item.add_marker(pytest.mark.xfail(strict=True, reason=reason))
