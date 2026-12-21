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
