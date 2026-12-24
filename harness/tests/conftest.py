import re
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
    # The shipped baseline expiries are set by the owner and may sit up to 90 days after the day they were
    # written. Most tests judge the copy with a frozen clock a little earlier (mid December), where the 90 day
    # cap on a baseline expiry would refuse them. Pull each expiry in the copy to at most the cap's reach from
    # the earliest clock any test freezes; the shipped file stays as the owner set it.
    f = dst / "rollout.yml"
    f.write_text(re.sub(r"(?m)^(\s+expires:\s*)(\d{4}-\d{2}-\d{2})",
                        lambda m: m.group(1) + min(m.group(2), "2027-03-01"), f.read_text()))
    return dst


@pytest.fixture
def fixtures():
    return FIXTURES
