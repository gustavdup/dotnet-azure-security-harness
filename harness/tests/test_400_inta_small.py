"""4.0.0 integration (INT-A): small cross-group fixes. A deleted switch variable is off for every writer
(the cloud agent engine too); app.yml accepts an unquoted `run_on: off` (YAML false); the code prompt
asks for plain text files; HARNESS_SI_WRITER_LOGINS is a known variable."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

HARNESS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS / "validate" / "plants"))
import si_c1_world as W  # noqa: E402

from harnesslib import app  # noqa: E402
from harnesslib.policy import PolicyError  # noqa: E402
from harnesslib.selfimprove import config, ghfacts, names  # noqa: E402
from harnesslib.selfimprove.engines import cloud_agent  # noqa: E402


def test_the_cloud_agent_writer_treats_a_deleted_switch_as_off(tmp_path, monkeypatch):
    w = W.World()
    state = tmp_path / "gh.json"
    del w.r["variables"][names.VAR_SWITCH]           # a person deleted the variable mid-run
    w.fake.path = state
    w.fake.save()
    env = {"HARNESS_SI_FAKEGH": str(state), "GITHUB_REPOSITORY": W.REPO, names.VAR_SWITCH: "on"}
    _reader, writer = cloud_agent._clients(env, W.REPO, W.settings())
    with pytest.raises(config.SwitchedOff):
        writer.request("POST", f"/repos/{W.REPO}/issues/1/comments", {"body": "x"})


@pytest.mark.parametrize("value,want", [(False, "off"), ("off", "off"), ("all", "all")])
def test_run_on_off_unquoted_is_off(value, want):
    assert app.startup_smoke_from({"run_on": value}).run_on == want


def test_run_on_true_is_still_refused():
    with pytest.raises(PolicyError, match="run_on must be one of"):
        app.startup_smoke_from({"run_on": True})


def test_the_code_prompt_asks_for_plain_text_files():
    text = (HARNESS / "selfimprove" / "prompts" / "code.md").read_text()
    assert "plain text files only" in text and "no executable bit" in text and "no symlinks" in text


def test_the_writer_logins_variable_is_known():
    assert names.VAR_WRITER_LOGINS == "HARNESS_SI_WRITER_LOGINS" == ghfacts.WRITERS_ENV
    assert names.VAR_WRITER_LOGINS in names.VARIABLES
