"""I9 (3.3.0 review): "seen" means delivered. A failed Azure login no longer skips the Teams post,
and notify and the other state saves still run. Which state is saved and whether the run is red is
decided by scripts that harness/tests/test_final_D_workflows.py runs (3.3.0 final review T1: the
earlier version only read substrings of `if:` expressions)."""
from pathlib import Path

import yaml

WF = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "advisory-watch.yml"


def _steps():
    wf = yaml.safe_load(WF.read_text(encoding="utf-8"))
    return wf["jobs"]["watch"]["steps"]


def _step(name=None, sid=None):
    return next(s for s in _steps() if (name and s.get("name") == name) or (sid and s.get("id") == sid))


def test_notify_runs_even_when_azure_login_fails():
    assert _step(sid="notify")["if"] == "always()"
    login = _step(sid="azlogin")
    assert login.get("continue-on-error") is True
    token = _step(sid="aztoken")
    assert token.get("continue-on-error") is True and "always()" in token["if"]


def test_steps_after_notify_that_save_other_state_still_always_run():
    for name in ("Save notify state", "Save history"):
        assert _step(name)["if"] == "always()"
