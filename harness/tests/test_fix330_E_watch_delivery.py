"""I9 (3.3.0 review): "seen" means delivered. The watch marks a match seen once the file sink has
it, so the workflow saves the watch state only when notify delivered everything; a failed Azure
login no longer skips the Teams post, and it makes the run red."""
from pathlib import Path

import yaml

WF = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "advisory-watch.yml"


def _steps():
    wf = yaml.safe_load(WF.read_text(encoding="utf-8"))
    return wf["jobs"]["watch"]["steps"]


def _step(name=None, sid=None):
    return next(s for s in _steps() if (name and s.get("name") == name) or (sid and s.get("id") == sid))


def test_save_watch_state_is_gated_on_delivery():
    cond = _step("Save watch state")["if"]
    assert "steps.notify.outputs.code == '0'" in cond
    assert "steps.aztoken.outcome == 'success'" in cond and "env.AZURE_ON != 'true'" in cond


def test_notify_runs_even_when_azure_login_fails():
    assert _step(sid="notify")["if"] == "always()"
    login = _step(sid="azlogin")
    assert login.get("continue-on-error") is True
    token = _step(sid="aztoken")
    assert token.get("continue-on-error") is True and "always()" in token["if"]


def test_result_is_red_when_azure_did_not_log_in():
    res = _step("Result")
    assert res["if"] == "always()" and "AZ_TOKEN" in res["env"]
    assert '[ "$AZ_TOKEN" != "success" ]' in res["run"]


def test_steps_after_notify_that_save_other_state_still_always_run():
    for name in ("Save notify state", "Save history"):
        assert _step(name)["if"] == "always()"
