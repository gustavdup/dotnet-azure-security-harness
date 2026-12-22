"""4.0.0 group C1: status, doctor, HX-SELFIMPROVE, and the manual detector."""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

HARNESS = Path(__file__).resolve().parents[1]
PLANTS = HARNESS / "validate" / "plants"
sys.path.insert(0, str(PLANTS))
import si_c1_world as W  # noqa: E402

from harnesslib import result  # noqa: E402
from harnesslib.selfimprove import config, controller, detect, detect_manual, health, names  # noqa: E402


@pytest.fixture
def env(monkeypatch, tmp_path):
    w = W.World()
    state = tmp_path / "state.json"
    w.fake.path = state
    w.fake.save()
    (tmp_path / ".harness").mkdir()
    (tmp_path / ".harness" / "self-improve.yml").write_text(
        "enabled: true\nprovider: fake\ndata: {approved_by: lead, approved_on: '2026-12-01'}\n")
    monkeypatch.chdir(tmp_path)
    for k, v in {"HARNESS_SI_FAKEGH": str(state), "GITHUB_REPOSITORY": W.REPO, names.VAR_SWITCH: "on",
                 "HARNESS_RESULTS_DIR": str(tmp_path / "results")}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    return w, tmp_path


def _reload(w, tmp_path):
    import fakeapi
    w.fake = fakeapi.FakeGitHub.load(tmp_path / "state.json")
    w.r = w.fake.repo(W.REPO)
    return w


def test_status_shows_switch_roles_credentials_by_name_and_tasks(env, capsys):
    w, tmp = env
    n = w.task_issue("repo-config")
    w.fake.save()
    assert health.cmd_status(SimpleNamespace(json=False, out=str(tmp / "s.json"))) == 0
    text = capsys.readouterr().out
    assert "ON (on)" in text and "role code: fake" in text and "open tasks 1: waiting 1" in text
    assert "HARNESS_SI_APP_PRIVATE_KEY MISSING" in text
    import json
    s = json.loads((tmp / "s.json").read_text())
    assert s["row"]["RecordType"] == names.RECORD_STATUS and s["row"]["open_tasks"] == 1
    assert s["credentials"] == {names.VAR_APP_ID: False, names.SECRET_APP_PRIVATE_KEY: False}
    assert n


def test_status_without_github_still_reports_the_settings(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    for k in ("HARNESS_SI_FAKEGH", "GITHUB_REPOSITORY", "GH_API_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    assert health.cmd_status(SimpleNamespace(json=False, out="")) == 0
    assert "GitHub not read" in capsys.readouterr().out


def test_doctor_lists_problems_and_exits_1(env, capsys, monkeypatch):
    w, tmp = env
    (tmp / ".harness" / "self-improve.yml").write_text("enabled: true\nprovider: fake\n")
    assert health.cmd_doctor(SimpleNamespace(live=False)) == 1
    out = capsys.readouterr().out
    assert "data.approved_by and data.approved_on are empty" in out and "credentials not set" in out
    assert "only repo admins can give a go-ahead (information)" in out
    monkeypatch.setenv(names.VAR_APP_ID, "1")
    monkeypatch.setenv(names.SECRET_APP_PRIVATE_KEY, "x")
    (tmp / ".harness" / "self-improve.yml").write_text(
        "enabled: true\nprovider: fake\ngo_ahead_by: [lead]\ndata: {approved_by: lead, approved_on: '2026-12-01'}\n")
    assert health.cmd_doctor(SimpleNamespace(live=False)) == 0


def test_health_passes_when_clean(env):
    w, tmp = env
    from harnesslib import agentsmd, paths   # I1 built: a clean repo has the current agent instructions block
    agentsmd.write(paths.home(), tmp)
    for k, v in {names.VAR_APP_ID: "1", names.SECRET_APP_PRIVATE_KEY: "x"}.items():
        import os
        os.environ[k] = v
    try:
        assert health.cmd_health(SimpleNamespace()) == 0
    finally:
        for k in (names.VAR_APP_ID, names.SECRET_APP_PRIVATE_KEY):
            os.environ.pop(k, None)
    r = result.read(result.path_for(tmp / "results", health.CHECK_ID))
    assert r.status == "PASS" and r.total >= 2


def test_health_fails_on_a_merge_by_a_harness_identity_and_on_missing_credentials(env):
    w, tmp = env
    n = w.task_issue()
    pr = w.agent_pr(n)
    p = w.r["pulls"][str(pr)]
    p.update(merged=True, merged_by={"login": "harness-app[bot]", "type": "Bot"})
    w.r["issues"][str(pr)]["state"] = "closed"
    w.fake.save()
    assert health.cmd_health(SimpleNamespace()) == 1
    r = result.read(result.path_for(tmp / "results", health.CHECK_ID))
    assert r.status == "FAIL" and r.reason == "merge_by_harness" and "switched on without HARNESS_SI_APP_ID" in r.detail


def test_health_fails_on_activity_while_switched_off(env, monkeypatch):
    w, tmp = env
    n = w.task_issue()
    controller.decide(w.step(), n)
    w.fake.save()
    monkeypatch.setenv(names.VAR_SWITCH, "off")
    w = _reload(w, tmp)
    w.switch("off")
    w.fake.save()
    assert health.cmd_health(SimpleNamespace()) == 1
    r = result.read(result.path_for(tmp / "results", health.CHECK_ID))
    assert r.reason == "activity_while_off"


def test_health_error_without_github(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HARNESS_RESULTS_DIR", str(tmp_path / "r"))
    for k in ("HARNESS_SI_FAKEGH", "GITHUB_REPOSITORY"):
        monkeypatch.delenv(k, raising=False)
    assert health.cmd_health(SimpleNamespace()) == 2
    assert result.read(result.path_for(tmp_path / "r", health.CHECK_ID)).status == "ERROR"


# ---------------------------------------------------------------- the manual detector


def _ctx(w, event, s=None, harness=False):
    return detect.DetectContext(repo=W.REPO, repo_root=Path("."), harness_home=HARNESS, settings=s or W.settings(),
                                is_harness_repo=harness, harness_repo="acme/harness", gh=w.fake, event=event)


def test_manual_dispatch_by_an_admin_makes_one_signal():
    w = W.World()
    ev = {"inputs": {"category": "missing-test", "text": "Add tests for the sign-in flow"}, "sender": {"login": "lead"}}
    sig = detect_manual.detect(_ctx(w, ev))
    assert len(sig) == 1 and sig[0].kind == "manual" and sig[0].category == "missing-test"
    assert sig[0].identity.startswith("manual:request:") and "sign-in" not in sig[0].title
    assert sig[0].evidence[0].message == "Add tests for the sign-in flow"
    assert detect_manual.detect(_ctx(w, ev))[0].fingerprint == sig[0].fingerprint


@pytest.mark.parametrize("sender", [{"login": "dev"}, {"login": "helper[bot]"}, {"login": "stranger"}])
def test_manual_dispatch_from_someone_not_allowed_is_ignored(sender):
    w = W.World()
    ev = {"inputs": {"category": "missing-test", "text": "x"}, "sender": sender}
    assert detect_manual.detect(_ctx(w, ev)) == []


def test_manual_label_on_a_writers_issue():
    w = W.World()
    i = w.as_("dev").request("POST", f"/repos/{W.REPO}/issues", {"title": "please", "body": "text"})
    w.label(i["number"], "si:missing-test", by="dev")
    issue = w.fake.request("GET", f"/repos/{W.REPO}/issues/{i['number']}")
    ev = {"action": "labeled", "label": {"name": names.LABEL_IMPROVE}, "issue": issue, "sender": {"login": "lead"}}
    sig = detect_manual.detect(_ctx(w, ev))
    assert [(s.identity, s.category) for s in sig] == [(f"manual:issue:{i['number']}", "missing-test")]
    # labelled by a writer who is not listed: ignored
    ev2 = dict(ev, sender={"login": "dev"})
    assert detect_manual.detect(_ctx(w, ev2, W.settings(go_ahead_by=("lead",)))) == []
    # an issue by a reader: ignored
    j = w.as_("reader").request("POST", f"/repos/{W.REPO}/issues", {"title": "x", "body": "y"})
    ev3 = dict(ev, issue=w.fake.request("GET", f"/repos/{W.REPO}/issues/{j['number']}"))
    assert detect_manual.detect(_ctx(w, ev3)) == []


def test_manual_default_category_and_target_repo():
    w = W.World()
    ev = {"inputs": {"text": "x"}, "sender": {"login": "lead"}}
    assert detect_manual.detect(_ctx(w, ev))[0].category == "repo-config"
    assert detect_manual.detect(_ctx(w, ev, harness=True))[0].category == "harness-fix"
    ev = {"inputs": {"category": "new-gate", "text": "x"}, "sender": {"login": "lead"}}
    assert detect_manual.detect(_ctx(w, ev))[0].target_repo == "acme/harness"


def test_manual_without_github_or_event_takes_nothing():
    w = W.World()
    ctx = _ctx(w, {"inputs": {"text": "x"}, "sender": {"login": "lead"}})
    ctx.gh = None
    assert detect_manual.detect(ctx) == [] and detect_manual.detect(_ctx(w, {})) == []


def test_settings_loader_still_refuses_fake_provider_outside_tests():
    with pytest.raises(Exception):
        config.validate({"provider": "fake"}, "x", central=False)
