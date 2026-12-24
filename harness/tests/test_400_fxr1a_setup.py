"""4.0.0 fix group FX-R1a, setup.sh self-improve: SETUP-4 (on refuses, doctor reports, an environment
harness-self-improve that is missing or not limited to the default branch), SETUP-2 (off is never
refused, tries every repo and reports the failures at the end with a non-zero exit) and SETUP-1 (the
token date variable is read as a value, never as the presence flag "1"; --live checks its expiry).

Offline: the stub gh of test_400_z2_setup (repo variables, files, environment names and branch policy)."""
from __future__ import annotations

import sys
from datetime import date, timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_400_z2_setup as Z  # noqa: E402
from harnesslib.selfimprove import names  # noqa: E402

REPO, REPO2, REPO3 = "o/app", "o/api", "o/web"
ON = {names.VAR_SWITCH: "on"}


# ------------------------------------------------------------------------------- SETUP-4


@pytest.mark.parametrize("env, why", [
    ({"env_secrets": None}, "environment harness-self-improve does not exist"),
    ({"env_secrets": [], "env_policy": "none"}, "no deployment branch limit"),
    ({"env_secrets": [], "env_policy": "protected"}, "every protected branch"),
    ({"env_secrets": [], "env_policy": ["main", "dev"]}, "allows more than main"),
])
def test_on_is_refused_when_the_environment_is_not_limited_to_the_default_branch(tmp_path, env, why):
    box = Z.Box(tmp_path, {"SI_REPOS": f"{REPO},{REPO2}"}, {REPO: Z.GOOD, REPO2: {**Z.GOOD, **env}})
    p = box.run(["self-improve", "on"])
    assert p.returncode != 0 and why in p.stdout and "REFUSED" in p.stdout, p.stdout + p.stderr
    assert all(names.VAR_SWITCH not in r["vars"] for r in box.gh()["repos"].values())   # all or nothing
    Z.no_azure(box)


def test_on_is_refused_when_the_environment_cannot_be_read(tmp_path):
    box = Z.Box(tmp_path, {}, {REPO: {**Z.GOOD, "env_unreadable": True}})
    p = box.run(["self-improve", "on"])
    assert p.returncode != 0 and "could not be read" in p.stdout
    assert names.VAR_SWITCH not in box.gh()["repos"][REPO]["vars"]


def test_on_with_the_environment_limited_to_the_default_branch(tmp_path):
    box = Z.Box(tmp_path, {}, {REPO: {**Z.GOOD, "default_branch": "trunk", "env_policy": "trunk"}})
    p = box.run(["self-improve", "on"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert box.gh()["repos"][REPO]["vars"][names.VAR_SWITCH] == "on"


@pytest.mark.parametrize("policy, why", [("none", "no deployment branch limit"), (["main", "release/*"], "allows more than main")])
def test_doctor_counts_an_environment_not_limited_to_the_default_branch(tmp_path, policy, why):
    spec = {**Z.GOOD, "vars": dict(ON), "env_secrets": [names.SECRET_COPILOT_TOKEN, names.SECRET_APP_PRIVATE_KEY],
            "env_policy": policy}
    box = Z.Box(tmp_path, {}, {REPO: spec})
    p = box.run(["self-improve", "doctor"])
    assert p.returncode == 1 and "is not limited to the default branch" in p.stdout and why in p.stdout, p.stdout


def test_doctor_shows_a_limited_environment_as_fine(tmp_path):
    spec = {**Z.GOOD, "vars": dict(ON), "env_secrets": [names.SECRET_COPILOT_TOKEN, names.SECRET_APP_PRIVATE_KEY]}
    box = Z.Box(tmp_path, {}, {REPO: spec})
    p = box.run(["self-improve", "doctor"])
    assert "environment harness-self-improve: limited to the default branch" in p.stdout, p.stdout
    assert "is not limited" not in p.stdout


# ------------------------------------------------------------------------------- SETUP-2


def test_off_tries_every_repo_and_reports_the_failures_at_the_end(tmp_path):
    repos = {REPO: {"vars": dict(ON), "var_unreadable": True},          # read fails: written anyway
             REPO2: {"vars": dict(ON), "set_fails": True},               # write fails: the next repo is still tried
             REPO3: {"vars": dict(ON)}}
    box = Z.Box(tmp_path, {"SI_REPOS": f"{REPO},{REPO2},{REPO3}"}, repos)
    p = box.run(["self-improve", "off"])
    out = p.stdout
    assert p.returncode != 0, out
    st = box.gh()["repos"]
    assert st[REPO]["vars"][names.VAR_SWITCH] == "off" and st[REPO3]["vars"][names.VAR_SWITCH] == "off"
    assert st[REPO2]["vars"][names.VAR_SWITCH] == "on"
    assert "REFUSED" not in out and "no switch was changed" not in out + p.stderr
    assert f"NOT switched off (may still be on): {REPO2}" in out
    sets = [c["argv"][c["argv"].index("--repo") + 1] for c in box.calls() if c["argv"][:2] == ["variable", "set"]]
    assert sets == [REPO, REPO2, REPO3]


def test_off_with_every_repo_readable_and_writable_exits_zero(tmp_path):
    box = Z.Box(tmp_path, {"SI_REPOS": f"{REPO},{REPO2}"}, {REPO: {"vars": dict(ON)}, REPO2: {"var_unreadable": True}})
    p = box.run(["self-improve", "off"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert {r: v["vars"][names.VAR_SWITCH] for r, v in box.gh()["repos"].items()} == {REPO: "off", REPO2: "off"}


def test_off_dry_run_changes_nothing_and_is_not_refused(tmp_path):
    box = Z.Box(tmp_path, {}, {REPO: {"vars": dict(ON), "var_unreadable": True}})
    p = box.run(["self-improve", "off", "--dry-run"])
    assert p.returncode == 0 and "(could not be read) -> off" in p.stdout and "Dry run: nothing changed." in p.stdout
    assert box.gh()["repos"][REPO]["vars"][names.VAR_SWITCH] == "on"


# ------------------------------------------------------------------------------- SETUP-1


def _sub_box(tmp_path, created: str | None, **cfg):
    vars_ = {**ON, names.VAR_APP_ID: "12345"}
    if created is not None:
        vars_[names.VAR_CLAUDE_OAUTH_TOKEN_CREATED] = created
    spec = {"files": {".harness/self-improve.yml": Z.settings_yaml(provider="claude-subscription")},
            "vars": vars_, "env_secrets": [names.SECRET_CLAUDE_OAUTH_TOKEN, names.SECRET_APP_PRIVATE_KEY]}
    return Z.Box(tmp_path, cfg, {REPO: spec})


def test_doctor_reads_the_token_date_as_a_value(tmp_path):
    made = (date.today() - timedelta(days=100)).isoformat()
    box = _sub_box(tmp_path, made)
    p = box.run(["self-improve", "doctor"])
    assert "is not a date" not in p.stdout, p.stdout
    assert f"made {made}" in p.stdout
    assert p.returncode == 0, p.stdout


def test_doctor_warns_when_the_token_is_about_to_expire(tmp_path):
    # FXR2 SETUPREL2-6: a warning, not a problem: the token still works, doctor exits 0.
    made = (date.today() - timedelta(days=350)).isoformat()
    p = _sub_box(tmp_path, made).run(["self-improve", "doctor"])
    assert p.returncode == 0 and "expires on" in p.stdout and "(warning, it still works)" in p.stdout, p.stdout


def test_doctor_with_no_date_is_information_only(tmp_path):
    p = _sub_box(tmp_path, None).run(["self-improve", "doctor"])
    assert "is not a date" not in p.stdout
    assert f"set the repo variable {names.VAR_CLAUDE_OAUTH_TOKEN_CREATED}" in p.stdout
    assert p.returncode == 0, p.stdout


def test_doctor_live_checks_the_expiry_from_the_real_value(tmp_path):
    made = (date.today() - timedelta(days=400)).isoformat()
    box = _sub_box(tmp_path, made)
    p = box.run(["self-improve", "doctor", "--live"])
    assert p.returncode == 1 and "expired on" in p.stdout and "is not a date" not in p.stdout, p.stdout


def test_report_never_gives_the_token_date_the_value_1(tmp_path):
    import selfimprove_setup as SIS
    d = tmp_path / "d"
    d.mkdir()
    (d / names.SETTINGS_FILE).write_text(Z.settings_yaml(provider="claude-subscription"))
    (d / "repo-variables").write_text(f"{names.VAR_SWITCH}\n{names.VAR_CLAUDE_OAUTH_TOKEN_CREATED}\n")
    (d / "switch").write_text("on\n")
    _text, problems, _c = SIS.report(d, REPO)
    assert not any("is not a date" in p for p in problems), problems


# ------------------------------------------------------------------------------- FXR2 SETUP-11 / SETUP-5


def test_settings_for_runner_after_cloud_agent_removes_the_staged_copilot_files(tmp_path):
    import selfimprove_setup as SIS
    box = Z.Box(tmp_path, {"SI_PROVIDER": "copilot", "SI_CODE_ENGINE": "cloud-agent"})
    assert box.run(["self-improve", "settings"]).returncode == 0
    staged = [box.staged() / dst for dst in SIS.COPILOT_FILES.values()]
    assert all(f.is_file() for f in staged)
    text = box.cfg.read_text().replace("SI_CODE_ENGINE='cloud-agent'", "SI_CODE_ENGINE='runner'")
    box.cfg.write_text(text)
    p = box.run(["self-improve", "settings"])
    assert p.returncode == 0, p.stdout
    assert not any(f.exists() for f in staged), p.stdout
    assert "code engine is not cloud-agent" in p.stdout


def test_doctor_without_a_repo_in_setup_env_shows_the_soft_line(tmp_path):
    box = Z.Box(tmp_path, {"GITHUB_REPO": "", "SI_REPOS": ""})
    p = box.run(["doctor"])
    assert "error: no repo" not in p.stdout + p.stderr, p.stdout + p.stderr
    assert "no repo in setup.env" in p.stdout and "Azure:" in p.stdout, p.stdout


def test_setup_report_shows_no_snoozed_count_it_did_not_read(tmp_path):
    # FXR2 SETUP-9 a
    import selfimprove_setup as SIS
    d = tmp_path / "d"
    d.mkdir()
    (d / names.SETTINGS_FILE).write_text(Z.settings_yaml(provider="claude-subscription"))
    (d / "switch").write_text("on\n")
    text, _p, _c = SIS.report(d, REPO)
    assert not any(ln.lstrip().startswith("snoozed ") for ln in text), text
    assert any("not read by setup" in ln for ln in text)


def test_live_doctor_does_not_count_a_key_missing_from_this_shell(tmp_path, monkeypatch):
    # FXR2 SETUP-9 c: the repo has the secret; the operator's shell does not.
    made = (date.today() - timedelta(days=100)).isoformat()
    box = _sub_box(tmp_path, made)
    p = box.run(["self-improve", "doctor", "--live"])
    lines = [ln for ln in p.stdout.splitlines() if "live:" in ln and "set the secret" in ln]
    assert all(ln.rstrip().endswith("(information)") for ln in lines), p.stdout
    assert p.returncode == 0, p.stdout
