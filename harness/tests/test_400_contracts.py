"""4.0.0 wave 0 (group F0): the contracts wave 1 builds against. Names, the data model, the settings
and their ceilings, the switch, the ignores file, the GitHub client and its fake, the provider and
engine interfaces, the detector step, the command line, the registered check ids, the app.yml keys,
the not-run status, the Azure row contract and the plants fragments."""
from __future__ import annotations

import dataclasses
import json
import os
import subprocess
import sys
from datetime import date, datetime, timezone
from pathlib import Path

import pytest
import yaml

from harnesslib import aggregate as A
from harnesslib import app as appcfg
from harnesslib import checktable, collect, policy as P, result, versions
from harnesslib.policy import PolicyError
from harnesslib.selfimprove import cli, config, detect, engines, gh, model, names, providers
from harnesslib.selfimprove.model import Category, Signal

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
LIB = HARNESS / "lib"
PLANTS = HARNESS / "validate" / "plants"
sys.path.insert(0, str(PLANTS / "fakegh"))
import fakeapi  # noqa: E402

TODAY = date(2026, 12, 22)
NEW_IDS = {"HX-COVERAGE", "HX-BOTPR", "HX-SELFIMPROVE", "HX-FLAKY", "PR-01-JS", "PR-10", "EST-10", "PR-11"}


def _signal(**kw):
    d = dict(kind="coverage", category="repo-config", repo="acme/app", identity="coverage:language:go:code-scanning",
             title="Go code has no code scanning")
    d.update(kw)
    return Signal(**d)


def _settings(tmp_path, text="", **load_kw):
    f = tmp_path / "self-improve.yml"
    f.write_text(text)
    return config.load(f, today=TODAY, **load_kw)


# ---------------------------------------------------------------- names


def test_labels_are_the_plan_set_and_each_has_a_colour_and_description():
    want = {"harness-si", "harness-waiting", "harness-go-ahead", "harness-working", "harness-needs-human",
            "harness-raise:attempts", "harness-raise:budget", "harness-improve", "si-rollback", "si:snooze", "si:wontfix",
            "harness-finding"}
    want |= {f"si:{c.value}" for c in Category} | {f"si-reject:{r}" for r in names.REJECT_REASONS}
    assert set(names.LABELS) == want
    assert all(len(c) == 6 and d for c, d in names.LABELS.values())
    assert names.CATEGORIES == tuple(c.value for c in Category)
    with pytest.raises(ValueError):
        names.category_label("snooze")


def test_variables_secrets_environment_and_branches():
    assert names.VAR_SWITCH == "HARNESS_SELF_IMPROVE" and names.ENVIRONMENT == "harness-self-improve"
    assert all(v.startswith("HARNESS_") for v in names.VARIABLES + names.SECRETS)
    assert not set(names.VARIABLES) & set(names.SECRETS)
    assert names.task_branch(12, "Add a Go: code scan!") == "harness-si/12-add-a-go-code-scan"
    assert names.task_branch(7) == "harness-si/7" and names.dependency_fix_branch(41) == "harness-si/dep-41"
    assert all(names.task_branch(1, "x" * 99).startswith(p) for p in names.RESERVED_BRANCH_PREFIXES[:1])


def test_issue_marker_round_trip_and_only_on_the_first_line():
    fp = _signal().fingerprint
    body = names.issue_marker(fp) + "\nrest"
    assert names.fingerprint_from_body(body) == fp
    assert names.fingerprint_from_body("text\n" + names.issue_marker(fp)) is None
    with pytest.raises(ValueError):
        names.issue_marker("not-hex")


# ---------------------------------------------------------------- model


def test_fingerprint_is_category_repo_identity():
    s = _signal()
    assert s.fingerprint == model.fingerprint("repo-config", "acme/app", "coverage:language:go:code-scanning")
    assert len(s.fingerprint) == 24 and s.fingerprint != _signal(repo="acme/other").fingerprint
    assert s.fingerprint != _signal(identity="coverage:language:go:dependabot").fingerprint


def test_signal_round_trip_and_tampered_fingerprint_refused():
    s = _signal(evidence=[model.Evidence(code="HX-COVERAGE", file="cmd/main.go", line=3, message="m" * 999)])
    assert len(s.evidence[0].message) == model.MAX_MESSAGE
    back = Signal.from_dict(json.loads(json.dumps(s.to_dict())))
    assert back == s
    d = s.to_dict()
    d["fingerprint"] = "0" * 24
    with pytest.raises(model.ModelError):
        Signal.from_dict(d)


@pytest.mark.parametrize("kw", [dict(kind="nope"), dict(category="risky"), dict(repo="no-slash"),
                                dict(identity="Has Spaces"), dict(title=""), dict(title="a\nb"),
                                dict(locked_class="other"), dict(evidence=[model.Evidence()] * 21)])
def test_invalid_signals_are_refused(kw):
    with pytest.raises(model.ModelError):
        _signal(**kw).validate()


def test_risk_is_fixed_in_code():
    assert {c for c, r in model.RISK.items() if r is model.Risk.LOW} == {Category.DEPENDENCY_FIX, Category.MISSING_TEST}
    assert model.HARNESS_REPO_ONLY == {Category.NEW_GATE, Category.HARNESS_FIX}
    t = model.Task(repo="acme/app", issue_number=3, fingerprint=_signal().fingerprint, category="new-gate")
    assert t.risk == "high" and model.Task.from_dict(t.to_dict()) == t


def test_botpr_reasons_and_stop_reasons_are_distinct_codes():
    assert model.BOTPR_REASONS == ("protected_path", "outside_category", "no_go_ahead", "check_weakened", "no_task")
    for r in ("protected_path", "outside_category", "check_weakened", "no_go_ahead"):
        assert model.StopReason(r)
    assert len({s.value for s in model.StopReason}) == len(model.StopReason)


def test_schemas_accept_good_and_refuse_bad_ai_output():
    assert not model.schema_errors({"ok": True, "concerns": [], "risk": "low"}, model.REVIEW_ISSUE_SCHEMA)
    assert model.schema_errors({"ok": "yes", "concerns": [], "risk": "low"}, model.REVIEW_ISSUE_SCHEMA)
    assert model.schema_errors({"ok": True, "concerns": [], "risk": "low", "approve": True}, model.REVIEW_ISSUE_SCHEMA)
    assert not model.schema_errors({"verdict": "pass", "findings": [{"message": "m", "line": 2}]}, model.REVIEW_SCHEMA)
    assert model.schema_errors({"verdict": "merge", "findings": []}, model.REVIEW_SCHEMA)
    assert model.schema_errors({"verdict": "pass", "findings": [{"message": "m", "line": True}]}, model.REVIEW_SCHEMA)
    assert set(model.ROLE_OUTPUT_SCHEMA) == set(model.TEXT_ROLES)


# ---------------------------------------------------------------- settings


def test_defaults_are_off_runner_low_risk_and_the_d4_limits(tmp_path):
    s = config.load(today=TODAY)
    assert not s.enabled and s.provider == "claude-subscription" and s.code_engine == "runner" and s.start == "low-risk"
    assert s.issue_limits("dependency-fix") == model.IssueLimits(3, 5.0, 90, 24, 2)
    assert s.limits == {"auto_starts_per_day": 3, "auto_starts_per_week": 8, "open_agent_prs": 2, "spend_usd_per_day": 10,
                        "spend_usd_per_month": 50, "issues_per_run": 3, "reopen_cooldown_days": 30,
                        "plan_max_age_days": 14}
    assert s.agent_editable_workflows == ("code-scanning", "additive") and not s.data_approved
    assert s.role("code") == model.RoleSpec("code", "claude-subscription", "auto", "high", engine="runner")
    assert s.role("review").copilot_code_review == "off" and s.role("plan").engine == ""


def test_the_template_loads_and_matches_the_defaults_where_it_repeats_them():
    tpl = yaml.safe_load((HARNESS / "templates" / "settings" / "self-improve.yml").read_text())
    s = config.load(HARNESS / "templates" / "settings" / "self-improve.yml", today=TODAY)
    central = yaml.safe_load((HARNESS / "config" / "self-improve.yml").read_text())
    assert tpl["start"] == "never" and not s.enabled   # first week: every issue waits (plan 7.4)
    assert tpl["per_issue"] == central["per_issue"] and tpl["limits"] == central["limits"]


@pytest.mark.parametrize("policy,expect", [
    ("never", {c: False for c in names.CATEGORIES}),
    ("low-risk", {"dependency-fix": True, "missing-test": True, "repo-config": False, "new-gate": False, "harness-fix": False}),
    ("always", {c: True for c in names.CATEGORIES}),
])
def test_start_policy_table(tmp_path, policy, expect):
    s = _settings(tmp_path, f"start: {policy}\n")
    assert {c: s.starts_on_its_own(c) for c in names.CATEGORIES} == expect
    if policy == "low-risk":
        assert not s.starts_on_its_own("dependency-fix", touches_harness_pins=True)


def test_raise_labels_and_ceilings(tmp_path):
    s = _settings(tmp_path, "per_issue: {max_attempts: 5}\ncategories: {missing-test: {per_issue: {budget_usd: 2}}}\n")
    assert s.issue_limits("repo-config", raise_attempts=True).max_attempts == config.MAX_ATTEMPTS_CEILING
    assert s.issue_limits("missing-test").budget_usd == 2.0
    lim = s.issue_limits("missing-test", raise_budget=True)
    assert lim.budget_usd == 4.0 and lim.actions_minutes == 180 and lim.wall_hours == 24


@pytest.mark.parametrize("text,msg", [
    ("per_issue: {max_attempts: 7}\n", "max_attempts"),
    ("per_issue: {review_rounds: 3}\n", "review_rounds"),
    ("categories: {new-gate: {risk: low}}\n", "risk class is fixed"),
    ("agent_editable_workflows: [{kind: code-scanning}]\n", "harness/config only"),
    ("provider: fake\n", "provider must be"),
    ("provider: claude\ncode_engine: cloud-agent\n", "cloud-agent"),
    ("roles: {plan: {engine: runner}}\n", "only the code role"),
    ("roles: {code: {effort: extreme}}\n", "effort"),
    ("start: sometimes\n", "start must be"),
    ("go_ahead_by: [dependabot[bot]]\n", "bot"),
    ("limits: {issues_per_run: 0}\n", "issues_per_run"),
    ("accepted_gaps: [{signal: a, owner: b, reason: c, expires: 2027-12-01}]\n", "180 days"),
    ("surprise: 1\n", "unknown keys"),
])
def test_settings_refused(tmp_path, text, msg):
    with pytest.raises(PolicyError, match=msg):
        _settings(tmp_path, text)


def test_fake_provider_only_when_allowed(tmp_path):
    assert _settings(tmp_path, "provider: fake\n", allow_fake=True).role("plan").provider == "fake"


def test_data_governance(tmp_path):
    s = _settings(tmp_path, "data: {approved_by: Team lead, approved_on: 2026-12-20}\n")
    assert s.data_approved
    assert s.never_send("src/Web/appsettings.Production.json") and s.never_send("certs/a.pfx")
    assert not s.never_send("src/Web/appsettings.json")


# ---------------------------------------------------------------- the switch


@pytest.mark.parametrize("value,on", [("on", True), (" on\n", True), ("On", False), ("true", False), ("1", False),
                                      ("", False), (None, False), ("off", False)])
def test_switch_is_exactly_on(tmp_path, value, on):
    s = _settings(tmp_path, "enabled: true\n")
    env = {} if value is None else {names.VAR_SWITCH: value}
    assert config.switch_state(env, s).on is on


def test_switch_needs_the_settings_too_and_fails_closed(tmp_path):
    env = {names.VAR_SWITCH: "on"}
    assert config.switch_state(env, _settings(tmp_path, "")).reason == "settings_disabled"
    s = _settings(tmp_path, "enabled: true\n")
    assert config.switch_state(env, s, live_value="off").reason == "variable_not_on"
    assert config.switch_state(env, s, live_error=True).reason == "switch_unreadable"
    with pytest.raises(config.SwitchedOff):
        config.require_on({}, s)
    config.require_on(env, s)


# ---------------------------------------------------------------- ignores file (Addendum A1)

FP = "0123456789abcdef01234567"


def _ignores(tmp_path, entries):
    f = tmp_path / names.IGNORES_FILE
    f.write_text(yaml.safe_dump({"version": 1, "dismissed": entries}))
    return config.load_ignores(f, TODAY)


def test_ignores_default_review_by_and_expiry(tmp_path):
    ig = _ignores(tmp_path, [{"fingerprint": FP, "reason": "not ours", "by": "alice", "date": "2026-06-01"},
                             {"fingerprint": "f" * 24, "reason": "old", "by": "bob", "date": "2025-01-01"}])
    assert ig.active[FP].review_by == date(2027, 6, 1)
    assert [d.fingerprint for d in ig.expired] == ["f" * 24]
    assert ig.dismissed(FP) and not ig.dismissed("f" * 24)
    assert not ig.dismissed(FP, locked_class="secrets")   # a locked class is never dismissed
    assert config.load_ignores(tmp_path / "missing.yml").active == {}
    tpl = config.load_ignores(HARNESS / "templates" / "settings" / names.IGNORES_FILE)
    assert tpl.active == {} and tpl.expired == []


@pytest.mark.parametrize("entry,msg", [
    ({"fingerprint": "short", "reason": "r", "by": "alice", "date": "2026-12-01"}, "24-character"),
    ({"fingerprint": FP, "reason": " ", "by": "alice", "date": "2026-12-01"}, "reason"),
    ({"fingerprint": FP, "reason": "r", "by": "harness[bot]", "date": "2026-12-01"}, "never a bot"),
    ({"fingerprint": FP, "reason": "r", "by": "alice", "date": "2026-12-01", "review_by": "2028-12-01"}, "365"),
    ({"fingerprint": FP, "reason": "r", "date": "2026-12-01"}, "needs"),
])
def test_ignores_refused(tmp_path, entry, msg):
    with pytest.raises(PolicyError, match=msg):
        _ignores(tmp_path, [entry])
    with pytest.raises(PolicyError, match="twice"):
        _ignores(tmp_path, [{"fingerprint": FP, "reason": "r", "by": "a", "date": "2026-12-01"}] * 2)


def test_snooze_lengths():
    assert config.snooze_days(None) == 30 and config.snooze_days(400) == 180
    assert config.snooze_days(90, locked_class="build") == 30
    with pytest.raises(PolicyError):
        config.snooze_days(0)


# ---------------------------------------------------------------- GitHub client and fake


def test_guard_checks_every_rest_write_and_no_read():
    f = fakeapi.FakeGitHub.empty()
    calls = []
    g = gh.GuardedGitHub(f, lambda: calls.append(1))
    g.request("GET", "/repos/acme/app")
    g.request("POST", "/repos/acme/app/issues", {"title": "t"})
    assert calls == [1]
    assert gh.is_write("POST", "/graphql", {"query": "mutation { x }"}) and not gh.is_write("POST", "/graphql", {"query": "query { x }"})

    def stop():
        raise config.SwitchedOff("variable_not_on")
    with pytest.raises(config.SwitchedOff):
        gh.GuardedGitHub(f, stop).request("PATCH", "/repos/acme/app/issues/1", {"state": "closed"})
    assert f.state["repos"]["acme/app"]["issues"]["1"]["state"] == "open"


def test_read_only_clients_refuse_writes():
    with pytest.raises(gh.GitHubError, match="read-only"):
        gh.HttpGitHub("t", read_only=True).request("POST", "/repos/a/b/issues", {"title": "x"})
    f = fakeapi.FakeGitHub.empty(read_only=True)
    with pytest.raises(gh.GitHubError, match="read-only"):
        f.request("POST", "/repos/acme/app/issues", {"title": "x"})
    assert f.writes() == []


def test_client_picks_the_fake_offline_and_refuses_it_in_actions(tmp_path):
    state = tmp_path / "s.json"
    fakeapi.FakeGitHub.empty().__class__(path=state).repo("acme/app")
    c = gh.client({gh.FAKE_ENV: str(state)})
    c.repo("acme/app")
    c.request("POST", "/repos/acme/app/issues", {"title": "from a subprocess"})
    assert json.loads(state.read_text())["repos"]["acme/app"]["issues"]["1"]["title"] == "from a subprocess"
    with pytest.raises(gh.GitHubError, match="refused inside GitHub Actions"):
        gh.client({gh.FAKE_ENV: str(state), "GITHUB_ACTIONS": "true"})
    with pytest.raises(gh.GitHubError, match="no token"):
        gh.client({})


def test_fake_records_label_actors_edits_and_permissions():
    f = fakeapi.FakeGitHub.empty()
    r = f.repo("acme/app")
    r["collaborators"].update({"alice": "admin", "tri": "triage"})
    r["variables"][names.VAR_SWITCH] = "on"
    f.request("POST", "/repos/acme/app/issues", {"title": "t", "body": "b", "labels": [names.LABEL_TASK]})
    f.as_actor("alice").request("POST", "/repos/acme/app/issues/1/labels", {"labels": [names.LABEL_GO_AHEAD]})
    f.as_actor("mallory").request("PATCH", "/repos/acme/app/issues/1", {"body": "edited"})
    ev = list(f.paginate("/repos/acme/app/issues/1/timeline"))
    assert [(e["event"], e["actor"]["login"], e["actor"]["type"]) for e in ev] == [
        ("labeled", "github-actions[bot]", "Bot"), ("labeled", "alice", "User")]
    assert r["issues"]["1"]["_edits"][0]["actor"] == "mallory"
    assert gh.permission(f, "acme/app", "alice") == "admin" and gh.permission(f, "acme/app", "nobody") == "none"
    assert gh.read_variable(f, "acme/app", names.VAR_SWITCH) == "on" and gh.read_variable(f, "acme/app", "NOPE") is None
    f.request("POST", "/repos/acme/app/issues/1/labels", {"labels": [names.LABEL_RAISE_ATTEMPTS]})
    f.request("DELETE", "/repos/acme/app/issues/1/labels/harness-raise%3Aattempts")
    assert names.LABEL_RAISE_ATTEMPTS not in r["issues"]["1"]["labels"]
    with pytest.raises(gh.GitHubError) as exc:
        f.request("GET", "/repos/acme/app/agents/tasks")
    assert exc.value.status == 404
    assert [w[0] for w in f.writes()] == ["github-actions[bot]", "alice", "mallory", "github-actions[bot]", "github-actions[bot]"]


def test_fake_pull_requests_and_clock():
    f = fakeapi.FakeGitHub.empty()
    t0 = f.now()
    pr = f.request("POST", "/repos/acme/app/pulls", {"title": "Fix", "head": "harness-si/1-x", "base": "main", "draft": True})
    assert pr["draft"] and pr["number"] == 1 and f.now() > t0
    f.request("POST", "/repos/acme/app/pulls/1/requested_reviewers", {"reviewers": ["alice"]})
    assert f.request("GET", "/repos/acme/app/pulls/1")["requested_reviewers"] == ["alice"]
    assert [p["number"] for p in f.paginate("/repos/acme/app/pulls", {"head": "acme:harness-si/1-x"})] == [1]


def test_fake_refuses_a_route_defined_twice(tmp_path):
    for name in ("a_one.py", "b_two.py"):
        (tmp_path / name).write_text('ROUTES = [("GET", "/repos/{owner}/{repo}/x", lambda f, p, b, q: (200, {}))]\n')
    with pytest.raises(ValueError, match="in both a_one.py and b_two.py"):
        fakeapi.load_routes(tmp_path)
    assert {src for *_, src in fakeapi.load_routes()} >= {"core.py"}


# ---------------------------------------------------------------- providers and engines


def test_provider_registry_and_stubs():
    assert set(providers.REGISTRY) == set(model.PROVIDERS)
    spec = model.RoleSpec("plan", "copilot")
    for name in ("copilot", "claude", "foundry"):
        # Built by A1: with no command line installed the call fails as a ProviderError (never a real call).
        p = providers.get(name, which=lambda _b: None)
        assert isinstance(p, providers.Provider) and p.name == name
        with pytest.raises(providers.ProviderError):
            p.run(spec, providers.RoleCall(role="plan", instructions="x"))
    with pytest.raises(providers.ProviderError):
        providers.get("other")
    with pytest.raises(ValueError):
        providers.RoleCall(role="plan", instructions="x", tools="shell")


def test_fake_provider_answers_checks_schemas_and_records_calls():
    fake = providers.get("fake", script={"review": ['{"verdict": "merge", "findings": []}'],
                                         "plan": [{"error": "quota"}]})
    spec = model.RoleSpec("review_issue", "fake", effort="high")
    out = fake.run(spec, providers.RoleCall("review_issue", "x", output_schema=model.REVIEW_ISSUE_SCHEMA))
    assert out.json == {"ok": True, "concerns": [], "risk": "low"} and out.usage.usd > 0 and not out.usage.estimated
    with pytest.raises(providers.ProviderError, match="output refused"):
        fake.run(spec, providers.RoleCall("review", "x", output_schema=model.REVIEW_SCHEMA))
    with pytest.raises(providers.ProviderError, match="quota"):
        fake.run(spec, providers.RoleCall("plan", "x"))
    assert [c[0] for c in fake.calls] == ["review_issue", "review", "plan"]
    assert "--effort" in out.argv and "x" not in out.argv   # instructions never on the command line


def test_engine_registry_and_stubs():
    assert set(engines.REGISTRY) == set(model.ENGINES)
    req = engines.EngineRequest(repo="acme/app", issue_number=1, category="missing-test",
                                spec=model.RoleSpec("code", "fake", engine="runner"), instructions="x",
                                branch=names.task_branch(1), base_ref="main")
    for name in set(model.ENGINES) - {"runner"}:       # runner: built by A2 (test_400_a2_runner.py)
        e = engines.get(name)
        # Not built: NotImplementedError. Built (A3 cloud-agent): refuses a code role that is not provider copilot.
        with pytest.raises((NotImplementedError, engines.EngineError)):
            e.start(None, req)
    with pytest.raises(engines.EngineError):           # no checkout, provider or settings: never a silent pass
        engines.get("runner").start(None, req)
    with pytest.raises(engines.EngineError):
        engines.get("other")


# ---------------------------------------------------------------- detectors


def _ctx(tmp_path):
    return detect.DetectContext(repo="acme/app", repo_root=tmp_path, harness_home=HARNESS, settings=config.load(today=TODAY))


def test_detect_lists_unbuilt_detectors_and_refuses_bad_signals(tmp_path, monkeypatch):
    import types
    good = types.ModuleType("harnesslib.selfimprove._t_good")
    good.detect = lambda ctx: [_signal()]
    bad = types.ModuleType("harnesslib.selfimprove._t_bad")
    bad.detect = lambda ctx: [_signal(identity="Bad Identity"), "not a signal"]
    unbuilt = types.ModuleType("harnesslib.selfimprove._t_unbuilt")   # R1 built detect_drills: a stand-in

    def _unbuilt(ctx):
        raise NotImplementedError("built by group X")
    unbuilt.detect = _unbuilt
    monkeypatch.setitem(sys.modules, good.__name__, good)
    monkeypatch.setitem(sys.modules, bad.__name__, bad)
    monkeypatch.setitem(sys.modules, unbuilt.__name__, unbuilt)
    monkeypatch.setattr(detect, "DETECTORS", {"coverage": "_t_good", "flaky": "_t_bad", "drill": "_t_unbuilt"})
    r = detect.run(_ctx(tmp_path))
    assert [s.identity for s in r.signals] == ["coverage:language:go:code-scanning"]
    assert len(r.failed) == 2 and r.not_run[0].startswith("drill: not built yet")
    detect.write(tmp_path / "s.json", r)
    assert detect.read(tmp_path / "s.json") == r.signals
    monkeypatch.setattr(detect, "DETECTORS", {"flaky": "_t_good"})
    assert detect.run(_ctx(tmp_path)).failed == ["flaky: returned a signal of kind coverage"]


def test_every_signal_kind_has_a_detector_module():
    assert set(detect.DETECTORS) == {k.value for k in model.SignalKind}
    for mod in detect.DETECTORS.values():
        assert callable(getattr(__import__(f"harnesslib.selfimprove.{mod}", fromlist=["detect"]), "detect"))


# ---------------------------------------------------------------- the command line

SI_COMMANDS = {"switch", "detect", "triage", "role", "publish", "decide", "code", "push", "assign", "approve-runs", "judge",
               "apply-review", "outcome", "rollback", "lessons", "ignore", "backlog-report", "finding-issues", "status",
               "doctor", "health",
               # 4.0.0-beta.4 (group L): the missed-secret detector's input (si-secret-alerts)
               "secret-alerts", "secret-alerts-match",
               # 4.0.0-beta.5 (SI-13): a go-ahead or /replan on a stale plan makes it again
               "replan"}
CHECK_COMMANDS = {"coverage", "flaky", "botpr", "js-audit", "startup-smoke", "licences", "agents-md",
                  "container-scan"}   # beta.5 (SI-off C2): PR-07-DOCKER


def test_command_names_are_frozen_and_every_target_exists():
    assert set(cli.SELF_IMPROVE) == SI_COMMANDS and set(cli.CHECKS) == CHECK_COMMANDS
    for name, (module, func, group, help_, _args) in {**cli.SELF_IMPROVE, **cli.CHECKS}.items():
        mod = __import__(module, fromlist=[func])
        assert callable(getattr(mod, func)), name
        assert group in ("F0", "D1", "D2", "C1", "C2", "A1", "A2", "A3", "L1", "I1", "G1", "N1", "N2", "N3"), name


def _run(args, env_extra=None, cwd=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("HARNESS_", "GITHUB_"))}
    env.update({"PYTHONPATH": str(LIB), "HARNESS_HOME": str(HARNESS)}, **(env_extra or {}))
    return subprocess.run([sys.executable, "-m", "harnesslib", *args], env=env, capture_output=True, text=True,
                          cwd=str(cwd or HARNESS))


def _repo_with_settings(tmp_path, text):
    (tmp_path / ".harness").mkdir()
    (tmp_path / ".harness" / "self-improve.yml").write_text(text)
    return tmp_path


def test_off_is_the_only_silent_success_and_stubs_exit_4(tmp_path):
    repo = _repo_with_settings(tmp_path, "enabled: true\n")
    p = _run(["self-improve", "triage", "--signals", "x", "--out", "y"], cwd=repo)
    assert p.returncode == 0 and "self-improvement is off: variable_not_on" in p.stdout
    p = _run(["self-improve", "triage", "--signals", "x", "--out", "y"], {names.VAR_SWITCH: "on"}, cwd=repo)
    assert p.returncode != 0    # C1 built triage: a missing signals file is "could not run" (2), never a pass
    p = _run(["self-improve", "detect", "--out", str(tmp_path / "s.json")], {names.VAR_SWITCH: "on"}, cwd=repo)
    # R1 built the last detector (drill): every detector runs, none is listed as not built
    assert p.returncode == 0 and json.loads((tmp_path / "s.json").read_text())["not_run"] == [], p.stdout + p.stderr
    p = _run(["self-improve", "status"], cwd=repo)   # exempt from the switch (built by C1)
    assert p.returncode == 0 and "OFF (variable_not_on)" in p.stdout


def test_switch_command_and_configuration_errors(tmp_path):
    # beta.5 (B5F): a provider the agent container allows (the central default, copilot, is refused when on),
    # and the switch adds the validated agent runner and the egress hosts.
    repo = _repo_with_settings(tmp_path, "enabled: true\nprovider: claude-subscription\n")
    out = tmp_path / "gh_out"
    p = _run(["self-improve", "switch", "--github-output"], {names.VAR_SWITCH: "on", "GITHUB_OUTPUT": str(out)}, cwd=repo)
    assert p.returncode == 0 and out.read_text() == (
        "enabled=on\nreason=on\nmissed_secrets=on\nagent_runner=ubuntu-latest\negress_hosts=api.anthropic.com\n"), p.stderr
    (tmp_path / "b").mkdir()
    bad = _repo_with_settings(tmp_path / "b", "per_issue: {max_attempts: 9}\n")
    p = _run(["self-improve", "decide", "--issue", "1", "--out", "o"], {names.VAR_SWITCH: "on"}, cwd=bad)
    assert p.returncode == cli.EXIT_CONFIG and "max_attempts" in p.stderr


# ---------------------------------------------------------------- registered checks


def test_new_check_ids_are_registered_switched_on_and_expected():
    # 4.0.0 wave 2 (INT-B) switched every planned check on: none is planned, each is expected where it runs.
    reg = P.load_registry(HARNESS / "config" / "checks.yml")
    assert reg.planned() == []
    where = {cid: reg.workflow_of(cid) for cid in NEW_IDS}
    assert where == {"HX-BOTPR": "pr-gate", "PR-01-JS": "pr-gate", "PR-10": "pr-gate", "PR-11": "pr-gate",
                     "HX-COVERAGE": "repo-nightly", "HX-FLAKY": "repo-nightly", "EST-10": "repo-nightly",
                     "HX-SELFIMPROVE": "repo-nightly"}   # FX1: runs every night, also when switched off
    tiers = {"central": True, "code_security": True, "secret_protection": True}
    def ids(wf, event):
        return {c.id for c in reg.expected(wf, event, tiers)} & NEW_IDS
    assert ids("pr-gate", "pull_request") == {"HX-BOTPR", "PR-01-JS", "PR-10", "PR-11"}
    assert ids("pr-gate", "push") == {"PR-01-JS", "PR-10", "PR-11"}     # HX-BOTPR judges pull requests only
    assert ids("repo-nightly", "schedule") == {"HX-COVERAGE", "HX-FLAKY", "EST-10", "HX-SELFIMPROVE"}
    assert ids("self-improve", "schedule") == set()
    assert {c["id"] for c in checktable.load()} >= NEW_IDS
    assert {c.id: c.job for c in reg.workflows["pr-gate"] if c.id in NEW_IDS} == {
        "HX-BOTPR": "policy", "PR-01-JS": "js-audit", "PR-10": "startup-smoke", "PR-11": "build-test"}
    # Not run where a repo has nothing to check: listed as not configured, never a block (optional).
    # HX-SELFIMPROVE (FX1): switched off is not configured (never a pass); activity while off still fails.
    assert {c for c in NEW_IDS if reg.find(c).optional} == {"PR-01-JS", "PR-10", "PR-11", "HX-FLAKY", "EST-10",
                                                          "HX-SELFIMPROVE"}
    assert all(reg.find(c).turn_on for c in ("PR-01-JS", "PR-10", "PR-11", "HX-FLAKY", "EST-10", "HX-SELFIMPROVE"))


def test_planned_must_be_true(tmp_path):
    f = tmp_path / "checks.yml"
    f.write_text("version: 1\nworkflows:\n  a: { checks: [ { id: X-1, owner: o, planned: false } ] }\n")
    with pytest.raises(PolicyError, match="planned"):
        P.load_registry(f)


def test_lock_table_fix_hints_and_job_images_cover_the_new_ids():
    assert {"HX-BOTPR", "HX-SELFIMPROVE"} <= P.LOCKED and {"HX-COVERAGE", "HX-FLAKY"} <= P.PERMANENT_WARN_OK
    hints = yaml.safe_load((HARNESS / "config" / "fix-hints.yml").read_text())["checks"]
    assert NEW_IDS <= set(hints)
    for job in ("js-audit", "startup-smoke", "si-detect", "si-push", "si-judge"):
        assert versions.JOB_IMAGES[job] == ()
    assert versions.JOB_IMAGES["si-code"] == ("agent-base", "egress-proxy")   # beta.5 (B5F): the agent container


def test_a_planned_result_that_arrives_is_unexpected_never_missing(tmp_path):
    # The mechanism stays for later checks: a copy of checks.yml with PR-10 planned again.
    rd = tmp_path / "results"
    result.finish(rd, "PR-10", "FAIL", "app_did_not_start", total=1)
    text = (HARNESS / "config" / "checks.yml").read_text()
    f = tmp_path / "checks.yml"
    f.write_text(text.replace("job: startup-smoke, optional: true,", "job: startup-smoke, optional: true, planned: true,"))
    reg = P.load_registry(f)
    assert reg.planned() == ["PR-10"]
    assert "PR-10" not in {c.id for c in reg.expected("pr-gate", "pull_request", {"central": False})}


# ---------------------------------------------------------------- not run: not selected


def test_not_selected_is_never_a_pass(tmp_path):
    r = result.not_selected(tmp_path, "PR-10", "not run: human pull request, no startup files changed")
    assert r.status == "NOT_RUN" and r.reason == "not_selected" and r.not_configured
    with pytest.raises(result.ContractError):
        result.not_selected(tmp_path, "PR-10", " ")
    gate = P.parse_mode("PR-10", "block")
    opt = P.CheckDef(id="PR-10", name="n", owner="o", optional=True)
    req = dataclasses.replace(opt, optional=False)
    assert A._classify(r, opt, gate, TODAY, {}) == ("NOT_CONFIGURED", "not_selected")
    assert A._classify(r, req, gate, TODAY, {})[0] == "BLOCK"


# ---------------------------------------------------------------- app.yml keys


def test_app_keys_default_and_are_read_from_the_base_commit(tmp_path):
    a = appcfg.load(ROOT)
    assert a.startup_smoke.run_on == "dependency-and-agent" and a.startup_smoke.also_when_changed
    assert appcfg.StartupSmoke().hosts == () and a.critical_paths == () and a.coverage.min_files == 3
    # N2 wired the fixture's web host (PR-10 and EST-10) in the harness repo's own app.yml.
    assert [h.project for h in a.startup_smoke.hosts] == ["fixture-app/src/Fixture.Web/Fixture.Web.csproj"]
    assert {"startup_smoke", "critical_paths", "coverage"} <= set(appcfg.SCOPE_KEYS)
    head = {"startup_smoke": {"run_on": "off"}}
    assert appcfg.with_base_scope(head, {"startup_smoke": {"run_on": "all"}})["startup_smoke"] == {"run_on": "all"}


@pytest.mark.parametrize("raw,msg", [
    ({"startup_smoke": {"run_on": "sometimes"}}, "run_on"),
    ({"startup_smoke": {"hosts": [{"project": "a/A.csproj", "env": {"Db__" + "Pass" + "word": "x"}}]}}, "looks like a secret"),
    ({"startup_smoke": {"hosts": [{"project": "a/A.csproj", "env": {"Conn": "Server=x;" + "Pass" + "word=y"}}]}}, "looks like a secret"),
    ({"startup_smoke": {"hosts": [{"project": "a/A.csproj", "env": {"K": "A" * 40}}]}}, "looks like a secret"),
    ({"startup_smoke": {"hosts": [{"project": "a/A.csproj", "timeout_seconds": 5000}]}}, "timeout_seconds"),
    ({"startup_smoke": {"hosts": [{"project": "../x.csproj"}]}}, "inside the repo"),
    ({"startup_smoke": {"hosts": [{"project": "a/A.csproj", "health_path": "health"}]}}, "health_path"),
    ({"critical_paths": [{"name": "Sign In", "files": ["a"]}]}, "name"),
    ({"critical_paths": [{"name": "sign-in", "files": []}]}, "non-empty"),
    ({"critical_paths": [{"name": "sign-in", "files": ["a"], "contains": ["("]}]}, "regular expression"),
    ({"critical_paths": [{"name": "a", "files": ["x"]}, {"name": "a", "files": ["y"]}]}, "twice"),
    ({"coverage": {"min_files": 0}}, "min_files"),
    ({"coverage": {"other": 1}}, "unknown keys"),
])
def test_app_keys_refused(app_repo, raw, msg):
    with pytest.raises(PolicyError, match=msg):
        appcfg.from_raw(app_repo, raw)


@pytest.fixture
def app_repo(tmp_path):
    (tmp_path / "App.sln").write_text("")
    return tmp_path


def test_app_keys_parsed(app_repo):
    a = appcfg.from_raw(app_repo, {"startup_smoke": {"hosts": [{"project": "src/W/W.csproj", "database": "sqlite-inmemory",
                                                             "env": {"ASPNETCORE_ENVIRONMENT": "HarnessSmoke"}}]},
                               "critical_paths": [{"name": "sign-in", "files": ["src/**/Token*.cs"], "contains": ["Authenticate"]}]})
    h = a.startup_smoke.hosts[0]
    assert (h.project, h.mode, h.health_path, h.timeout_seconds, h.env) == (
        "src/W/W.csproj", "test-project", "/health", 120, (("ASPNETCORE_ENVIRONMENT", "HarnessSmoke"),))
    assert a.critical_paths[0].name == "sign-in"


# ---------------------------------------------------------------- Azure rows


def test_si_rows_are_typed_and_never_collector_rows():
    row = collect.si_row(collect.SI_EVENT, repo="acme/app", stage="start", actor="a\nb", effort_honoured=False,
                         spend_usd=1, attempt=2, outcome="ok", dedup_key=FP)
    assert row == {"RecordType": "self_improve_event", "repo": "acme/app", "stage": "start", "actor": "a b",
                   "effort_honoured": False, "spend_usd": 1.0, "attempt": 2, "outcome": "ok", "dedup_key": FP}
    for bad in (dict(stage="start", due="x"), dict(stage="later"), dict(stage="start", attempt="2"),
                dict(stage="start", outcome="approved"), dict(stage="start", effort_honoured="yes")):
        with pytest.raises(ValueError):
            collect.si_row(collect.SI_EVENT, **bad)
    assert collect.si_row(collect.SI_STATUS, switch="off", open_tasks=0)["switch"] == "off"
    assert (collect.SI_EVENT, collect.SI_STATUS) == (names.RECORD_EVENT, names.RECORD_STATUS)
    assert collect.SI_STAGES == tuple(s.value for s in model.Stage)
    assert not set(collect.SI_COLUMNS) & set(collect.SEND_COLUMNS) and not set(collect.SI_COLUMNS) & set(collect.COLLECTOR_TYPES)
    for cols in collect.SI_COLUMNS.values():
        assert not {"due", "route", "page", "state", "kev", "RecordType", "TimeGenerated"} & set(cols)
        # beta.4 (group M): the issue rows and the detector kind use columns the table had before schema 4.
        assert set(cols) - set(collect.SI_NEW_COLUMNS) <= set(collect._COMMON) | {
            "issue_number", "pr_number", "dedup_key", "attempt", "outcome", "reason", "check_id", "last_run",
            "source", "mode", "title", "opened_at", "age_days", "row_count"}


# ---------------------------------------------------------------- plants fragments


def _plants_runner():
    import importlib.util
    spec = importlib.util.spec_from_file_location("plants_run_400", PLANTS / "run.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_manifest_fragments_merge_and_are_refused_when_they_clash(tmp_path):
    run = _plants_runner()
    m, scripts = run.load_manifest()
    assert scripts["si-foundation"] == ["si_foundation.py"] and "si-off-no-write" in m["suites"]["si-foundation"]
    assert set(run.SCRIPTS) < set(scripts)
    import shutil
    shutil.copy(PLANTS / "manifest.yml", tmp_path / "manifest.yml")
    (tmp_path / "manifest.d").mkdir()
    (tmp_path / "x.py").write_text("")
    (tmp_path / "manifest.d" / "a.yml").write_text("suites: {states: {script: x.py, scenarios: [a]}}\n")
    with pytest.raises(SystemExit, match="already defined"):
        run.load_manifest(tmp_path)
    (tmp_path / "manifest.d" / "a.yml").write_text("suites: {mine: {script: ../x.py, scenarios: [a]}}\n")
    with pytest.raises(SystemExit, match="not a .py file"):
        run.load_manifest(tmp_path)


def test_foundation_plants_block():
    p = subprocess.run([sys.executable, str(PLANTS / "run.py"), "--tree", str(ROOT), "--suite", "si-foundation"],
                       capture_output=True, text=True)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "si-foundation PASS  ran 6/6: BLOCKED 5, OK 1" in p.stdout


# ---------------------------------------------------------------- guide


def test_no_guide_entry_is_pending_and_the_new_checks_are_in_the_guide():
    sys.path.insert(0, str(HARNESS / "setup-guide"))
    import inventory
    # Q1 (wave 2) wrote the guide entries for the 4.0.0 settings files (self-improve.yml, the ignores
    # file, flaky-tests.yml, licences.yml) and workflows (self-improve.yml, drills.yml): nothing pending.
    assert inventory.PENDING_GUIDE == {}
    assert inventory.PENDING_WORKFLOWS == {}
    assert {it["id"] for it in inventory.checks() if it["kind"] == "check"} >= NEW_IDS   # switched on: in the guide

