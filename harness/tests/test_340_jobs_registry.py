"""3.4.0 Part B (S1): the scheduled jobs split by scope. The check registry by workflow, the new
checks (EST-01-ESTATE, EST-08, EST-09, GH-ORG, HX-RELEASE, AW-HEARTBEAT-ESTATE), EST-04 and EST-05
moving to the harness repo's Azure estate job, and the product estate.yml refusal."""
from __future__ import annotations

import base64
import json
import textwrap
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from harnesslib import aggregate as A
from harnesslib import checktable, estate as E, orgaccess as O, policy as P, tokens
from harnesslib import versions as V
from harnesslib.releasecheck import Row

HARNESS = Path(__file__).resolve().parents[1]
CHECKS = HARNESS / "config" / "checks.yml"
NOW = datetime(2026, 12, 22, 1, 30, tzinfo=timezone.utc)
AW_FIX = HARNESS / "github" / "advisory-watch" / "tests" / "fixtures"
MANIFEST = HARNESS / "github" / "advisory-watch" / "stack-manifest.yml"

# The contract with S2 (workflows), S3 (watch scope) and Part A (dashboards, missed-run rules):
# b340-notes-S1.md, section 2.
EXPECTED = {
    "repo-nightly": {"EST-01", "EST-02", "EST-06", "EST-07", "GH-BASELINE", "GH-ACCESS", "GH-GATEPROOF",
                       "AW-HEARTBEAT", "HX-VERSIONS",
                       "HX-COVERAGE", "HX-FLAKY", "EST-10",    # 4.0.0 (F0)
                       "HX-SELFIMPROVE"},                     # 4.0.0 (FX1: every night, also when switched off)
    "self-improve": set(),                                        # 4.0.0: its health check runs in the nightly
    "repo-watch": {"repo-watch"},                                  # 4.0.0: was advisory-watch
    "estate-github": {"EST-01-ESTATE", "EST-09", "GH-ORG", "HX-RELEASE", "AW-HEARTBEAT-ESTATE"},
    "estate-azure": {"EST-04", "EST-05", "EST-08"},
    "estate-watch": {"estate-watch"},
}
# Checks that read Azure (need the read-only estate identity).
AZURE_READ = {"EST-04", "EST-05", "EST-08"}
NEW = {"EST-01-ESTATE", "EST-08", "EST-09", "GH-ORG", "HX-RELEASE", "AW-HEARTBEAT-ESTATE"}


@pytest.fixture(scope="module")
def reg():
    return P.load_registry(CHECKS)


# ---------------------------------------------------------------- registry by workflow


def test_scheduled_workflows_hold_exactly_the_agreed_checks(reg):
    got = {wf: {c.id for c in cs} for wf, cs in reg.workflows.items() if wf != "pr-gate"}
    assert got == EXPECTED


def test_every_check_id_belongs_to_exactly_one_workflow(reg):
    ids = [c.id for cs in reg.workflows.values() for c in cs]
    assert len(ids) == len(set(ids))
    for cid in ids:
        assert reg.workflow_of(cid) is not None
    assert reg.workflow_of("EST-04") == "estate-azure" and reg.workflow_of("EST-01") == "repo-nightly"


def test_a_check_in_two_workflows_is_refused(tmp_path):
    f = tmp_path / "checks.yml"
    f.write_text(textwrap.dedent("""
        version: 1
        workflows:
          a: { checks: [ { id: X-1, owner: o } ] }
          b: { checks: [ { id: X-1, owner: o } ] }
    """))
    with pytest.raises(P.PolicyError, match="X-1 is listed in both a and b"):
        P.load_registry(f)


def test_every_workflow_section_says_its_file_scope_and_azure_read(reg):
    assert set(reg.meta) == set(reg.workflows)
    for wf, m in reg.meta.items():
        assert m["file"] == f"{wf}.yml"
        # 4.0.0: a section whose checks are all planned may wait for its workflow file (self-improve, group W1).
        planned_only = all(c.planned for c in reg.workflows[wf])
        assert (HARNESS.parent / ".github" / "workflows" / m["file"]).exists() or m["scope"] == "estate" or planned_only, wf
    scopes = {wf: m["scope"] for wf, m in reg.meta.items()}
    assert scopes == {"pr-gate": "repo", "repo-nightly": "repo", "repo-watch": "repo", "self-improve": "repo",
                      "estate-github": "estate", "estate-azure": "estate", "estate-watch": "estate"}
    # The estate jobs are not reusable: a product repo cannot call them.
    assert all(not m["reusable"] for m in reg.meta.values() if m["scope"] == "estate")
    assert all(m["reusable"] for m in reg.meta.values() if m["scope"] == "repo")


def test_only_the_azure_estate_job_reads_azure(reg):
    assert [wf for wf, m in reg.meta.items() if m["azure_read"]] == ["estate-azure"]
    for wf, cs in reg.workflows.items():
        if not reg.meta[wf]["azure_read"]:
            assert not AZURE_READ & {c.id for c in cs}, f"{wf} runs a check that needs Azure read"


def test_the_repo_nightly_runs_no_check_that_needs_azure_read(reg):
    assert not AZURE_READ & {c.id for c in reg.workflows["repo-nightly"]}


@pytest.mark.parametrize("body,msg", [
    ("file: a.yml\n    scope: repo\n    reusable: true", "missing azure_read"),
    ("file: a.yml\n    scope: tenant\n    reusable: true\n    azure_read: false", "scope must be repo or estate"),
    ("file: a.yml\n    scope: repo\n    reusable: 'yes'\n    azure_read: false", "reusable must be true or false"),
    ("file: b.yml\n    scope: repo\n    reusable: true\n    azure_read: false", "file must be a.yml"),
    ("file: a.yml\n    scope: estate\n    reusable: true\n    azure_read: false", "reusable must be false"),
])
def test_workflow_keys_are_validated(tmp_path, body, msg):
    f = tmp_path / "checks.yml"
    f.write_text(f"version: 1\nworkflows:\n  a:\n    {body}\n    checks: [ {{ id: X-1, owner: o }} ]\n")
    with pytest.raises(P.PolicyError, match=msg):
        P.load_registry(f)


def test_moved_optional_checks_name_the_harness_repo_and_the_estate_reader(reg):
    for cid in ("EST-04", "EST-05"):
        c = reg.find(cid)
        assert c.optional and "harness repo" in c.turn_on and "estate reader" in c.turn_on


def test_new_checks_are_locked_or_always_block_new_and_have_fix_hints(reg):
    assert {"EST-01-ESTATE", "AW-HEARTBEAT-ESTATE", "EST-08", "EST-09", "HX-RELEASE"} <= P.LOCKED
    assert "GH-ORG" in P.NEW_ALWAYS_BLOCKS
    hints = yaml.safe_load((HARNESS / "config" / "fix-hints.yml").read_text())
    for cid in NEW:
        assert cid in hints["checks"], cid
        assert reg.find(cid).title and reg.find(cid).protects and reg.find(cid).owner
    rollout = yaml.safe_load((HARNESS / "config" / "rollout.yml").read_text())
    assert NEW <= set(rollout["gates"])
    P.load_rollout(HARNESS / "config" / "rollout.yml")   # the lock table accepts the shipped modes


def test_check_table_names_every_workflow_and_the_estate_jobs_run_in_the_harness_repo(reg):
    assert set(checktable.WORKFLOW_WHEN) == set(reg.workflows)
    rows = {c["id"]: checktable._when(c) for c in checktable.load()}
    assert rows["EST-08"].startswith("Nightly, harness repo (Azure)")
    assert rows["HX-RELEASE"] == "Nightly, harness repo"   # requires: central is not said twice


def test_estate_jobs_are_in_the_job_image_map_without_scanners():
    # S2's estate workflows reuse the existing job ids: estate, report, watch.
    for job in ("estate", "report", "watch"):
        assert V.JOB_IMAGES[job] == ()


def test_estate_readers_use_the_estate_reader_token_first():
    env = {"ESTATE_GITHUB_TOKEN": " t1 \n", "ESTATE_DEPLOYMENTS_TOKEN": "t3", "ESTATE_READER_TOKEN": "t0",
           "BASELINE_TOKEN": "t2", "GH_API_TOKEN": "j"}
    assert tokens.pick(env, "EST-09") == ("ESTATE_GITHUB_TOKEN", "t1")
    assert tokens.pick(env, "GH-ORG") == ("ESTATE_GITHUB_TOKEN", "t1")
    assert tokens.pick(env, "EST-05") == ("ESTATE_DEPLOYMENTS_TOKEN", "t3")
    # never a product repo's reader token: each estate token is narrow, else the job token
    for cid in ("EST-05", "EST-09", "GH-ORG"):
        assert tokens.pick({"GH_API_TOKEN": "j", "ESTATE_READER_TOKEN": "t0", "BASELINE_TOKEN": "t2"}, cid) == (tokens.JOB_TOKEN, "j")


def test_aggregate_expects_the_estate_checks_only_in_their_workflow(reg):
    tiers = {"central": True, "code_security": False, "secret_protection": False}
    assert {c.id for c in reg.expected("estate-azure", "schedule", tiers)} == EXPECTED["estate-azure"]
    assert {c.id for c in reg.expected("estate-github", "schedule", tiers)} == EXPECTED["estate-github"]
    assert "EST-04" not in {c.id for c in reg.expected("repo-nightly", "schedule", tiers)}


# ---------------------------------------------------------------- EST-01 by scope


def _kev():
    data = json.loads((AW_FIX / "cisa_kev.json").read_text())
    data["vulnerabilities"] += [{"cveID": f"CVE-2000-{i:05d}", "vendorProject": "Nobody", "product": "Nothing",
                                 "vulnerabilityName": "x", "dateAdded": "2020-01-01", "shortDescription": "",
                                 "requiredAction": "", "dueDate": ""} for i in range(1100)]
    data["count"] = len(data["vulnerabilities"])
    data["dateReleased"] = "2026-12-20T17:00:00.0000Z"
    return data


def _state(seen=()):
    return {"schema_version": 3, "feeds": {"cisa_kev": {"seen": {k: "x" for k in seen}}}}


def _comp_ids(detail: str) -> set[str]:
    return {part.strip().split(" ")[-1] for part in detail.split("(+")[0].split(";") if part.strip()}


def test_repo_sweep_ignores_estate_components_and_the_estate_sweep_ignores_repo_ones():
    from advisory_watch.manifest import load_manifest
    scopes = {c.id: c.scope for c in load_manifest(MANIFEST)}
    kev = _kev()
    repo = E.kev_sweep(kev, MANIFEST, _state(), NOW, {}, scope="repo")
    est = E.kev_sweep(kev, MANIFEST, _state(), NOW, {}, scope="estate")
    assert repo.status == "FAIL" and est.status == "FAIL", (repo.detail, est.detail)
    assert {scopes[c] for c in _comp_ids(repo.detail)} == {"repo"}
    assert {scopes[c] for c in _comp_ids(est.detail)} == {"estate"}
    assert "fortigate-vpn" in _comp_ids(est.detail)


def test_an_alert_recorded_by_the_estate_watch_counts_under_either_prefix():
    kev = _kev()
    first = E.kev_sweep(kev, MANIFEST, _state(), NOW, {}, scope="estate")
    keys = []
    for part in first.detail.split(";"):
        adv, cid = part.strip().split(" ")[-2:]
        keys.append(f"estate-watch:cisa_kev:{adv}:{cid}")
    if first.total > first.new_findings + first.passed:   # truncated list: not expected with the fixture
        pytest.skip("detail truncated")
    o = E.kev_sweep(kev, MANIFEST, _state(keys), NOW, {}, scope="estate")
    assert o.status == "PASS" and "estate advisory watch" in o.detail, o.detail


def test_a_manifest_without_components_of_the_scope_is_error_never_pass(tmp_path):
    m = tmp_path / "stack-manifest.yml"
    text = MANIFEST.read_text()
    m.write_text(text.replace("scope: estate", "scope: repo"))
    o = E.kev_sweep(_kev(), m, _state(), NOW, {}, scope="estate")
    assert (o.status, o.reason) == ("ERROR", "no_components_in_scope") and "harness repo" in o.detail


def test_estate_sweep_without_an_estate_canary_is_error(tmp_path):
    m = tmp_path / "stack-manifest.yml"
    m.write_text(MANIFEST.read_text().replace("kev_canary: [CVE-2018-13379]", ""))
    o = E.kev_sweep(_kev(), m, _state(), NOW, {}, scope="estate")
    assert (o.status, o.reason) == ("ERROR", "kev_canary_missing") and "scope: estate" in o.detail


def test_the_check_id_picks_the_scope():
    assert E.KEV_SCOPES == {"EST-01": "repo", "EST-01-ESTATE": "estate"}


# ---------------------------------------------------------------- AW-HEARTBEAT-ESTATE


def _runs(hours, wf_seen):
    ts = (NOW - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def get(p):
        if p == "/repos/o/h":
            return 200, {"default_branch": "main"}
        wf_seen.append(p)
        return 200, {"workflow_runs": [{"updated_at": ts, "created_at": ts, "head_branch": "main", "event": "schedule"}]}
    return get


def test_estate_heartbeat_reads_the_estate_watch_and_has_no_daily_allowance(monkeypatch):
    monkeypatch.setenv("HARNESS_CENTRAL", "1")
    seen: list = []
    assert E.watch_heartbeat(_runs(9, seen), "o/h", NOW, {}, estate=True).status == "PASS"
    assert "/actions/workflows/estate-watch.yml/" in seen[0]
    o = E.watch_heartbeat(_runs(12, []), "o/h", NOW, {}, estate=True)
    assert o.reason == "watch_missed_runs"
    # the repo watch in the harness repo keeps its once-a-day allowance
    assert E.watch_heartbeat(_runs(12, []), "o/h", NOW, {}).status == "PASS"


# ---------------------------------------------------------------- EST-08 log exports

SUB = "00000000-0000-0000-0000-000000000000"   # the zero GUID: no real subscription in the repo
WS = f"/subscriptions/{SUB}/resourceGroups/rg-harness/providers/Microsoft.OperationalInsights/workspaces/log-h"
OTHER_WS = WS.replace("log-h", "log-other")
CFG = {"workspace": WS, "entra_max_silent_days": 7, "activity_max_silent_days": 3}


def _setting(name, ws, cats):
    return {"name": name, "properties": {"workspaceId": ws, "logs": [{"category": c, "enabled": True} for c in cats]}}


class FakeAz:
    def __init__(self, sub=None, entra=None, rows=None, fail=()):
        self.sub = [_setting("harness-activity", WS, ["Administrative", "Security", "Policy"])] if sub is None else sub
        self.entra = [_setting("harness-entra", WS, ["AuditLogs", "SignInLogs"])] if entra is None else entra
        self.rows = {"AzureActivity": 40, "AuditLogs": 3} if rows is None else rows
        self.fail = set(fail)
        self.calls: list = []

    def __call__(self, args):
        self.calls.append(args)
        if args[0] == "rest":
            url = args[args.index("--url") + 1]
            kind = "entra" if "aadiam" in url else "sub"
            if kind in self.fail:
                raise RuntimeError("az rest failed: (AuthorizationFailed) 403 Forbidden")
            return {"value": self.entra if kind == "entra" else self.sub}
        if args[0] == "resource":
            if "workspace" in self.fail:
                raise RuntimeError("ResourceNotFound")
            return {"properties": {"customerId": "11111111-2222-3333-4444-555555555555"}}
        if args[:3] == ["monitor", "log-analytics", "query"]:
            q = args[args.index("--analytics-query") + 1]
            table = q.split("(")[1].split(" ")[0]
            if table in self.fail:
                raise RuntimeError("query failed")
            return [{"rows": str(self.rows.get(table, 0)), "TableName": "PrimaryResult"}]
        raise AssertionError(args)


def test_est08_passes_when_both_exports_exist_and_rows_arrive():
    az = FakeAz()
    o = E.log_exports(CFG, az, SUB, True)
    assert o.status == "PASS", o.detail
    assert (o.passed, o.total) == (4, 4)
    q = [a for a in az.calls if a[0] == "monitor"]
    assert any("ago(7d)" in a[a.index("--analytics-query") + 1] and "AuditLogs" in a[a.index("--analytics-query") + 1] for a in q)
    assert any("ago(3d)" in a[a.index("--analytics-query") + 1] and "AzureActivity" in a[a.index("--analytics-query") + 1] for a in q)
    # the workspace is queried by its customer id, and the window is a day longer than the limit
    assert all(a[a.index("--workspace") + 1] == "11111111-2222-3333-4444-555555555555" for a in q)
    assert any(a[a.index("--timespan") + 1] == "P8D" for a in q)


def test_est08_setting_missing_is_fail():
    o = E.log_exports(CFG, FakeAz(entra=[]), SUB, True)
    assert (o.status, o.reason) == ("FAIL", "export_missing") and "Entra" in o.detail


def test_est08_wrong_workspace_is_fail():
    o = E.log_exports(CFG, FakeAz(sub=[_setting("x", OTHER_WS, ["Administrative", "Security"])]), SUB, True)
    assert (o.status, o.reason) == ("FAIL", "export_wrong_workspace") and "log-other" in o.detail


def test_est08_category_switched_off_is_fail():
    o = E.log_exports(CFG, FakeAz(entra=[_setting("e", WS, ["SignInLogs"])]), SUB, True)
    assert (o.status, o.reason) == ("FAIL", "export_category_off") and "AuditLogs" in o.detail


def test_est08_all_logs_category_group_counts():
    s = {"name": "e", "properties": {"workspaceId": WS.upper(), "logs": [{"categoryGroup": "allLogs", "enabled": True}]}}
    assert E.log_exports(CFG, FakeAz(entra=[s], sub=[s]), SUB, True).status == "PASS"


def test_est08_silent_too_long_is_fail_not_a_48_hour_alert():
    o = E.log_exports(CFG, FakeAz(rows={"AzureActivity": 10, "AuditLogs": 0}), SUB, True)
    assert (o.status, o.reason) == ("FAIL", "logs_silent") and "7 days" in o.detail


def test_est08_quiet_tenant_with_a_row_this_week_passes():
    # The W-4b false alarm: no AuditLogs row for 2 days, but some in 7 days, is fine.
    assert E.log_exports(CFG, FakeAz(rows={"AzureActivity": 1, "AuditLogs": 1}), SUB, True).status == "PASS"


@pytest.mark.parametrize("fail", ["sub", "workspace", "AuditLogs"])
def test_est08_unreadable_is_error_never_pass(fail):
    o = E.log_exports(CFG, FakeAz(fail=[fail]), SUB, True)
    assert o.status == "ERROR" and o.reason == "azure_unreadable", o.detail


def test_est08_entra_refused_is_not_configured_with_the_role_hint_never_fail_or_pass(reg):
    # Group V (21 Dec 2026): the role sits at /providers/Microsoft.aadiam, granted once by a Global Administrator.
    o = E.log_exports(CFG, FakeAz(fail=["entra"]), SUB, True)
    assert (o.status, o.reason) == ("NOT_RUN", "entra_settings_not_readable")
    assert "/providers/Microsoft.aadiam" in o.detail and "Global Administrator" in o.detail
    from harnesslib.result import NOT_CONFIGURED_REASONS
    assert o.reason in NOT_CONFIGURED_REASONS and reg.find("EST-08").optional


def test_est08_activity_export_needs_only_administrative():
    assert E.log_exports(CFG, FakeAz(sub=[_setting("a", WS, ["Administrative"])]), SUB, True).status == "PASS"
    o = E.log_exports(CFG, FakeAz(sub=[_setting("a", WS, ["Security"])]), SUB, True)
    assert (o.status, o.reason) == ("FAIL", "export_category_off") and "Administrative" in o.detail


def test_est08_a_problem_found_still_fails_when_another_part_was_unreadable():
    o = E.log_exports(CFG, FakeAz(sub=[], fail=["entra"]), SUB, True)
    assert (o.status, o.reason) == ("FAIL", "export_missing") and "Microsoft.aadiam" in o.detail
    o = E.log_exports(CFG, FakeAz(sub=[], fail=["workspace"]), SUB, True)
    assert (o.status, o.reason) == ("FAIL", "export_missing") and "also not read" in o.detail


@pytest.mark.parametrize("cfg,creds,sub", [({}, True, SUB), ({"workspace": "log-h"}, True, SUB), (CFG, False, SUB), (CFG, True, "")])
def test_est08_not_set_or_no_login_is_error_not_a_quiet_not_configured(cfg, creds, sub):
    o = E.log_exports(cfg, FakeAz(), sub, creds)
    assert o.status == "ERROR" and o.reason in ("log_exports_not_set", "credentials_missing")


def test_est08_entra_half_can_be_switched_off():
    az = FakeAz(entra=[])
    o = E.log_exports({**CFG, "entra_export": False}, az, SUB, True)
    assert o.status == "PASS" and (o.passed, o.total) == (2, 2) and "Entra half is off" in o.detail
    assert not any("aadiam" in " ".join(a) for a in az.calls)


# ---------------------------------------------------------------- EST-09 manifest coverage

OWN = """
components:
  - { id: dotnet-runtime }
  - { id: entra-id, scope: estate }
  - { id: azure-sql, scope: repo }
"""


def _contents(text):
    return 200, {"encoding": "base64", "content": base64.b64encode(text.encode()).decode()}


def test_est09_passes_when_every_estate_component_is_watched():
    gh = lambda p: _contents("components:\n  - { id: dotnet-runtime }\n  - { id: Entra-ID, scope: estate }\n")  # noqa: E731
    o = E.manifest_coverage(OWN, ["o/app"], gh)
    assert o.status == "PASS" and (o.passed, o.total) == (2, 2)   # one manifest read, one estate component


def test_est09_an_estate_component_no_watch_covers_is_fail():
    gh = lambda p: _contents("components:\n  - { id: fortigate-vpn, scope: estate }\n  - { id: azure-sql, scope: estate }\n")  # noqa: E731
    o = E.manifest_coverage(OWN, ["o/app"], gh)
    assert (o.status, o.reason) == ("FAIL", "estate_component_unwatched") and o.new_findings == 2
    assert "fortigate-vpn" in o.detail and "missing there" in o.detail and "scope: repo there" in o.detail


def test_est09_reads_each_listed_repo_manifest():
    seen = []

    def gh(p):
        seen.append(p)
        return _contents("components: []\n")
    E.manifest_coverage(OWN, ["o/a", "o/b"], gh)
    assert seen == ["/repos/o/a/contents/.harness/stack-manifest.yml", "/repos/o/b/contents/.harness/stack-manifest.yml"]


@pytest.mark.parametrize("resp", [(404, None), (403, {"message": "x"}), (200, {"encoding": "base64", "content": base64.b64encode(b"x: [").decode()})])
def test_est09_unreadable_is_error(resp):
    o = E.manifest_coverage(OWN, ["o/app"], lambda p: resp)
    assert (o.status, o.reason) == ("ERROR", "manifest_unreadable")


def test_est09_no_repos_listed_is_error():
    assert E.manifest_coverage(OWN, [], None).reason == "repos_not_listed"


def test_estate_repos_must_be_owner_name():
    assert E.estate_repos({"repos": ["o/a", "nope"]}) == (["o/a"], ["estate.yml repos: nope is not owner/name"])
    assert E.estate_repos({}) == ([], [])


# ---------------------------------------------------------------- HX-RELEASE


def test_hx_release_checks_tags_from_the_floor_and_fails_a_bad_one():
    checked = []

    def verify(tag):
        checked.append(tag)
        if tag == "v3.4.1":
            return [Row("reviewed", "FAIL", "no approved review")]
        return [Row("lineage", "PASS", ""), Row("attested", "NOT_CONFIGURED", "private repo")]
    o = E.release_tags(["v3.3.1", "v3.4.0", "v3.4.1", "latest"], verify, {})
    assert checked == ["v3.4.0", "v3.4.1"]
    assert (o.status, o.reason) == ("FAIL", "release_not_genuine") and "v3.4.1" in o.detail and "1 tag(s) before" in o.detail


def test_hx_release_unverifiable_is_error_and_no_tag_yet_passes():
    o = E.release_tags(["v3.4.0"], lambda t: [Row("tag", "ERROR", "no tag in the clone")], {})
    assert (o.status, o.reason) == ("ERROR", "release_unverifiable")
    assert E.release_tags([], None, {}).total == 1   # a PASS is never 0 of 0 (aggregate refuses it)
    o = E.release_tags(["v3.4.0"], lambda t: [Row("built", "NOT_CONFIGURED", "x")], {})
    assert o.status == "ERROR"

    def boom(t):
        raise RuntimeError("gh missing")
    assert E.release_tags(["v3.4.0"], boom, {}).status == "ERROR"
    assert E.release_tags(["v3.3.1"], boom, {}).status == "PASS"
    assert E.release_tags(["v3.3.1"], lambda t: [Row("lineage", "PASS", "")], {"min_version": "3.3.0"}).status == "PASS"
    assert E.release_tags([], boom, {"min_version": "x"}).reason == "configuration_error"


# ---------------------------------------------------------------- estate.yml by scope


def test_product_estate_yml_with_a_disabled_moved_section_loads():
    tpl = yaml.safe_load((HARNESS / "config" / "estate.yml").read_text())
    for s in E.MOVED_TO_HARNESS_REPO:
        tpl.setdefault(s, {})["enabled"] = False
    assert E.product_settings_problems(tpl) == []


@pytest.mark.parametrize("section,check", list(E.MOVED_TO_HARNESS_REPO.items()))
def test_product_estate_yml_with_an_enabled_moved_section_is_refused_with_the_new_place(section, check):
    msg = E.product_settings_problems({section: {"enabled": True}})
    assert len(msg) == 1 and check in msg[0] and "harness repo's .harness/estate.yml" in msg[0]


def test_aggregate_raises_hx_policy_for_it_in_a_product_repo_only(tmp_path, monkeypatch):
    (tmp_path / "estate.yml").write_text("version: 1\nfortigate_diff: { enabled: true }\n")
    (tmp_path / "stack-manifest.yml").write_text(MANIFEST.read_text())
    f = lambda n: (tmp_path / n) if (tmp_path / n).exists() else (HARNESS / "config" / n)  # noqa: E731
    monkeypatch.setenv("HARNESS_CENTRAL", "0")
    out = A.settings_problems(tmp_path, f, NOW.date())
    assert any("EST-04 no longer runs in a product repo" in x for x in out), out
    monkeypatch.setenv("HARNESS_CENTRAL", "1")
    out = A.settings_problems(tmp_path, f, NOW.date())
    assert not any("EST-04" in x for x in out), out


def test_aggregate_checks_the_harness_repo_repos_list(tmp_path, monkeypatch):
    (tmp_path / "estate.yml").write_text("version: 1\nrepos: [o/a, not-a-repo]\n")
    f = lambda n: (tmp_path / n) if (tmp_path / n).exists() else (HARNESS / "config" / n)  # noqa: E731
    monkeypatch.setenv("HARNESS_CENTRAL", "1")
    assert any("not-a-repo is not owner/name" in x for x in A.settings_problems(tmp_path, f, NOW.date()))


# ---------------------------------------------------------------- GH-ORG


def _org_pager(owners=("boss",), members=("dev",), apps=("dependabot",), tf=True, base="read", hide=(), deny=()):
    def pager(path):
        for d in deny:
            if d in path:
                return 403, {"message": "Resource not accessible"}, None
        if path == "/orgs/acme":
            meta = {"login": "acme"}
            if "two_factor" not in hide:
                meta["two_factor_requirement_enabled"] = tf
            if "base" not in hide:
                meta["default_repository_permission"] = base
            return 200, meta, None
        if "role=admin" in path:
            return 200, [{"login": o} for o in owners], None
        if "/members" in path:
            return 200, [{"login": o} for o in (*owners, *members)], None
        if "/installations" in path:
            return 200, {"installations": [{"app_slug": a} for a in apps]}, None
        raise AssertionError(path)
    return pager


ORG_REPO = (200, {"owner": {"login": "acme", "type": "Organization"}})


def test_gh_org_on_a_personal_account_is_not_configured():
    o, st, _ = O.run(None, (200, {"owner": {"login": "someone", "type": "User"}}), None, {}, NOW)
    assert (o.status, o.reason) == ("NOT_RUN", "not_configured") and st is None


def test_gh_org_first_run_records_a_baseline_then_a_new_owner_or_app_fails():
    o, st, rep = O.run(_org_pager(), ORG_REPO, None, {}, NOW)
    assert (o.status, o.reason) == ("BASELINE", "baseline_recorded") and st["owners"] == ["boss"]
    assert "baseline_recorded_at" in o.detail
    o2, st2, rep2 = O.run(_org_pager(owners=("boss", "mallory"), apps=("dependabot", "evil")), ORG_REPO, st, {}, NOW)
    assert (o2.status, o2.reason) == ("FAIL", "org_access_drift") and o2.new_findings == 2
    assert "mallory" in o2.detail and "evil" in o2.detail
    # the baseline does not move: it keeps failing until accepted
    assert st2["owners"] == ["boss"]
    o3, _, _ = O.run(_org_pager(owners=("boss", "mallory"), apps=("dependabot", "evil")), ORG_REPO, st2,
                     {"accepted_owners": ["Mallory"], "accepted_apps": ["evil"]}, NOW)
    assert o3.status == "PASS", o3.detail


def test_gh_org_new_member_is_backlog_only():
    _, st, _ = O.run(_org_pager(), ORG_REPO, None, {}, NOW)
    o, _, _ = O.run(_org_pager(members=("dev", "newbie")), ORG_REPO, st, {}, NOW)
    assert (o.status, o.reason) == ("FAIL", "org_access_drift_warn") and o.new_findings == 0 and o.backlog_findings == 1


@pytest.mark.parametrize("kw,needle", [({"tf": False}, "two-factor"), ({"base": "write"}, "base permission")])
def test_gh_org_weak_settings_fail(kw, needle):
    _, st, _ = O.run(_org_pager(), ORG_REPO, None, {}, NOW)
    o, _, _ = O.run(_org_pager(**kw), ORG_REPO, st, {}, NOW)
    assert (o.status, o.reason) == ("FAIL", "org_settings_weak") and needle in o.detail and o.new_findings == 1


def test_gh_org_lost_state_after_a_reviewed_baseline_reports_unaccepted_owners_and_apps():
    o, st, _ = O.run(_org_pager(), ORG_REPO, None, {"baseline_recorded_at": "2026-12-20", "accepted_owners": ["boss"]}, NOW)
    assert (o.status, o.reason) == ("FAIL", "state_lost") and "dependabot" in o.detail and "boss" not in o.detail
    assert st is not None


@pytest.mark.parametrize("kw", [{"deny": ["/installations"]}, {"deny": ["/orgs/acme"]}, {"hide": ["two_factor"]}])
def test_gh_org_unreadable_is_error(kw):
    o, st, _ = O.run(_org_pager(**kw), ORG_REPO, None, {}, NOW)
    assert (o.status, o.reason) == ("ERROR", "token_cannot_read") and st is None


def test_gh_org_bad_accepted_list_is_a_configuration_error():
    o, _, _ = O.run(_org_pager(), ORG_REPO, None, {"accepted_owners": ["not a login!"]}, NOW)
    assert (o.status, o.reason) == ("ERROR", "configuration_error")


# ---------------------------------------------------------------- hand-overs S2 and S3 asked for


def test_the_estate_watch_is_a_watch_for_notify_and_may_record_a_first_run_baseline():
    from harnesslib import notify, result
    assert notify.WATCH_WORKFLOWS == {"repo-watch", "estate-watch"}
    assert result.BASELINE_ALLOWED["estate-watch"] == ("baseline_absorbed",)
    assert result.BASELINE_ALLOWED["GH-ORG"] == ("baseline_recorded",)


@pytest.mark.parametrize("cid", ["estate-watch", "repo-watch"])
def test_a_watch_with_no_component_in_its_scope_may_report_not_configured(reg, cid):
    # S3: no component in scope -> NOT_RUN not_configured (a repo whose manifest lists only estate
    # components; a harness repo with no estate component, where EST-01-ESTATE also reports it).
    c = reg.find(cid)
    assert c.optional and c.turn_on


@pytest.mark.parametrize("check,scope,code", [("EST-01", "estate", 3), ("EST-01-ESTATE", "repo", 3), ("EST-02", "repo", 3)])
def test_cli_scope_must_match_the_check_id(check, scope, code, capsys):
    from harnesslib import __main__ as M
    assert M.main(["estate", check, "--scope", scope]) == code
    assert "the scope comes from the check id" in capsys.readouterr().err


def test_est_azure_result_missing_has_a_fix_hint_for_each_azure_check():
    hints = yaml.safe_load((HARNESS / "config" / "fix-hints.yml").read_text())["reasons"]
    for cid in AZURE_READ:
        assert f"{cid}:estate_azure_result_missing" in hints


# ---------------------------------------------------------------- CLI dispatch of the new checks


@pytest.mark.parametrize("check,cfg,reason", [
    ("EST-08", "log_exports: { workspace: '' }\n", "log_exports_not_set"),
    ("EST-08", f"log_exports: {{ workspace: '{WS}' }}\n", "credentials_missing"),
    ("EST-09", "repos: []\n", "repos_not_listed"),
    ("EST-05", "repos: [o/a]\ndeployed_runtime: { enabled: false }\n", "not_configured"),
    ("EST-05", "repos: [bad]\n", "configuration_error"),
])
def test_cli_dispatches_each_new_estate_check_to_its_result_file(tmp_path, monkeypatch, check, cfg, reason):
    from harnesslib import __main__ as M
    (tmp_path / "estate.yml").write_text("version: 1\n" + cfg)
    monkeypatch.setattr(M, "RESULTS", tmp_path / "results")
    monkeypatch.setattr(M, "S", lambda name: tmp_path / name if (tmp_path / name).exists() else HARNESS / "config" / name)
    for k in ("AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_SUBSCRIPTION_ID", "ESTATE_GITHUB_TOKEN", "ESTATE_DEPLOYMENTS_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    M.main(["estate", check])
    text = (tmp_path / "results" / f"{check}.result").read_text()
    assert f"CHECK_ID={check}" in text and f"REASON={reason}" in text, text
