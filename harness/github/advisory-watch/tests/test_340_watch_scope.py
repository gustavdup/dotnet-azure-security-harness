"""3.4.0 Part B (S3): the advisory watch runs with --scope repo in every repo (only its own code
components) and with --scope estate once, in the harness repo (estate-watch.yml, check id
estate-watch). An estate advisory is alerted once, never once per repo; items a watch no longer
owns are sent once as Resolved and dropped, KEV items included. D11: a FortiGate with no FortiOS
version matches every FortiOS advisory."""
import json
from copy import deepcopy
from datetime import timedelta
from pathlib import Path

import pytest
import yaml

from advisory_watch import cli
from advisory_watch.feeds import REGISTRY
from advisory_watch.feeds.base import FetchContext
from advisory_watch.manifest import ConfigError, load_manifest
from advisory_watch.matching import match_all
from advisory_watch.runner import EXIT_OK, RunOptions, run
from advisory_watch.tracking import TRACKED_SCHEMA, open_item_rows

from .conftest import NOW, ROOT, FakeHttp
from .test_runner import Collect

REPO = ROOT.parents[2]
ESTATE = {"app-service", "azure-sql", "key-vault", "entra-id", "github-actions", "azure-functions", "fortigate-vpn"}
KEV_FORTI = "CVE-2025-68686"   # a KEV FortiOS entry in the recorded cisa_kev.json


def _kev(tmp_path, components, rules, scope, check_id="repo-watch", now=NOW):
    sink = Collect()
    code, summary = run(components, rules, tmp_path / "state.json", [sink], FakeHttp(),
                        RunOptions(feeds={"cisa_kev": {"enabled": True}}, scope=scope, check_id=check_id,
                                   open_items_file=tmp_path / "items.json"), now=now)
    return code, summary, sink


def _keys(sink):
    return {(a["advisory_id"], a["component_id"]) for a in sink.alerts()}


# --------------------------------------------------------------------------- one alert per advisory


def test_repo_scope_never_alerts_an_estate_component_kev_included(tmp_path, components, rules):
    code, summary, sink = _kev(tmp_path, components, rules, "repo")
    assert code == EXIT_OK
    assert not {c for _, c in _keys(sink)} & ESTATE
    assert (KEV_FORTI, "fortigate-vpn") not in _keys(sink)
    assert summary["scope"] == "repo" and set(summary["out_of_scope"]) == ESTATE


def test_estate_scope_alerts_only_estate_components_under_its_own_check_id(tmp_path, components, rules):
    _, summary, sink = _kev(tmp_path, components, rules, "estate", check_id="estate-watch")
    assert (KEV_FORTI, "fortigate-vpn") in _keys(sink)
    assert {c for _, c in _keys(sink)} <= ESTATE
    assert all(a["check_id"] == "estate-watch" and a["dedup_key"].startswith("estate-watch:") for a in sink.alerts())
    assert set(summary["out_of_scope"]) == {"dotnet-runtime", "abp-framework"}


def test_repo_and_estate_watches_split_the_alerts_with_nothing_lost_or_doubled(tmp_path, components, rules):
    _, _, every = _kev(tmp_path / "all", components, rules, "all")
    _, _, repo = _kev(tmp_path / "repo", components, rules, "repo")
    _, _, estate = _kev(tmp_path / "estate", components, rules, "estate", check_id="estate-watch")
    assert _keys(repo) & _keys(estate) == set()
    assert _keys(repo) | _keys(estate) == _keys(every)


def test_the_skipped_components_are_named_in_the_job_summary(tmp_path, components, rules, monkeypatch):
    summary_file = tmp_path / "step-summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))
    _kev(tmp_path, components, rules, "repo")
    text = summary_file.read_text()
    assert text.count("\n") == 1 and "--scope repo" in text and "estate-watch.yml" in text and "fortigate-vpn" in text


# --------------------------------------------------------------------------- items move once


def _tracked(tmp_path, check, *items):
    doc = {"schema": TRACKED_SCHEMA, "items": {}}
    for adv, comp, kev in items:
        doc["items"][f"{check}:fake:{adv}:{comp}"] = {
            "check_id": check, "feed": "fake", "advisory_id": adv, "component_id": comp, "severity": "critical",
            "title": adv, "kev": kev, "url": None, "rule": "critical-internet-facing",
            "first_seen": "2026-12-10T12:00:00Z", "due": "2026-12-11T12:00:00Z"}
    (tmp_path / "tracked.json").write_text(json.dumps(doc))


def _items(tmp_path):
    return json.loads((tmp_path / "items.json").read_text())["items"]


def test_a_repo_watch_resolves_its_estate_items_once_kev_included(tmp_path, components, rules):
    _tracked(tmp_path, "repo-watch", (KEV_FORTI, "fortigate-vpn", True), ("CVE-2026-7", "entra-id", False),
             ("CVE-2026-8", "dotnet-runtime", True))
    _, summary, _ = _kev(tmp_path, components, rules, "repo")
    got = {i["advisory_id"]: (i["state"], i["due"]) for i in _items(tmp_path)}
    assert got[KEV_FORTI] == ("Resolved", "2026-12-11T12:00:00Z")
    assert got["CVE-2026-7"] == ("Resolved", "2026-12-11T12:00:00Z")
    assert got["CVE-2026-8"][0] == "Open"   # a repo component's KEV item stays
    assert "estate-watch.yml" in next(i["summary"] for i in _items(tmp_path) if i["advisory_id"] == KEV_FORTI)
    assert len(summary["retired_items"]) == 2
    _kev(tmp_path, components, rules, "repo", now=NOW + timedelta(hours=4))
    assert {i["advisory_id"] for i in _items(tmp_path)} >= {"CVE-2026-8"}
    assert not {KEV_FORTI, "CVE-2026-7"} & {i["advisory_id"] for i in _items(tmp_path)}


def test_an_estate_watch_resolves_a_repo_component_item_once(tmp_path, components, rules):
    _tracked(tmp_path, "estate-watch", ("CVE-2026-8", "dotnet-runtime", True), ("CVE-2026-9", "fortigate-vpn", False))
    _kev(tmp_path, components, rules, "estate", check_id="estate-watch")
    got = {i["advisory_id"]: i for i in _items(tmp_path)}
    assert got["CVE-2026-8"]["state"] == "Resolved" and "--scope repo" in got["CVE-2026-8"]["summary"]
    assert got["CVE-2026-9"]["state"] == "Open"
    _kev(tmp_path, components, rules, "estate", check_id="estate-watch", now=NOW + timedelta(hours=4))
    assert "CVE-2026-8" not in {i["advisory_id"] for i in _items(tmp_path)}


def test_no_component_in_scope_is_not_configured_and_still_retires(tmp_path, components, rules):
    repo_only = [c for c in components if c.scope == "repo"]
    _tracked(tmp_path, "estate-watch", ("CVE-2026-8", "dotnet-runtime", False))
    http = FakeHttp()
    sink = Collect()
    code, summary = run(repo_only, rules, tmp_path / "state.json", [sink], http,
                        RunOptions(feeds={"cisa_kev": {"enabled": True}}, scope="estate", check_id="estate-watch", baseline_if_missing=True,
                                   open_items_file=tmp_path / "items.json", result_file=tmp_path / "r.result"), now=NOW)
    assert code == EXIT_OK and http.calls == [] and sink.alerts() == [] and summary["overall"] == "NOT_CONFIGURED"
    result = (tmp_path / "r.result").read_text()
    assert "CHECK_ID=estate-watch" in result and "STATUS=NOT_RUN" in result and "REASON=not_configured" in result
    assert "no scope: estate component" in result
    assert [(i["advisory_id"], i["state"]) for i in _items(tmp_path)] == [("CVE-2026-8", "Resolved")]
    assert not json.loads((tmp_path / "tracked.json").read_text())["items"]


def test_open_item_rows_take_estate_watch_items_and_refuse_a_mixed_key():
    item = {"state": "Open", "due": "2026-12-11T12:00:00Z", "check_id": "estate-watch",
            "dedup_key": "estate-watch:cisa_kev:CVE-1:fortigate-vpn"}
    assert open_item_rows({"schema": 1, "items": [item]})[0]["check_id"] == "estate-watch"
    with pytest.raises(ValueError, match="estate-watch"):
        open_item_rows({"schema": 1, "items": [{**item, "dedup_key": "repo-watch:cisa_kev:CVE-1:fortigate-vpn"}]})
    with pytest.raises(ValueError):
        open_item_rows({"schema": 1, "items": [{**item, "check_id": "other", "dedup_key": "other:x"}]})


# --------------------------------------------------------------------------- CLI


def _cli_files(tmp_path, cfg_extra=None, manifest=None):
    cfg = yaml.safe_load((ROOT / "config.yml").read_text())
    cfg.update(cfg_extra or {})
    cfg["manifest"] = str(manifest or ROOT / "stack-manifest.yml")
    cfg["alert_routes"] = str(REPO / "harness" / "config" / "alert-routes.yml")
    (tmp_path / "config.yml").write_text(yaml.safe_dump(cfg))
    return tmp_path / "config.yml"


@pytest.mark.parametrize("argv,want", [([], "repo-watch"), (["--scope", "repo"], "repo-watch"),
                                       (["--scope", "estate"], "estate-watch"),
                                       (["--scope", "estate", "--check-id", "x-watch"], "x-watch")])
def test_cli_check_id_follows_the_scope(argv, want):
    args = cli.parse_args(argv)
    assert cli.check_id_for(args, {"check_id": "repo-watch"}) == want


def test_cli_default_scope_is_all_and_bad_scope_is_refused():
    assert cli.parse_args([]).scope == "all"
    with pytest.raises(SystemExit):
        cli.parse_args(["--scope", "everything"])


def test_cli_estate_run_writes_the_estate_watch_result(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "Http", lambda **kw: FakeHttp())
    cfg = _cli_files(tmp_path)
    code = cli.main(["--config", str(cfg), "--scope", "estate", "--feed", "cisa_kev", "--sink", "stdout",
                     "--state-dir", str(tmp_path / "s"), "--result-file", str(tmp_path / "r.result"),
                     "--summary-json", str(tmp_path / "sum.json")])
    assert code == EXIT_OK
    assert "CHECK_ID=estate-watch" in (tmp_path / "r.result").read_text()
    assert json.loads((tmp_path / "sum.json").read_text())["scope"] == "estate"


def test_cli_config_error_under_estate_scope_names_the_estate_check(tmp_path):
    cfg = _cli_files(tmp_path, {"estate_owner_repo": ""})
    code = cli.main(["--config", str(cfg), "--scope", "estate", "--result-file", str(tmp_path / "r.result")])
    text = (tmp_path / "r.result").read_text()
    assert code == 3 and "CHECK_ID=estate-watch" in text and "REASON=configuration_error" in text
    assert "--scope" in text


def test_shipped_config_has_no_estate_owner_repo():
    assert "estate_owner_repo" not in yaml.safe_load((ROOT / "config.yml").read_text())


# --------------------------------------------------------------------------- D11 FortiGate version


def _forti_manifest(tmp_path, version_line):
    doc = yaml.safe_load((ROOT / "stack-manifest.yml").read_text())
    fg = next(c for c in doc["components"] if c["id"] == "fortigate-vpn")
    fg.pop("version")
    if version_line is not None:
        fg["version"] = version_line
    doc["components"] = [fg]
    (tmp_path / "m.yml").write_text(yaml.safe_dump(doc))
    return load_manifest(tmp_path / "m.yml")


@pytest.mark.parametrize("version", [None, "unknown", ""])
def test_a_fortigate_without_a_version_matches_every_fortios_advisory(tmp_path, version, rules):
    comps = _forti_manifest(tmp_path, version)
    assert comps[0].version in ("unknown", "")
    res = REGISTRY["fortinet_psirt"]().fetch(FetchContext(http=FakeHttp(), components=comps, cache={}, options={}, now=NOW))
    got = [m for m in match_all(res.advisories, comps, rules.unknown_version_confidence) if m.advisory.advisory_id == "FG-IR-26-288"]
    assert [(m.component.id, m.confidence) for m in got] == [("fortigate-vpn", "high")]
    assert "version not evaluated" in got[0].basis


def test_control_a_fortigate_with_a_version_outside_the_range_is_not_matched(tmp_path, rules):
    comps = _forti_manifest(tmp_path, "7.4.13")
    res = REGISTRY["fortinet_psirt"]().fetch(FetchContext(http=FakeHttp(), components=comps, cache={}, options={}, now=NOW))
    assert not [m for m in match_all(res.advisories, comps) if m.advisory.advisory_id == "FG-IR-26-288"]


def test_unknown_version_confidence_ships_high():
    """With low, an unknown-version FortiOS match could never escalate or page (D11)."""
    routes = yaml.safe_load((REPO / "harness" / "config" / "alert-routes.yml").read_text())
    assert routes["advisory_watch"]["unknown_version_confidence"] == "high"


# --------------------------------------------------------------------------- shipped manifests


@pytest.mark.parametrize("path", [REPO / ".harness" / "stack-manifest.yml", ROOT / "stack-manifest.yml"])
def test_shipped_manifests_put_every_shared_component_in_the_estate_scope(path: Path):
    comps = {c.id: c for c in load_manifest(path)}
    assert {cid for cid, c in comps.items() if c.scope == "estate"} == ESTATE
    assert {cid for cid, c in comps.items() if c.scope == "repo"} == {"dotnet-runtime", "abp-framework"}
    assert comps["fortigate-vpn"].managed_by == "team"


@pytest.mark.parametrize("path", [REPO / ".harness" / "stack-manifest.yml", ROOT / "stack-manifest.yml",
                                  REPO / "harness" / "templates" / "settings" / "stack-manifest.yml"])
def test_manifests_say_where_to_find_the_fortios_version_and_no_estate_owner(path: Path):
    text = path.read_text()
    assert "Dashboard > Status" in text and "get system status" in text
    assert "estate_owner_repo" not in text and "estate-watch.yml" in text


def test_template_lists_estate_components_for_the_harness_repo_only():
    comps = {c.id: c for c in load_manifest(REPO / "harness" / "templates" / "settings" / "stack-manifest.yml")}
    assert all(c.scope == "repo" for c in comps.values() if c.id in ("dotnet-runtime", "abp-framework"))
    assert all(c.scope == "estate" for c in comps.values() if c.id in ESTATE)


def test_deepcopy_guard_components_are_not_mutated_by_a_scoped_run(tmp_path, components, rules):
    before = deepcopy([(c.id, c.scope) for c in components])
    _kev(tmp_path, components, rules, "repo")
    assert [(c.id, c.scope) for c in components] == before


def test_estate_run_with_no_dotnet_channel_skips_dotnet_releases_but_a_repo_run_fails_closed(tmp_path, components, rules):
    """3.4.2: .NET runtime channels belong to scope: repo components. An estate run in which no
    component has match.dotnet_channel does not read dotnet_releases (NOT_CONFIGURED with the
    reason, not counted), so the estate watch is not red for a feed it has nothing to match. A repo
    run with no channel still fails closed: ERROR."""
    estate = [c for c in components if c.scope == "estate"]
    assert estate and not any(c.dotnet_channel for c in estate)
    http = FakeHttp()
    code, summary = run(estate, rules, tmp_path / "state.json", [Collect()], http,
                        RunOptions(feeds={"cisa_kev": {"enabled": True}, "dotnet_releases": {"enabled": True}}, scope="estate",
                                   check_id="estate-watch", baseline_if_missing=True,
                                   open_items_file=tmp_path / "items.json"), now=NOW)
    feed = summary["feeds"]["dotnet_releases"]
    assert feed["status"] == "NOT_CONFIGURED" and "match.dotnet_channel" in feed["turn_on"]
    assert summary["feeds"]["cisa_kev"]["status"] in ("PASS", "FAIL")   # read as usual (KEV matches the estate)
    assert not [c for c in http.calls if "dotnet" in str(c)]
    no_channel = [deepcopy(c) for c in components if c.scope == "repo"]
    for c in no_channel:
        c.dotnet_channel = None
    _, summary = run(no_channel, rules, tmp_path / "state2.json", [Collect()], FakeHttp(),
                     RunOptions(feeds={"dotnet_releases": {"enabled": True}}, scope="repo",
                                open_items_file=tmp_path / "items2.json"), now=NOW)
    assert summary["feeds"]["dotnet_releases"]["status"] == "ERROR"
