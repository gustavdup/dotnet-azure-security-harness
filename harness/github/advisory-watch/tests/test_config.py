import pytest

from advisory_watch.cli import main
from advisory_watch.manifest import ConfigError, load_manifest, load_yaml
from advisory_watch.rules import load_rules, parse_rules
from advisory_watch.runner import EXIT_CONFIG

from .conftest import ALERT_ROUTES, ROOT


def test_shipped_files_load():
    comps = load_manifest(ROOT / "stack-manifest.yml")
    assert {c.id for c in comps} >= {"dotnet-runtime", "abp-framework", "fortigate-vpn", "azure-sql", "app-service", "azure-functions", "key-vault", "entra-id", "github-actions"}
    assert next(c for c in comps if c.id == "fortigate-vpn").version == "unknown"
    rules, notes = load_rules(ALERT_ROUTES)
    assert notes == []
    assert [r["name"] for r in rules.page_when] == ["kev-any-component"]
    assert [r["name"] for r in rules.notify_when] == ["critical-internet-facing"]


def test_bad_manifest(tmp_path):
    p = tmp_path / "m.yml"
    p.write_text("components:\n  - id: Bad Id\n    vendor: x\n    product: y\n    version: unknown\n    internet_facing: true\n    owner: o\n")
    with pytest.raises(ConfigError):
        load_manifest(p)
    p.write_text("components:\n  - id: ok\n    vendor: x\n    product: y\n    version: 'sometime'\n    internet_facing: true\n    owner: o\n")
    with pytest.raises(ConfigError, match="version"):
        load_manifest(p)


def test_bad_rules():
    with pytest.raises(ConfigError):
        parse_rules({"page_when": [{"severity": ["urgent"]}]})
    with pytest.raises(ConfigError):
        parse_rules({"page_when": [{"colour": "red"}]})
    ok = {"page_when": [{"kev": True}]}
    with pytest.raises(ConfigError, match="route must be teams"):
        parse_rules({**ok, "notify_when": [{"name": "n", "route": "page"}]})
    with pytest.raises(ConfigError, match="escalate_if_open_hours"):
        parse_rules({**ok, "notify_when": [{"name": "n", "escalate_if_open_hours": 0}]})
    with pytest.raises(ConfigError, match="unknown notify_when keys"):
        parse_rules({**ok, "notify_when": [{"name": "n", "pager": True}]})


def test_cli_config_error_exits_3(tmp_path):
    cfg = tmp_path / "c.yml"
    cfg.write_text("feeds: {}\nsinks: [{type: stdout}]\n")
    (tmp_path / "stack-manifest.yml").write_text((ROOT / "stack-manifest.yml").read_text())
    (tmp_path / "alert-routes.yml").write_text(ALERT_ROUTES.read_text())
    assert main(["--config", str(cfg)]) == EXIT_CONFIG


def test_page_when_must_be_kev():
    """Only KEV pages, enforced in code whatever alert-routes.yml says (a product may edit its copy)."""
    for rule in ({"name": "crit", "severity": ["critical"]}, {"name": "f", "kev": False}, {"name": "s", "kev": "yes"}):
        with pytest.raises(ConfigError, match="only KEV pages"):
            parse_rules({"page_when": [rule]})


def test_notify_when_item_is_allowed():
    r = parse_rules({"page_when": [{"kev": True}], "notify_when": [{"name": "n", "item": "N-9", "escalate_if_open_hours": 24}]})
    assert r.notify_when[0]["item"] == "N-9"


LEGACY = """version: 1
page_when:
  - { name: kev-any-component, kev: true, feeds: [cisa_kev], confidence: high }
notify_when:
  - { name: critical-internet-facing, severity: [critical], internet_facing: true, confidence: high, route: teams, escalate_if_open_hours: 24 }
unknown_version_confidence: low
"""
OLD_ROUTES = "version: 1\ngithub: { page_allowed_checks: [advisory-watch], page_allowed_sources: [cisa_kev] }\n"


def test_old_file_name_is_read_for_one_release_with_a_note(tmp_path):
    old = tmp_path / "paging-rules.yml"
    old.write_text(LEGACY)
    rules, notes = load_rules(old, ALERT_ROUTES)
    assert rules.unknown_version_confidence == "low" and len(notes) == 1
    assert "paging-rules.yml is read for 3.3.x only" in notes[0] and "advisory_watch" in notes[0]


def test_old_file_next_to_a_pre_330_alert_routes_is_read_with_a_note(tmp_path):
    (tmp_path / "alert-routes.yml").write_text(OLD_ROUTES)
    (tmp_path / "paging-rules.yml").write_text(LEGACY)
    rules, notes = load_rules(tmp_path / "alert-routes.yml", ALERT_ROUTES)
    assert rules.unknown_version_confidence == "low" and "paging-rules.yml next to it was read" in notes[0]


def test_pre_330_alert_routes_without_the_section_uses_the_harness_rules(tmp_path):
    (tmp_path / "alert-routes.yml").write_text(OLD_ROUTES)
    rules, notes = load_rules(tmp_path / "alert-routes.yml", ALERT_ROUTES)
    assert [r["name"] for r in rules.page_when] == ["kev-any-component"]
    assert "has no advisory_watch section" in notes[0] and "harness/templates/settings/alert-routes.yml" in notes[0]


def test_section_wins_over_an_old_file_next_to_it(tmp_path):
    (tmp_path / "alert-routes.yml").write_text(ALERT_ROUTES.read_text())
    (tmp_path / "paging-rules.yml").write_text(LEGACY)
    rules, notes = load_rules(tmp_path / "alert-routes.yml", ALERT_ROUTES)
    assert notes == [] and rules.unknown_version_confidence == "high"


def test_no_section_and_no_default_is_a_configuration_error(tmp_path):
    (tmp_path / "alert-routes.yml").write_text(OLD_ROUTES)
    with pytest.raises(ConfigError, match="no advisory_watch section"):
        load_rules(tmp_path / "alert-routes.yml")


def test_cli_reads_rules_from_alert_routes_and_notes_the_old_file(tmp_path, capsys, monkeypatch):
    """--rules pointing at a 3.2.x paging-rules.yml still runs (3.3.x), with the note on stderr.
    No HTTP client is built (it imports ssl, which the socket guard breaks): the rules are read first."""
    import advisory_watch.cli as cli

    class Stop(Exception):
        pass

    def no_http(**_):
        raise Stop
    monkeypatch.setattr(cli, "Http", no_http)
    cfg = tmp_path / "c.yml"
    cfg.write_text("feeds: {cisa_kev: {enabled: false}}\nsinks: [{type: stdout}]\n")
    (tmp_path / "stack-manifest.yml").write_text((ROOT / "stack-manifest.yml").read_text())
    (tmp_path / "paging-rules.yml").write_text(LEGACY)
    with pytest.raises(Stop):
        main(["--config", str(cfg), "--rules", str(tmp_path / "paging-rules.yml"), "--state-dir", str(tmp_path / "s")])
    assert "paging-rules.yml is read for 3.3.x only" in capsys.readouterr().err


def test_shipped_paging_rules_file_is_gone():
    assert not (ROOT / "paging-rules.yml").exists()
