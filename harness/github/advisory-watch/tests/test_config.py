import pytest

from advisory_watch.cli import main
from advisory_watch.manifest import ConfigError, load_manifest, load_yaml
from advisory_watch.rules import parse_rules
from advisory_watch.runner import EXIT_CONFIG

from .conftest import ROOT


def test_shipped_files_load():
    comps = load_manifest(ROOT / "stack-manifest.yml")
    assert {c.id for c in comps} >= {"dotnet-runtime", "abp-framework", "fortigate-vpn", "azure-sql", "app-service", "azure-functions", "key-vault", "entra-id", "github-actions"}
    assert next(c for c in comps if c.id == "fortigate-vpn").version == "unknown"
    rules = parse_rules(load_yaml(ROOT / "paging-rules.yml"))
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
    (tmp_path / "paging-rules.yml").write_text((ROOT / "paging-rules.yml").read_text())
    assert main(["--config", str(cfg)]) == EXIT_CONFIG
