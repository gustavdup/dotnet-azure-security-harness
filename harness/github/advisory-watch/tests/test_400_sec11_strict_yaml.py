"""4.0.0 beta.5 review round 11 (SEC11-1): the watch's config and manifest are read with a reader that
refuses a key written twice (and a self-referencing anchor). yaml.safe_load kept the last copy, so one
added line could turn a feed off or make an internet-facing component look internal, with no error."""
from pathlib import Path

import pytest
import yaml

from advisory_watch.manifest import ConfigError, load_manifest, load_yaml, strict_load

ROOT = Path(__file__).resolve().parents[1]
ANCHOR = "_n: &x {self: *x}\n"


def test_y2_a_kev_feed_turned_off_by_a_repeated_key_is_a_config_error(tmp_path):
    base = (ROOT / "config.yml").read_text(encoding="utf-8")
    assert load_yaml(ROOT / "config.yml")["feeds"]["cisa_kev"]["enabled"] is True
    head = base.replace("  cisa_kev:\n    enabled: true\n", "  cisa_kev:\n    enabled: true\n    enabled: false\n", 1)
    assert head != base and yaml.safe_load(head)["feeds"]["cisa_kev"]["enabled"] is False   # what safe_load did
    for text in (head, ANCHOR + head):
        p = tmp_path / "config.yml"
        p.write_text(text, encoding="utf-8")
        with pytest.raises(ConfigError, match="cannot read"):
            load_yaml(p)


def test_y4_a_component_made_internal_by_a_repeated_key_is_a_config_error(tmp_path):
    base = (ROOT / "stack-manifest.yml").read_text(encoding="utf-8")
    assert load_manifest(ROOT / "stack-manifest.yml")
    head = base.replace("    internet_facing: true\n", "    internet_facing: true\n    internet_facing: false\n", 1)
    assert head != base
    for text in (head, ANCHOR + head):
        p = tmp_path / "stack-manifest.yml"
        p.write_text(text, encoding="utf-8")
        with pytest.raises(ConfigError, match="cannot read manifest"):
            load_manifest(p)


def test_merge_keys_may_still_override():
    assert strict_load("b: &b {x: 1}\nm:\n  <<: *b\n  x: 2\n")["m"]["x"] == 2
    with pytest.raises(yaml.YAMLError, match="written twice"):
        strict_load("m:\n  <<: {a: 1}\n  <<: {b: 2}\n")


@pytest.mark.parametrize("text", ["a: !!map xy\n", "a: " + "[" * 3000 + "]" * 3000 + "\n", "a: " + "9" * 5000 + "\n"],
                         ids=["map-scalar", "deep", "digits"])
def test_review_of_320_m1_a_python_error_is_a_config_error_not_a_crash(tmp_path, text):
    with pytest.raises(yaml.YAMLError):
        strict_load(text)
    p = tmp_path / "config.yml"
    p.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError):
        load_yaml(p)
    with pytest.raises(ConfigError):
        load_manifest(p)
