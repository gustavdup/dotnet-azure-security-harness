"""The registry carries the checks.yml display fields (3.3.0): title, protects, tool, group, internal."""
from pathlib import Path

import pytest
import yaml

from harnesslib import policy as P

CHECKS = Path(__file__).resolve().parents[1] / "config" / "checks.yml"


def test_every_check_carries_the_display_fields():
    raw = yaml.safe_load(CHECKS.read_text())
    reg = P.load_registry(CHECKS)
    n = 0
    for wf, body in raw["workflows"].items():
        by_id = {c.id: c for c in reg.workflows[wf]}
        for c in body["checks"]:
            d = by_id[c["id"]]
            assert d.title == c["title"] and d.title, c["id"]
            assert d.protects == c["protects"] and d.protects, c["id"]
            assert d.tool == c["tool"] and d.tool, c["id"]
            assert d.group == c["group"] and d.group, c["id"]
            assert d.internal is c["internal"], c["id"]
            n += 1
    assert n > 20
    assert reg.find("HX-SELFTEST").internal is True and reg.find("PR-04").internal is False


def _one(tmp_path, **extra) -> P.CheckDef:
    f = tmp_path / "checks.yml"
    f.write_text(yaml.safe_dump({"workflows": {"pr-gate": {"checks": [{"id": "PR-X", "owner": "[Dev lead]", **extra}]}}}))
    return P.load_registry(f).workflows["pr-gate"][0]


def test_title_falls_back_to_the_id_and_the_rest_to_empty(tmp_path):
    d = _one(tmp_path)
    assert (d.title, d.protects, d.tool, d.group, d.internal) == ("PR-X", "", "", "", False)


def test_internal_must_be_a_boolean(tmp_path):
    with pytest.raises(P.PolicyError, match="internal must be true or false"):
        _one(tmp_path, internal="yes")
