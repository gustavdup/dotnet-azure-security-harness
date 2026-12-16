import json

import pytest

from advisory_watch import payload as P

from .conftest import ROOT


def good(**over):
    p = dict(
        check_id="advisory-watch", source="cisa_kev", severity="critical", status="FAIL", confidence="high",
        title="fortigate-vpn: CVE-1", summary="s", component_id="fortigate-vpn", advisory_id="CVE-1",
        url="https://nvd.nist.gov/vuln/detail/CVE-1", run_url=None, dedup_key="advisory-watch:cisa_kev:CVE-1:fortigate-vpn",
        page=True, timestamp="2026-12-14T12:00:00Z",
    )
    p.update(over)
    return P.make(**p)


def test_good_payload():
    p = good()
    assert p["schema_version"] == "2.0" and list(p) == list(P.FIELDS)


@pytest.mark.parametrize(
    "change",
    [
        {"severity": "urgent"},
        {"status": "WARN"},
        {"confidence": "medium"},
        {"timestamp": "14/12/2026"},
        {"page": "yes"},
        {"title": ""},
        {"confidence": "low"},  # low confidence with page=True
        {"status": "ERROR"},  # ERROR with page=True
    ],
)
def test_bad_values_rejected(change):
    with pytest.raises(P.PayloadError):
        good(**change)


def test_missing_and_extra_fields_rejected():
    p = good()
    q = dict(p)
    del q["dedup_key"]
    with pytest.raises(P.PayloadError, match="missing"):
        P.validate(q)
    with pytest.raises(P.PayloadError, match="unexpected"):
        P.validate({**p, "extra": 1})


def test_json_schema_file_agrees_with_validator():
    schema = json.loads((ROOT / "alert-payload.schema.json").read_text())
    assert set(schema["required"]) == set(P.FIELDS) == set(schema["properties"])
    assert schema["properties"]["severity"]["enum"] == ["critical", "high", "medium", "low", "info"]
    assert schema["properties"]["status"]["enum"] == ["PASS", "FAIL", "ERROR", "BASELINE"]
    assert schema["properties"]["schema_version"]["const"] == P.SCHEMA_VERSION
    assert schema["additionalProperties"] is False


def test_run_url_from_env(monkeypatch):
    monkeypatch.setenv("GITHUB_SERVER_URL", "https://github.com")
    monkeypatch.setenv("GITHUB_REPOSITORY", "org/repo")
    monkeypatch.setenv("GITHUB_RUN_ID", "42")
    assert P.run_url_from_env() == "https://github.com/org/repo/actions/runs/42"
