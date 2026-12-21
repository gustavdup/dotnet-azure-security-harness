"""M17 (3.3.0 review): adapters never return fewer advisories than exist without ERROR."""
import json

import pytest

from advisory_watch.http import FeedError

from .conftest import FIX, FakeHttp
from .test_feeds import fetch

UPD = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
DEC = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
ABP = "https://api.github.com/repos/aspnetboilerplate/aspnetboilerplate/security-advisories"


def _dec():
    return json.loads((FIX / "msrc_cvrf_2026_dec.json").read_text())


def test_msrc_document_without_vulnerability_key_is_error(components):
    doc = _dec()
    del doc["Vulnerability"]
    with pytest.raises(FeedError, match="Vulnerability is missing"):
        fetch("msrc", FakeHttp({DEC: json.dumps(doc)}), components)


def test_msrc_empty_old_document_is_error(components):
    doc = _dec()
    doc["Vulnerability"] = []
    with pytest.raises(FeedError, match="no vulnerabilities"):
        fetch("msrc", FakeHttp({DEC: json.dumps(doc)}), components)


def test_msrc_unresolved_product_ids_are_error(components):
    doc = _dec()
    doc["ProductTree"] = {"FullProductName": []}
    with pytest.raises(FeedError, match="not in the ProductTree"):
        fetch("msrc", FakeHttp({DEC: json.dumps(doc)}), components)


def test_msrc_more_documents_than_max_is_error(components):
    with pytest.raises(FeedError, match="max_documents"):
        fetch("msrc", FakeHttp(), components, options={"max_documents": 1})


def test_nvd_without_total_results_is_error(components):
    body = json.loads((FIX / "nvd_fortios.json").read_text())
    body.pop("totalResults", None)

    class H(FakeHttp):
        def get(self, url, params=None, headers=None):
            return super().get(url, params, headers) if url != NVD else type(super().get(url, params, headers))(url, 200, json.dumps(body), {})

    with pytest.raises(FeedError, match="totalResults"):
        fetch("nvd", H(), components, options={"request_delay_seconds": 0})


def test_abp_repo_advisory_with_unlisted_package_keeps_the_repo_entry(components):
    adv = [{"ghsa_id": "GHSA-abcd-efgh-ijkl", "summary": "x", "description": "y", "severity": "high",
            "vulnerabilities": [{"package": {"ecosystem": "nuget", "name": "Abp.Zero.Common"},
                                 "vulnerable_version_range": "< 1.0.0"}]}]
    r = fetch("abp_github", FakeHttp({ABP: json.dumps(adv)}), components)
    a = next(x for x in r.advisories if x.advisory_id == "GHSA-abcd-efgh-ijkl")
    assert any(x.kind == "repo" for x in a.affected)
    from advisory_watch.matching import match_all
    ms = [m for m in match_all([a], components) if m.confidence == "high"]
    assert ms, "the repo the component names must match without a keyword"


def test_msrc_document_without_customer_action_notes_is_error(components):
    """3.3.1 K4: a renamed or dropped Customer Action Required note would make every vendor-managed
    MSRC match informational with no error. A document where no vulnerability carries it is ERROR."""
    doc = _dec()
    for v in doc["Vulnerability"]:
        v["Notes"] = [n for n in v.get("Notes") or [] if n.get("Type") != 6]
    with pytest.raises(FeedError, match="Customer Action Required"):
        fetch("msrc", FakeHttp({DEC: json.dumps(doc)}), components)
    doc = _dec()
    for v in doc["Vulnerability"]:
        for n in v.get("Notes") or []:
            if n.get("Type") == 6:
                n["Title"] = "Action Needed"           # renamed: not read, so the same ERROR
    with pytest.raises(FeedError, match="Customer Action Required"):
        fetch("msrc", FakeHttp({DEC: json.dumps(doc)}), components)
    doc = _dec()
    for v in doc["Vulnerability"][1:]:
        v["Notes"] = [n for n in v.get("Notes") or [] if n.get("Type") != 6]
    assert fetch("msrc", FakeHttp({DEC: json.dumps(doc)}), components)   # one note of five: read as before
