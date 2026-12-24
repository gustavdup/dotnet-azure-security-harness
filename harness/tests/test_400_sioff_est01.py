"""4.0.0-beta.5, SI-off readiness PR-2.

D5: EST-01 is ERROR advisory_watch_state_missing every night while no alert channel delivers, because the
watch saves its state only when notify delivered everything ("seen" means delivered). The detail used to
say "restore it from the cache" or "the next run re-seeds it". It now names the real cause and the fix.
The status and reason do not change, and the state is never saved without a channel.

D4: the dotnet-runtime KEV pattern no longer matches CVE-2020-1147 (.NET Framework, SharePoint, Visual
Studio), and the canary CVE-2023-38180 still matches, so EST-01 does not ask for the false match.
"""
import pytest

from harnesslib import estate as E
from harnesslib.scanners import Outcome

from test_estate import MANIFEST, NOW, _kev


def _st(version=3, seen=None):
    return {"schema_version": version, "feeds": {"cisa_kev": {"seen": dict(seen or {})}}}


@pytest.mark.parametrize("scope, wf", [("repo", "repo-watch.yml"), ("estate", "estate-watch.yml")])
@pytest.mark.parametrize("state", [None, {"feeds": "x"}, _st(version=2)])
def test_state_missing_names_the_alert_channel_and_the_fix(scope, wf, state):
    o = E.kev_sweep(_kev(), MANIFEST, state, NOW, {}, scope=scope)
    assert (o.status, o.reason) == ("ERROR", "advisory_watch_state_missing")
    for words in (wf, "every alert is delivered", "no alert channel delivers", "TEAMS_WEBHOOK_URL", "Azure off",
                  "save watch state false", "connect Teams or Azure"):
        assert words in o.detail, words
    assert "restore it from the cache" not in o.detail and "re-seeds it" not in o.detail
    # The whole detail reaches the result file (Outcome keeps 400 characters).
    assert len(o.detail) <= 400 and Outcome("ERROR", "x", detail=o.detail).finish_kwargs()["detail"] == o.detail


def test_older_schema_still_names_the_schema():
    o = E.kev_sweep(_kev(), MANIFEST, _st(version=2), NOW, {})
    assert "schema 2, not 3" in o.detail


def _kev_with(*entries):
    kev = _kev()
    kev["vulnerabilities"] += [{"cveID": cve, "vendorProject": "Microsoft", "product": product, "vulnerabilityName": product,
                                "dateAdded": added, "shortDescription": "", "requiredAction": "", "dueDate": ""}
                               for cve, product, added in entries]
    kev["count"] = len(kev["vulnerabilities"])
    return kev


def test_dotnet_framework_kev_entry_is_not_asked_for_and_the_canary_still_matches():
    kev = _kev_with(("CVE-2020-1147", ".NET Framework, SharePoint, Visual Studio", "2021-11-03"))
    o = E.kev_sweep(kev, MANIFEST, _st(), NOW, {})
    # Nothing recorded: every match is named, the canary among them, and CVE-2020-1147 is not.
    assert o.status == "FAIL" and "CVE-2023-38180 dotnet-runtime" in o.detail
    assert "CVE-2020-1147" not in o.detail
    keys = {f"repo-watch:cisa_kev:{x.split()[0]}:{x.split()[1]}" for x in o.detail.split("; ")}
    assert E.kev_sweep(kev, MANIFEST, _st(seen={k: "x" for k in keys}), NOW, {}).status == "PASS"
