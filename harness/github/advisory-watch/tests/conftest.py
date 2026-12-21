"""Shared test helpers. No live network: sockets are blocked for every test."""
from __future__ import annotations

import socket
from datetime import datetime, timezone
from pathlib import Path

import pytest

from advisory_watch.http import FeedError, HttpResponse
from advisory_watch.manifest import load_manifest, load_yaml
from advisory_watch.rules import parse_rules

ROOT = Path(__file__).resolve().parent.parent
# The paging rules live in the harness's alert-routes.yml (section advisory_watch) since 3.3.0.
ALERT_ROUTES = ROOT.parents[1] / "config" / "alert-routes.yml"
FIX = Path(__file__).resolve().parent / "fixtures"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NOW = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)

ROUTES = {
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json": "cisa_kev.json",
    "https://filestore.fortinet.com/fortiguard/rss/ir.xml": "fortinet_rss.xml",
    "https://filestore.fortinet.com/fortiguard/psirt/csaf_path-confusion-vulnerability-in-gui_fg-ir-26-280.json": "fortinet_csaf_26_280.json",
    "https://filestore.fortinet.com/fortiguard/psirt/csaf_denial-of-service-in-the-sslvpn_fg-ir-26-288.json": "fortinet_csaf_26_288.json",
    "https://filestore.fortinet.com/fortiguard/psirt/csaf_authentication-bypass-in-administrative-interface_fg-ir-26-290.json": "fortinet_csaf_26_290.json",
    "https://api.msrc.microsoft.com/cvrf/v3.0/updates": "msrc_updates.json",
    "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec": "msrc_cvrf_2026_dec.json",
    "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Nov": "msrc_cvrf_2026_nov.json",
    "https://api.github.com/repos/dotnet/announcements/issues": "dotnet_announcements.json",
    "https://builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json": "dotnet_releases_10.0.json",
    "https://api.github.com/repos/aspnetboilerplate/aspnetboilerplate/security-advisories": "abp_security_advisories.json",
    "https://github.com/aspnetboilerplate/aspnetboilerplate/releases.atom": "abp_releases.atom",
    "https://api.github.com/advisories": "github_advisories_nuget.json",
    "https://services.nvd.nist.gov/rest/json/cves/2.0": "nvd_fortios.json",
}


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def guard(*a, **k):
        raise RuntimeError("live network access attempted in a test")

    monkeypatch.setattr(socket, "socket", guard)
    monkeypatch.setattr(socket, "create_connection", guard)
    for var in ("TEAMS_WEBHOOK_URL", "GITHUB_TOKEN", "GH_TOKEN", "GITHUB_RUN_ID", "GITHUB_REPOSITORY", "GITHUB_SERVER_URL",
                "GITHUB_STEP_SUMMARY"):
        monkeypatch.delenv(var, raising=False)


class FakeHttp:
    """Serves recorded fixtures by URL. overrides maps URL -> text or Exception."""

    def __init__(self, overrides: dict | None = None):
        self.overrides = dict(overrides or {})
        self.calls: list[str] = []

    def get(self, url, params=None, headers=None):
        self.calls.append(url)
        if url in self.overrides:
            o = self.overrides[url]
            if isinstance(o, Exception):
                raise o
            return HttpResponse(url, 200, o, {})
        if url == "https://services.nvd.nist.gov/rest/json/cves/2.0" and "fortios" not in str((params or {}).get("virtualMatchString", "")):
            # The recorded NVD response is for FortiOS; other CPE queries get an empty page.
            return HttpResponse(url, 200, '{"resultsPerPage": 0, "startIndex": 0, "totalResults": 0, "vulnerabilities": []}', {})
        name = ROUTES.get(url)
        if name is None:
            raise FeedError(f"{url}: no fixture (would be HTTP 404)")
        return HttpResponse(url, 200, (FIX / name).read_text(encoding="utf-8"), {})


@pytest.fixture
def http():
    return FakeHttp()


@pytest.fixture
def components():
    return load_manifest(ROOT / "stack-manifest.yml")


@pytest.fixture
def rules():
    return parse_rules(load_yaml(ALERT_ROUTES)["advisory_watch"])


def comp(components, cid):
    return next(c for c in components if c.id == cid)
