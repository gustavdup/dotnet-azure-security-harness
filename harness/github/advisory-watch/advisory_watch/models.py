"""Data types shared by feeds, matching and sinks."""
from __future__ import annotations

from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
STATUSES = ("PASS", "FAIL", "ERROR", "BASELINE")
CONFIDENCES = ("high", "low")

_SEVERITY_ALIASES = {
    "critical": "critical",
    "high": "high",
    "important": "high",  # MSRC
    "moderate": "medium",  # MSRC and GitHub
    "medium": "medium",
    "low": "low",
    "none": "info",
    "info": "info",
    "informational": "info",
}


def normalise_severity(value: str | None) -> str | None:
    if value is None:
        return None
    return _SEVERITY_ALIASES.get(str(value).strip().lower())


def severity_from_cvss(score: float | None) -> str | None:
    if score is None:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def severity_rank(sev: str | None) -> int:
    order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    return order.get(sev or "", -1)


@dataclass
class Affected:
    """One thing an advisory says is affected.

    kind is one of:
      product  - vendor and product name (KEV, MSRC, Fortinet, NVD)
      package  - ecosystem and package name (GitHub Advisory Database)
      repo     - a GitHub owner/name (ABP repo advisories and releases)
      channel  - a .NET release channel such as "10.0" (dotnet feeds)
    version_range is the affected range when the source gives one, else None.
    """

    kind: str
    name: str
    vendor: str | None = None
    ecosystem: str | None = None
    version_range: str | None = None


@dataclass
class Advisory:
    feed: str
    advisory_id: str
    title: str
    summary: str = ""
    url: str = ""
    published: str | None = None
    severity: str | None = None  # normalised, or None when the feed gives none
    kev: bool = False
    exploited: bool = False
    cves: list[str] = field(default_factory=list)
    affected: list[Affected] = field(default_factory=list)
    # If True, a keyword-only hit on this advisory is allowed. Feeds whose items
    # are all about one known product (dotnet announcements) can set this off.
    keyword_matching: bool = True
    # Cap on confidence, for sources that are only a hint (e.g. a release note
    # that mentions "security"). "low" means such a match can never page.
    max_confidence: str | None = None
    # The vendor's own "customer action required" flag (MSRC CVRF note type 6): True, False, or
    # None when the feed does not say. A vendor-managed component's advisory stays a finding only
    # when this is True or the advisory is in KEV (3.3.1, K2).
    customer_action: bool | None = None

    @property
    def text(self) -> str:
        return f"{self.title}\n{self.summary}"


@dataclass
class Component:
    id: str
    name: str
    vendor: str
    product: str
    version: str
    internet_facing: bool
    owner: str
    vendors: list[str] = field(default_factory=list)
    products: list[str] = field(default_factory=list)
    product_patterns: list[str] = field(default_factory=list)
    keywords: list[str] = field(default_factory=list)
    cpe: list[str] = field(default_factory=list)
    packages: list[dict] = field(default_factory=list)
    github_repos: list[str] = field(default_factory=list)
    dotnet_channel: str | None = None
    kev_product_patterns: list[str] = field(default_factory=list)   # KEV product text only
    kev_canary: list[str] = field(default_factory=list)             # KEV CVE ids that must match (EST-01)
    # 3.3.1 (K2): "vendor" for a service the vendor runs and patches (Entra ID, the App Service
    # platform): its advisories are informational unless KEV or customer action is required.
    managed_by: str = "team"
    # 3.3.1 (K2), 3.4.0: "estate" for a shared cloud or network component, watched once for the estate
    # by the harness repo's estate watch (--scope estate); "repo" for this repo's own code (--scope repo).
    scope: str = "repo"


@dataclass
class Match:
    advisory: Advisory
    component: Component
    confidence: str  # high | low
    basis: str  # e.g. "package+version", "product (version unknown)", "keyword 'FortiGate'"
    severity: str
