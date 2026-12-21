"""Match advisories against manifest components.

Order of evidence, strongest first:

1. Identifier match: package (ecosystem + name), GitHub repo, .NET channel,
   CPE vendor:product, or vendor + product name (exact or product_patterns).
   - If both the component version and the advisory range are known, they must
     overlap. If they do not, the component is NOT affected and no match is made
     (not even a keyword one).
   - If they overlap, confidence is high.
   - If either side is unknown, confidence comes from the rules file
     (unknown_version_confidence, default high). This matters for the FortiGate,
     whose version is unknown: with "low" it could never page.
2. Keyword match on title and summary: always low confidence, and only for an advisory that names
   no affected product, package, CPE, repo or channel at all (3.3.1, K2). When the feed says what is
   affected, that field decides: free text never matches. CVE-2026-146567 (SSSD on Linux, listed by
   MSRC under Azure Linux) matched entra-id only because its title says "Entra ID".
"""
from __future__ import annotations

import re

from .models import Advisory, Affected, Component, Match
from .versions import VersionError, ranges_overlap

DEFAULT_SEVERITY_WHEN_MISSING = "medium"


def _norm(text: str | None) -> str:
    return re.sub(r"[\s_]+", " ", (text or "").strip().lower())


def _identifier_hit(affected: Affected, comp: Component) -> str | None:
    """Return a short description of how this affected entry names the component."""
    if affected.kind == "package":
        for pkg in comp.packages:
            if _norm(pkg["ecosystem"]) == _norm(affected.ecosystem) and _norm(pkg["name"]) == _norm(affected.name):
                return f"package {pkg['name']}"
        return None
    if affected.kind == "repo":
        return f"repo {affected.name}" if affected.name.lower() in comp.github_repos else None
    if affected.kind == "channel":
        return f".NET channel {affected.name}" if comp.dotnet_channel and comp.dotnet_channel == affected.name else None
    if affected.kind == "cpe":
        key = f"{_norm(affected.vendor)}:{_norm(affected.name)}"
        return f"cpe {key}" if key in {_norm(c) for c in comp.cpe} else None
    if affected.kind in ("product", "kev_product"):
        if affected.vendor is not None and _norm(affected.vendor) not in {_norm(v) for v in comp.vendors}:
            return None
        if affected.kind == "kev_product":
            for pat in comp.kev_product_patterns:
                if re.search(pat, affected.name or "", re.IGNORECASE):
                    label = affected.name if len(affected.name) <= 80 else f"KEV pattern {pat} in vendor text"
                    return f"KEV product '{label}'"
        if _norm(affected.name) in {_norm(p) for p in comp.products}:
            return f"product '{affected.name}'"
        for pat in comp.product_patterns:
            if re.search(pat, affected.name or "", re.IGNORECASE):
                label = affected.name if len(affected.name) <= 80 else f"pattern {pat} in vendor text"
                return f"product '{label}'"
        return None
    return None


def _keyword_hit(adv: Advisory, comp: Component) -> str | None:
    text = adv.text
    for kw in comp.keywords:
        if re.search(r"(?<![\w.])" + re.escape(kw) + r"(?![\w])", text, re.IGNORECASE):
            return kw
    return None


def match_advisory(adv: Advisory, comp: Component, unknown_version_confidence: str = "high") -> Match | None:
    hits_known: list[str] = []
    hits_unknown: list[str] = []
    excluded = False
    for aff in adv.affected:
        how = _identifier_hit(aff, comp)
        if not how:
            continue
        try:
            overlap = ranges_overlap(comp.version, aff.version_range)
        except VersionError:
            overlap = None  # unparseable range: treat as not evaluated
        if overlap is True:
            hits_known.append(f"{how}, version {comp.version} in {aff.version_range}")
        elif overlap is None:
            hits_unknown.append(f"{how}, version not evaluated")
        else:
            excluded = True
    severity = adv.severity or DEFAULT_SEVERITY_WHEN_MISSING
    cap = adv.max_confidence
    if hits_known:
        return Match(adv, comp, cap or "high", hits_known[0], severity)
    if hits_unknown:
        conf = "low" if cap == "low" else unknown_version_confidence
        return Match(adv, comp, conf, hits_unknown[0], severity)
    if excluded:
        return None  # named, but our version is outside every affected range
    if adv.keyword_matching and not adv.affected:
        kw = _keyword_hit(adv, comp)
        if kw:
            return Match(adv, comp, "low", f"keyword '{kw}'", severity)
    return None


def match_all(advisories: list[Advisory], components: list[Component], unknown_version_confidence: str = "high") -> list[Match]:
    out = []
    for adv in advisories:
        for comp in components:
            m = match_advisory(adv, comp, unknown_version_confidence)
            if m:
                out.append(m)
    return out
