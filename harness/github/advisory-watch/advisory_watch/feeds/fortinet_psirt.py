"""Fortinet PSIRT advisories: RSS, enriched from each advisory's CSAF JSON.

RSS checked 14 Dec 2026 at https://filestore.fortinet.com/fortiguard/rss/ir.xml
(there is no psirt.xml). RSS 2.0, about 50 most recent items. Each item has
title, link (https://fortiguard.fortinet.com/psirt/FG-IR-yy-nnn), description
(HTML with "CVSSv3 Score: n.n"), pubDate, and csaf:link / cvrf:link elements in
the namespaces https://fortiguard.fortinet.com/rss/ns/csaf and .../ns/cvrf.

The RSS titles do NOT name the product ("Path confusion vulnerability in GUI"
was FortiWeb), so keyword matching on the RSS alone would miss FortiOS. For each
item not seen before, the adapter fetches the CSAF JSON and reads products and
version ranges from product_tree, and severity from
vulnerabilities[].scores[].cvss_v3.baseSeverity.

- The CSAF is read again when the RSS item changes (a revision) and every
  refresh_hours (24 by default), so a revision that adds FortiOS is matched.
- A baseline run reads the CSAF like any run; the watch then absorbs non-KEV,
  non-paging matches by name (runner.py). Items past max_enrich_per_run are
  deferred to the next run, never marked baselined unread.
- A CSAF document with no products is valid (informational advisories); the
  item is then keyword-matched on its RSS text, so at most low confidence.
- If a CSAF fetch or parse fails, the whole feed is ERROR for this run and the
  item is retried next run. It is not silently dropped.
"""
from __future__ import annotations

import hashlib
from datetime import datetime

import re
import xml.etree.ElementTree as ET

from ..http import FeedError
from ..models import Advisory, Affected, normalise_severity, severity_from_cvss, severity_rank
from ..versions import VersionError, parse_range
from .base import FeedAdapter, FeedResult, FetchContext, cves_in, require

URL = "https://filestore.fortinet.com/fortiguard/rss/ir.xml"
NS_CSAF = "{https://fortiguard.fortinet.com/rss/ns/csaf}link"
FG_IR = re.compile(r"FG-IR-\d{2}-\d+", re.IGNORECASE)
CVSS_IN_DESC = re.compile(r"CVSSv3\s*Score:\s*</strong>\s*([0-9.]+)|CVSSv3\s*Score:\s*([0-9.]+)", re.IGNORECASE)
_TAGS = re.compile(r"<[^>]+>")
ALL_VERSIONS = re.compile(r"^(\d+)\.(\d+)\s+all\s+versions$", re.IGNORECASE)


def _strip_html(text: str) -> str:
    return re.sub(r"\s+", " ", _TAGS.sub(" ", text or "")).strip()


def _walk_products(branches, out):
    for b in branches or []:
        cat = b.get("category")
        if cat in ("product_version_range", "product_version"):
            name = b.get("name") or ""
            prod_name = (b.get("product") or {}).get("name") or name.split("/", 1)[0]
            spec = name.split("/", 1)[1].strip() if "/" in name else None
            if spec:
                allv = ALL_VERSIONS.match(spec)
                if allv:  # "7.2 all versions" -> ">=7.2.0, <7.3.0"
                    major, minor = int(allv.group(1)), int(allv.group(2))
                    spec = f">={major}.{minor}.0, <{major}.{minor + 1}.0"
            try:
                if spec is not None:
                    parse_range(spec)
            except VersionError:
                spec = None  # unparseable: treat as version not evaluated
            out.append({"name": prod_name.strip(), "range": spec})
        elif cat == "product" and not b.get("branches"):
            out.append({"name": (b.get("name") or "").strip(), "range": None})
        _walk_products(b.get("branches"), out)


def parse_csaf(doc: dict) -> dict:
    require(
        isinstance(doc, dict) and isinstance(doc.get("document"), dict) and isinstance(doc.get("product_tree"), dict),
        "Fortinet CSAF: unexpected shape (no document or product_tree)",
    )
    products: list[dict] = []
    _walk_products(doc["product_tree"].get("branches"), products)
    # Some advisories (for example FG-IR-26-278, a third-party Java CVE seen on
    # 14 Dec 2026) list no Fortinet products and no vulnerabilities section.
    # That is valid: the item is then matched on its RSS text only, at low
    # confidence.
    sev = None
    cves = set()
    for v in doc.get("vulnerabilities") or []:
        if v.get("cve"):
            cves.add(v["cve"].upper())
        for s in v.get("scores") or []:
            cand = normalise_severity((s.get("cvss_v3") or {}).get("baseSeverity"))
            if severity_rank(cand) > severity_rank(sev):
                sev = cand
    # Deduplicate product entries.
    uniq = {(p["name"], p["range"]): p for p in products}
    return {"status": "enriched", "products": list(uniq.values()), "severity": sev, "cves": sorted(cves)}



def _age_hours(stamp, now) -> float:
    """Hours since stamp (ISO 8601); a missing or unreadable stamp is very old (refetch)."""
    try:
        t = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
        if t.tzinfo is None:
            t = t.replace(tzinfo=now.tzinfo)
        return (now - t).total_seconds() / 3600
    except (TypeError, ValueError):
        return float("inf")

class FortinetPsirt(FeedAdapter):
    feed_id = "fortinet_psirt"
    description = "Fortinet PSIRT advisories (RSS plus CSAF)"

    def fetch(self, ctx: FetchContext) -> FeedResult:
        r = ctx.http.get(ctx.options.get("url", URL))
        try:
            root = ET.fromstring(r.text)
        except ET.ParseError as exc:
            raise FeedError(f"Fortinet RSS: not valid XML ({exc})") from exc
        channel = root.find("channel")
        require(root.tag == "rss" and channel is not None, "Fortinet RSS: no rss/channel element")
        items = channel.findall("item")
        require(len(items) > 0, "Fortinet RSS: no items")
        cache = ctx.cache.setdefault("items", {})
        max_enrich = int(ctx.options.get("max_enrich_per_run", 60))
        enriched_now = 0
        deferred = 0
        stale_kept = 0
        refresh_hours = float(ctx.options.get("refresh_hours", 24))
        out = []
        current_ids = set()
        for it in items:
            link = (it.findtext("link") or "").strip()
            m = FG_IR.search(link) or FG_IR.search(it.findtext("guid") or "")
            require(m is not None, f"Fortinet RSS: item without an FG-IR id ({link!r})")
            fgid = m.group(0).upper()
            current_ids.add(fgid)
            title = (it.findtext("title") or "").strip()
            desc_html = it.findtext("description") or ""
            desc = _strip_html(desc_html)
            # The CSAF is read again when the RSS item changed (a revision) or the copy is older than
            # refresh_hours: Fortinet revises advisories, and a revision can add FortiOS (3.3.0 I10).
            sig = hashlib.sha256(f"{title}\n{it.findtext('pubDate') or ''}\n{desc_html}".encode("utf-8")).hexdigest()[:16]
            entry = cache.get(fgid)
            if entry is not None and entry.get("status") == "baselined":
                entry = None   # left unread by an older baseline run: read it now (3.3.0 final review F4-9)
            stale = entry is not None and (entry.get("sig") != sig or _age_hours(entry.get("fetched_at"), ctx.now) >= refresh_hours)
            if entry is None or stale:
                if enriched_now >= max_enrich:
                    if entry is None:
                        # Over the per-run budget: read on the next run, a baseline run included
                        # (3.3.0 final review F4-9). Never marked baselined unread: a FortiOS KEV or
                        # paging match in the tail would be absorbed without being looked at.
                        deferred += 1
                        continue
                    stale_kept += 1   # use the older copy this run; refreshed on a later run
                else:
                    csaf_url = (it.findtext(NS_CSAF) or "").strip()
                    require(csaf_url != "", f"Fortinet RSS: {fgid} has no csaf:link")
                    try:
                        entry = parse_csaf(ctx.http.get(csaf_url).json())
                    except FeedError as exc:
                        raise FeedError(f"Fortinet CSAF for {fgid} failed: {exc}") from exc
                    entry["sig"] = sig
                    entry["fetched_at"] = ctx.now.replace(microsecond=0).isoformat()
                    cache[fgid] = entry
                    enriched_now += 1
            sev = entry.get("severity")
            if sev is None:
                cm = CVSS_IN_DESC.search(desc_html)
                if cm:
                    sev = severity_from_cvss(float(cm.group(1) or cm.group(2)))
            products = ", ".join(sorted({p["name"] for p in entry["products"]}))
            out.append(
                Advisory(
                    feed=self.feed_id,
                    advisory_id=fgid,
                    title=f"{fgid} {products}: {title}" if products else f"{fgid} {title}",
                    summary=desc,
                    url=link,
                    published=it.findtext("pubDate"),
                    severity=sev,
                    cves=entry.get("cves") or cves_in(title + " " + desc),
                    affected=[Affected(kind="product", vendor="Fortinet", name=p["name"], version_range=p["range"]) for p in entry["products"]],
                )
            )
        # Forget items that have left the feed so the cache stays small.
        for k in list(cache):
            if k not in current_ids:
                del cache[k]
        notes = [f"{enriched_now} CSAF fetched"]
        if deferred:
            notes.append(f"{deferred} items deferred to the next run (max_enrich_per_run)")
        if stale_kept:
            notes.append(f"{stale_kept} CSAF refreshes deferred to the next run (max_enrich_per_run)")
        return FeedResult(out, len(items), notes)
