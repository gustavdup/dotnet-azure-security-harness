r"""CISA Known Exploited Vulnerabilities catalogue (JSON).

Format checked 14 Dec 2026: top-level title, catalogVersion, dateReleased,
count, vulnerabilities[]. Each entry has cveID, vendorProject, product,
vulnerabilityName, dateAdded, shortDescription, requiredAction, dueDate,
knownRansomwareCampaignUse, notes, cwes.

KEV carries no severity. Every KEV entry is exploited in the wild, so a match
is reported as critical and the paging rule "kev: true" applies.
Matching is strict: vendorProject plus product must name the component.
Keyword hits on the description stay low confidence and so never page.

KEV files some entries under product "Multiple Products" (on 14 Dec 2026 seven
Fortinet entries, including CVE-2022-40684, a FortiOS authentication bypass).
For those, and only when options.multiple_products_text_match is on (default),
the entry's own name and description are offered as the product name, so a
component's product_patterns (with the vendor still required to match exactly)
can name it. Anchored patterns such as '^\.NET 10\.0\b' never match this text;
unanchored ones such as '\bFortiOS\b' do. Plain keywords stay low confidence.

KEV entries are kind "kev_product": they match like a product, and also a
component's kev_product_patterns, which apply to KEV text only (CISA spells
products its own way: ".NET Core and Visual Studio", "Kestrel"), so a wide KEV
pattern never widens MSRC matching (3.3.0 review I11). The runner also joins on
CVE: a KEV entry whose CVE already matched a component through another feed is
a KEV match for that component.
"""
from __future__ import annotations

from ..models import Advisory, Affected
from .base import FeedAdapter, FeedResult, FetchContext, get_json, require

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


class CisaKev(FeedAdapter):
    feed_id = "cisa_kev"
    description = "CISA Known Exploited Vulnerabilities catalogue"

    def fetch(self, ctx: FetchContext) -> FeedResult:
        data = get_json(ctx, ctx.options.get("url", URL))
        require(isinstance(data, dict), "KEV: top level is not an object")
        vulns = data.get("vulnerabilities")
        require(isinstance(vulns, list) and len(vulns) > 0, "KEV: 'vulnerabilities' missing or empty")
        count = data.get("count")
        require(count is None or count == len(vulns), f"KEV: count {count} does not equal {len(vulns)} entries")
        out = []
        for v in vulns:
            require(isinstance(v, dict) and v.get("cveID"), "KEV: entry without cveID")
            cve = v["cveID"]
            ransomware = str(v.get("knownRansomwareCampaignUse", "")).lower() == "known"
            summary = (v.get("shortDescription") or "").strip()
            summary += f" Required action: {v.get('requiredAction', '').strip()} Due: {v.get('dueDate', '')}."
            if ransomware:
                summary += " Known ransomware use."
            out.append(
                Advisory(
                    feed=self.feed_id,
                    advisory_id=cve,
                    title=f"{cve} {v.get('vulnerabilityName', '')}".strip(),
                    summary=summary,
                    url=f"https://nvd.nist.gov/vuln/detail/{cve}",
                    published=v.get("dateAdded"),
                    severity="critical",
                    kev=True,
                    exploited=True,
                    cves=[cve],
                    affected=self._affected(v, ctx.options.get("multiple_products_text_match", True)),
                )
            )
        return FeedResult(out, len(vulns), [f"catalogVersion {data.get('catalogVersion')}"])

    @staticmethod
    def _affected(v: dict, text_match: bool) -> list[Affected]:
        vendor, product = v.get("vendorProject"), (v.get("product") or "")
        out = [Affected(kind="kev_product", vendor=vendor, name=product)]
        if text_match and product.strip().lower() == "multiple products":
            text = f"{v.get('vulnerabilityName', '')} {v.get('shortDescription', '')}"
            out.append(Affected(kind="kev_product", vendor=vendor, name=text))
        return out
