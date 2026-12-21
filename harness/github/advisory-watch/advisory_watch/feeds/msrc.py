"""Microsoft Security Response Center: Security Update Guide CVRF API.

Checked 14 Dec 2026, no API key needed:
- GET https://api.msrc.microsoft.com/cvrf/v3.0/updates (Accept: application/json)
  gives value[] with ID, Alias, DocumentTitle, InitialReleaseDate,
  CurrentReleaseDate, CvrfUrl. IDs are not always plain month names
  ("Dec-2026" was an "Early Security Updates" document), so documents are
  chosen by CurrentReleaseDate, never by building IDs from dates.
- GET <CvrfUrl> (Accept: application/json) gives ProductTree.FullProductName[]
  (ProductID, Value, CPE) and Vulnerability[] with CVE, Title.Value, Notes,
  ProductStatuses (Type 3 = known affected), Threats (Type 3 = severity:
  Critical, Important, Moderate, Low; Type 1 = "Exploited:Yes|No" text).
  Notes Type 6 titled "Customer Action Required" holds Yes or No (seen in the
  Nov and Dec 2026 documents); it is read into Advisory.customer_action, and a
  vulnerability without it reads as None (not stated).

Documents are chosen by InitialReleaseDate within lookback_days (default 45),
capped at max_documents (default 4). Sorting by CurrentReleaseDate does not
work: on 14 Dec 2026 old documents such as 2026-May had been revised the same
day and sorted above 2026-Nov. A full Patch Tuesday document is about 23 MB.
New CVEs added to documents older than the lookback are missed (known limit).
"""
from __future__ import annotations

import re

from ..models import Advisory, Affected, normalise_severity, severity_rank
from datetime import datetime, timedelta

from .base import FeedAdapter, FeedResult, FetchContext, get_json, require

UPDATES_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
GUIDE_URL = "https://msrc.microsoft.com/update-guide/vulnerability/{cve}"
_TAGS = re.compile(r"<[^>]+>")


def _text(html: str) -> str:
    return re.sub(r"\s+", " ", _TAGS.sub(" ", html or "")).strip()


MAX_UNRESOLVED_SHARE = 0.1   # product ids missing from the ProductTree above this share: ERROR
# 3.3.1 K4: every vulnerability in the live documents carries the Customer Action Required note.
# Read on half or fewer, the note was renamed or dropped: ERROR, not every vendor match informational.
MIN_ACTION_NOTE_SHARE = 0.5


def parse_cvrf(doc: dict, feed_id: str, allow_empty: bool = False) -> list[Advisory]:
    """allow_empty: a document released less than a day ago may still have no vulnerabilities."""
    require(isinstance(doc, dict) and isinstance(doc.get("ProductTree"), dict), "MSRC CVRF: no ProductTree")
    names: dict[str, str] = {}

    def collect(node):
        for fp in node.get("FullProductName") or []:
            if fp.get("ProductID"):
                names[str(fp["ProductID"])] = fp.get("Value") or ""
        for br in node.get("Branch") or []:
            collect(br)
            for item in br.get("Items") or []:
                collect(item)

    collect(doc["ProductTree"])
    vulns = doc.get("Vulnerability")
    # A missing key (renamed, or an error body with a ProductTree) is not "no vulnerabilities" (M17).
    require(isinstance(vulns, list), "MSRC CVRF: Vulnerability is missing or not a list")
    require(len(vulns) > 0 or allow_empty, "MSRC CVRF: document has no vulnerabilities")
    out = []
    ids_all, ids_missing = 0, 0
    action_notes = 0
    for v in vulns:
        cve = v.get("CVE")
        require(bool(cve), "MSRC CVRF: vulnerability without CVE")
        title = ((v.get("Title") or {}).get("Value") or "").strip()
        sev = None
        exploited = False
        for t in v.get("Threats") or []:
            val = ((t.get("Description") or {}).get("Value") or "")
            if t.get("Type") == 3:
                cand = normalise_severity(val)
                if severity_rank(cand) > severity_rank(sev):
                    sev = cand
            elif t.get("Type") == 1 and "exploited:yes" in val.replace(" ", "").lower():
                exploited = True
        product_ids = set()
        for ps in v.get("ProductStatuses") or []:
            if ps.get("Type") == 3:
                product_ids.update(str(p) for p in ps.get("ProductID") or [])
        ids_all += len(product_ids)
        ids_missing += sum(1 for p in product_ids if p not in names)
        affected = [Affected(kind="product", vendor="Microsoft", name=names[p]) for p in sorted(product_ids) if p in names]
        desc = ""
        action = None
        noted = False
        for n in v.get("Notes") or []:
            if n.get("Type") == 6 and str(n.get("Title") or "").strip().lower() == "customer action required":
                val = str(n.get("Value") or "").strip().lower()
                action = True if val == "yes" else False if val == "no" else None
                noted = True
            if n.get("Type") == 7 and n.get("Value"):  # product family, e.g. "Microsoft Exchange Server"
                affected.append(Affected(kind="product", vendor="Microsoft", name=n["Value"]))
            if n.get("Type") == 2 and not desc:
                desc = _text(n.get("Value", ""))
        action_notes += noted
        summary = desc[:600]
        if exploited:
            summary = "Microsoft reports this as exploited. " + summary
        out.append(
            Advisory(
                feed=feed_id,
                advisory_id=cve,
                title=f"{cve} {title}",
                summary=summary,
                url=GUIDE_URL.format(cve=cve),
                severity=sev,
                exploited=exploited,
                cves=[cve],
                affected=affected,
                customer_action=action,
            )
        )
    require(not ids_all or ids_missing / ids_all <= MAX_UNRESOLVED_SHARE,
            f"MSRC CVRF: {ids_missing} of {ids_all} product ids are not in the ProductTree (shape changed?)")
    require(not vulns or action_notes / len(vulns) > MIN_ACTION_NOTE_SHARE,
            f"MSRC CVRF: only {action_notes} of {len(vulns)} vulnerabilities carry the Customer Action Required note "
            "(shape changed?)")
    return out


class Msrc(FeedAdapter):
    feed_id = "msrc"
    description = "Microsoft Security Update Guide (CVRF v3.0)"

    def fetch(self, ctx: FetchContext) -> FeedResult:
        hdr = {"Accept": "application/json"}
        data = get_json(ctx, ctx.options.get("url", UPDATES_URL), headers=hdr)
        docs = data.get("value") if isinstance(data, dict) else None
        require(isinstance(docs, list) and len(docs) > 0, "MSRC updates: 'value' missing or empty")
        docs = [d for d in docs if d.get("CvrfUrl") and d.get("InitialReleaseDate")]
        require(len(docs) > 0, "MSRC updates: no entries with CvrfUrl and InitialReleaseDate")
        since = ctx.now - timedelta(days=400 if ctx.full_history else int(ctx.options.get("lookback_days", 45)))

        def initial(d):
            return datetime.fromisoformat(d["InitialReleaseDate"].replace("Z", "+00:00"))

        docs = sorted((d for d in docs if initial(d) >= since), key=initial, reverse=True)
        require(len(docs) > 0, "MSRC updates: no document released within lookback_days")
        by_cve: dict[str, Advisory] = {}
        used = []
        max_docs = max(int(ctx.options.get("max_documents", 4)), 24 if ctx.full_history else 0)
        # Documents past the limit would be cut with no note (M17): raise, as github_advisories does.
        require(len(docs) <= max_docs, f"MSRC updates: {len(docs)} documents in the lookback window, more than "
                                       f"max_documents ({max_docs}); raise max_documents")
        for d in docs:
            fresh = ctx.now - initial(d) < timedelta(days=1)
            for adv in parse_cvrf(get_json(ctx, d["CvrfUrl"], headers=hdr), self.feed_id, allow_empty=fresh):
                by_cve.setdefault(adv.advisory_id, adv)  # newest document wins
            used.append(d.get("ID"))
        return FeedResult(list(by_cve.values()), len(by_cve), [f"documents {', '.join(map(str, used))}"])
