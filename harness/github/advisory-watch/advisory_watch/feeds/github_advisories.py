"""GitHub Advisory Database (global advisories API), filtered to manifest packages.

Checked 14 Dec 2026, works unauthenticated (60 requests an hour; a token
raises this, and the workflow passes the job's own github.token):
  GET https://api.github.com/advisories?ecosystem=nuget&affects=a,b&updated=>=YYYY-MM-DD&per_page=100
Each advisory has ghsa_id, cve_id, summary, description, severity (critical,
high, medium, low; "moderate" is mapped to medium), html_url, published_at,
updated_at and vulnerabilities[{package{ecosystem,name},
vulnerable_version_range, first_patched_version}].

Notes:
- The "affects" filter returns every advisory that affects any listed package,
  and each advisory lists all its packages, so matching is redone locally.
- The "updated" filter narrows the query to a lookback window (default 30
  days); it was seen to work on 14 Dec 2026. # VERIFY the filter syntax stays
  supported, since GitHub documents it as a search-style date range.
- Results are paged through the Link header. Hitting max_pages while a next
  page still exists is ERROR, never a silent truncation.
- This overlaps with Dependabot for packages in the repo. The point here is the
  packages Dependabot cannot see, such as the per-RID runtime packs that App
  Service supplies.
"""
from __future__ import annotations

import re
from datetime import timedelta

from ..http import FeedError
from ..models import Advisory, Affected, normalise_severity
from .base import FeedAdapter, FeedResult, FetchContext, require

URL = "https://api.github.com/advisories"
_NEXT = re.compile(r'<([^>]+)>;\s*rel="next"')


class GithubAdvisories(FeedAdapter):
    feed_id = "github_advisories"
    description = "GitHub Advisory Database, manifest packages only"

    def fetch(self, ctx: FetchContext) -> FeedResult:
        by_eco: dict[str, set[str]] = {}
        for c in ctx.components:
            for p in c.packages:
                by_eco.setdefault(str(p["ecosystem"]).lower(), set()).add(str(p["name"]))
        require(len(by_eco) > 0, "github_advisories: no packages in the manifest")
        lookback = int(ctx.options.get("lookback_days", 30))
        max_pages = int(ctx.options.get("max_pages", 10)) * (5 if ctx.full_history else 1)
        since = (ctx.now - timedelta(days=lookback)).strftime("%Y-%m-%d")
        seen: dict[str, Advisory] = {}
        total = 0
        for eco, names in sorted(by_eco.items()):
            url = ctx.options.get("url", URL)
            params = {"ecosystem": eco, "affects": ",".join(sorted(names)), "per_page": 100}
            if not ctx.full_history:
                params["updated"] = f">={since}"
            pages = 0
            while url:
                if pages >= max_pages:
                    raise FeedError(f"github_advisories: more than {max_pages} pages for {eco}; raise max_pages or shorten lookback_days")
                r = ctx.http.get(url, params=params)
                params = None  # the next link already carries the query
                data = r.json()
                require(isinstance(data, list), "github_advisories: expected a list")
                pages += 1
                total += len(data)
                for a in data:
                    require(isinstance(a, dict) and a.get("ghsa_id"), "github_advisories: entry without ghsa_id")
                    affected = []
                    for v in a.get("vulnerabilities") or []:
                        pkg = v.get("package") or {}
                        if pkg.get("name"):
                            affected.append(
                                Affected(kind="package", ecosystem=pkg.get("ecosystem"), name=pkg["name"], version_range=v.get("vulnerable_version_range"))
                            )
                    seen[a["ghsa_id"]] = Advisory(
                        feed=self.feed_id,
                        advisory_id=a["ghsa_id"],
                        title=f"{a['ghsa_id']} {a.get('summary', '')}".strip(),
                        summary=(a.get("description") or "")[:600],
                        url=a.get("html_url", ""),
                        published=a.get("published_at"),
                        severity=normalise_severity(a.get("severity")),
                        cves=[a["cve_id"]] if a.get("cve_id") else [],
                        affected=affected,
                        keyword_matching=False,  # package data is exact; keywords only add noise
                    )
                m = _NEXT.search(r.headers.get("link", ""))
                url = m.group(1) if m else None
        return FeedResult(list(seen.values()), total, ["full history (manifest changed)" if ctx.full_history else f"lookback {lookback} days"])
