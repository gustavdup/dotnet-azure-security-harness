"""NVD CVE API 2.0. Optional and off by default.

  GET https://services.nvd.nist.gov/rest/json/cves/2.0
      ?virtualMatchString=cpe:2.3:a:<vendor>:<product>
      &lastModStartDate=<ISO>&lastModEndDate=<ISO>
Response: resultsPerPage, startIndex, totalResults, vulnerabilities[{cve:{id,
descriptions[], metrics{cvssMetricV31[{cvssData{baseSeverity}}], ...}}}].
# VERIFY the date format NVD accepts (this sends 2026-12-14T00:00:00.000Z) and
# that the lastMod range stays limited to 120 days. # VERIFY that a wildcard
# part in virtualMatchString (cpe:2.3:*:vendor:product) keeps matching both
# applications and operating systems (FortiOS is an "o" CPE).

NVD asks clients not to poll more often than every 2 hours, so this adapter has
min_interval_minutes = 120 and the runner skips it on runs in between,
whatever the hourly schedule. Without an NVD_API_KEY the public rate limit is
5 requests in 30 seconds, so requests are spaced by request_delay_seconds
(default 6).
Only components with match.cpe entries are queried. NVD does the CPE match
server-side; version ranges in NVD configurations are not evaluated here, so
the version is "not evaluated" (see unknown_version_confidence).
"""
from __future__ import annotations

import time
from datetime import timedelta

from ..models import Advisory, Affected, normalise_severity, severity_rank
from .base import FeedAdapter, FeedResult, FetchContext, get_json, require

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _fmt(dt) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


class Nvd(FeedAdapter):
    feed_id = "nvd"
    description = "NVD CVE API 2.0 (optional)"
    min_interval_minutes = 120

    def fetch(self, ctx: FetchContext) -> FeedResult:
        cpes = sorted({c for comp in ctx.components for c in comp.cpe})
        require(len(cpes) > 0, "nvd: no component has match.cpe")
        lookback = 119 if ctx.full_history else int(ctx.options.get("lookback_days", 7))   # NVD allows 120 days
        delay = float(ctx.options.get("request_delay_seconds", 6))
        max_pages = int(ctx.options.get("max_pages", 5))
        start, end = ctx.now - timedelta(days=lookback), ctx.now
        out: dict[str, Advisory] = {}
        total = 0
        first = True
        for cpe in cpes:
            vendor, product = cpe.split(":", 1)
            index = 0
            for _ in range(max_pages):
                if not first and delay:
                    time.sleep(delay)
                first = False
                params = {
                    "virtualMatchString": f"cpe:2.3:*:{vendor}:{product}",
                    "lastModStartDate": _fmt(start),
                    "lastModEndDate": _fmt(end),
                    "startIndex": index,
                }
                data = get_json(ctx, ctx.options.get("url", URL), params=params)
                require(isinstance(data, dict) and isinstance(data.get("vulnerabilities"), list), "nvd: unexpected response shape")
                # Without totalResults paging would stop after the first page (3.3.0 review M17).
                require(isinstance(data.get("totalResults"), int) and not isinstance(data.get("totalResults"), bool),
                        "nvd: response without totalResults")
                vulns = data["vulnerabilities"]
                total += len(vulns)
                for item in vulns:
                    cve = (item.get("cve") or {})
                    cid = cve.get("id")
                    require(bool(cid), "nvd: entry without cve.id")
                    desc = next((d.get("value", "") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "")
                    sev = None
                    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
                        for mtr in (cve.get("metrics") or {}).get(key) or []:
                            cand = normalise_severity((mtr.get("cvssData") or {}).get("baseSeverity"))
                            if severity_rank(cand) > severity_rank(sev):
                                sev = cand
                    adv = out.setdefault(
                        cid,
                        Advisory(
                            feed=self.feed_id,
                            advisory_id=cid,
                            title=cid,
                            summary=desc[:600],
                            url=f"https://nvd.nist.gov/vuln/detail/{cid}",
                            published=cve.get("published"),
                            severity=sev,
                            cves=[cid],
                            keyword_matching=False,
                        ),
                    )
                    adv.affected.append(Affected(kind="cpe", vendor=vendor, name=product))
                index += int(data.get("resultsPerPage") or len(vulns) or 1)
                if index >= data["totalResults"]:
                    break
            else:
                require(False, f"nvd: more than {max_pages} pages for {cpe}")
        return FeedResult(list(out.values()), total, [f"lookback {lookback} days"])
