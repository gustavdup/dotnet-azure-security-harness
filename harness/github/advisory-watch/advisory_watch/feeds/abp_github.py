"""ASP.NET Boilerplate: GitHub repository security advisories and releases.

Checked 14 Dec 2026:
- GET https://api.github.com/repos/aspnetboilerplate/aspnetboilerplate/security-advisories
  returns [] (no published repository advisories). An empty list is valid; any
  other shape is ERROR. Entries, when present, follow the GitHub repository
  advisory format: ghsa_id, cve_id, summary, severity, html_url, published_at,
  vulnerabilities[{package{ecosystem,name}, vulnerable_version_range}].
- https://github.com/aspnetboilerplate/aspnetboilerplate/releases.atom is an
  Atom feed of releases (title = tag, content = HTML release notes). It costs
  no API quota.

A release is not an advisory. A release is reported only when its notes use
security words (see SECURITY_WORDS), always at low confidence, so it goes to
Teams and never pages. Releases at or below the manifest version are skipped.
ASP.NET Zero is a commercial product with a private repo and no public
advisory feed. # VERIFY with the ASP.NET Zero licence holder how they are told
about security fixes.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from html import unescape

from ..http import FeedError
from ..models import Advisory, Affected, normalise_severity
from .base import FeedAdapter, FeedResult, FetchContext, cves_in, get_json, require

ADVISORIES_URL = "https://api.github.com/repos/{repo}/security-advisories"
RELEASES_ATOM = "https://github.com/{repo}/releases.atom"
ATOM = "{http://www.w3.org/2005/Atom}"
SECURITY_WORDS = re.compile(
    r"\b(security|vulnerab\w*|CVE-\d{4}-\d+|GHSA-[\w-]+|XSS|CSRF|injection|harden\w*|exploit\w*|"
    r"authori[sz]ation bypass|authentication bypass|sanitiz\w*|sanitis\w*|open redirect)\b",
    re.IGNORECASE,
)
_TAGS = re.compile(r"<[^>]+>")


def _text(html: str) -> str:
    return re.sub(r"\s+", " ", _TAGS.sub(" ", unescape(html or ""))).strip()


class AbpGithub(FeedAdapter):
    feed_id = "abp_github"
    description = "ASP.NET Boilerplate repository advisories and releases"

    def fetch(self, ctx: FetchContext) -> FeedResult:
        repos = ctx.options.get("repos") or ["aspnetboilerplate/aspnetboilerplate"]
        out: list[Advisory] = []
        total = 0
        manifest_pkgs = {str(p.get("name") or "").lower() for c in ctx.components for p in c.packages}
        for repo in repos:
            advs = get_json(ctx, ADVISORIES_URL.format(repo=repo), params={"per_page": 100, "state": "published"})
            require(isinstance(advs, list), f"{repo} security-advisories: expected a list")
            total += len(advs)
            for a in advs:
                require(isinstance(a, dict) and a.get("ghsa_id"), f"{repo} security-advisories: entry without ghsa_id")
                affected = [Affected(kind="repo", name=repo)]
                for v in a.get("vulnerabilities") or []:
                    pkg = v.get("package") or {}
                    if pkg.get("name"):
                        affected.append(
                            Affected(kind="package", ecosystem=pkg.get("ecosystem"), name=pkg["name"], version_range=v.get("vulnerable_version_range"))
                        )
                out.append(
                    Advisory(
                        feed=self.feed_id,
                        advisory_id=a["ghsa_id"],
                        title=f"{a['ghsa_id']} {a.get('summary', '')}".strip(),
                        summary=(a.get("description") or "")[:600],
                        url=a.get("html_url", ""),
                        published=a.get("published_at"),
                        severity=normalise_severity(a.get("severity")),
                        cves=[a["cve_id"]] if a.get("cve_id") else [],
                        # The repo entry has no range, so drop it only when a listed package is one the
                        # manifest names (that package's range then decides); otherwise an advisory of
                        # the very repo a component names would match only by keyword (3.3.0 review M17).
                        affected=affected[1:] if any(
                            x.kind == "package" and (x.name or "").lower() in manifest_pkgs for x in affected[1:]) else affected,
                    )
                )
            r = ctx.http.get(RELEASES_ATOM.format(repo=repo))
            try:
                root = ET.fromstring(r.text)
            except ET.ParseError as exc:
                raise FeedError(f"{repo} releases.atom: not valid XML ({exc})") from exc
            require(root.tag == f"{ATOM}feed", f"{repo} releases.atom: not an Atom feed")
            entries = root.findall(f"{ATOM}entry")
            require(len(entries) > 0, f"{repo} releases.atom: no entries")
            total += len(entries)
            for e in entries:
                tag = (e.findtext(f"{ATOM}title") or "").strip()
                require(tag != "", f"{repo} releases.atom: entry without title")
                notes = _text(e.findtext(f"{ATOM}content") or "")
                hits = sorted({m.group(0).lower() for m in SECURITY_WORDS.finditer(notes)})
                if not hits:
                    continue
                link = e.find(f"{ATOM}link")
                ver = tag.lstrip("vV")
                out.append(
                    Advisory(
                        feed=self.feed_id,
                        advisory_id=f"{repo}@{tag}",
                        title=f"ASP.NET Boilerplate release {tag} mentions security fixes",
                        summary=f"Release notes mention: {', '.join(hits)}. {notes[:500]}",
                        url=link.get("href") if link is not None else "",
                        published=e.findtext(f"{ATOM}updated"),
                        severity="medium",
                        cves=cves_in(notes),
                        affected=[Affected(kind="repo", name=repo, version_range=f"<{ver}")],
                        keyword_matching=False,
                        max_confidence="low",
                    )
                )
        return FeedResult(out, total)
