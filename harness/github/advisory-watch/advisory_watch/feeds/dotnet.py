""".NET security sources: dotnet/announcements issues and per-channel releases.json.

dotnet/announcements (checked 14 Dec 2026): issues.atom returns HTTP 406, so
the REST issues API is polled instead:
  GET https://api.github.com/repos/dotnet/announcements/issues?labels=Security&state=all
Security issues carry labels such as "Security", "Patch-Tuesday", ".NET 10.0".
A channel label is turned into an Affected(kind="channel"). An issue that names
other channels only is not keyword-matched, to avoid .NET 8/9 noise.

Release metadata (checked 14 Dec 2026):
  https://builds.dotnet.microsoft.com/dotnet/release-metadata/<channel>/releases.json
Top level has channel-version, latest-release, latest-release-security,
support-phase, eol-date and releases[]. Each release has release-version,
release-date, security (bool), cve-list[{cve-id, cve-url}], release-notes.
The same security flag also appears per channel in releases-index.json.
A security release is reported as affecting [channel.0, release-version), so a
manifest version at or above the release is not matched.
"""
from __future__ import annotations

import re

from ..models import Advisory, Affected
from .base import CVE_RE, FeedAdapter, FeedResult, FetchContext, get_json, require

ANNOUNCEMENTS_URL = "https://api.github.com/repos/dotnet/announcements/issues"
RELEASES_URL = "https://builds.dotnet.microsoft.com/dotnet/release-metadata/{channel}/releases.json"
_CHANNEL_LABEL = re.compile(r"^\.NET (\d+\.\d+)$")


class DotnetAnnouncements(FeedAdapter):
    feed_id = "dotnet_announcements"
    description = "dotnet/announcements security issues"

    def fetch(self, ctx: FetchContext) -> FeedResult:
        per_page = 100 if ctx.full_history else int(ctx.options.get("per_page", 50))
        params = {"labels": "Security", "state": "all", "per_page": per_page, "sort": "created", "direction": "desc"}
        issues = get_json(ctx, ctx.options.get("url", ANNOUNCEMENTS_URL), params=params)
        require(isinstance(issues, list) and len(issues) > 0, "dotnet/announcements: expected a non-empty list of issues")
        out = []
        for i in issues:
            require(isinstance(i, dict) and "number" in i and "title" in i, "dotnet/announcements: unexpected issue shape")
            if "pull_request" in i:
                continue
            labels = [l.get("name", "") for l in i.get("labels") or []]
            channels = [m.group(1) for m in (_CHANNEL_LABEL.match(l) for l in labels) if m]
            title = i["title"]
            cve = CVE_RE.search(title)
            body = (i.get("body") or "").strip()
            out.append(
                Advisory(
                    feed=self.feed_id,
                    advisory_id=cve.group(0).upper() if cve else f"dotnet-announcements-{i['number']}",
                    title=title,
                    summary=re.sub(r"\s+", " ", body)[:600],
                    url=i.get("html_url", ""),
                    published=i.get("created_at"),
                    cves=[cve.group(0).upper()] if cve else [],
                    affected=[Affected(kind="channel", name=c) for c in channels],
                    keyword_matching=not channels,
                )
            )
        return FeedResult(out, len(issues))


class DotnetReleases(FeedAdapter):
    feed_id = "dotnet_releases"
    description = ".NET release metadata security flag (releases.json per channel)"
    match_field = "dotnet_channel"

    def fetch(self, ctx: FetchContext) -> FeedResult:
        channels = sorted({c.dotnet_channel for c in ctx.components if c.dotnet_channel})
        require(len(channels) > 0, "dotnet_releases: no component has match.dotnet_channel")
        severity = ctx.options.get("severity", "high")
        out = []
        total = 0
        notes = []
        for ch in channels:
            data = get_json(ctx, ctx.options.get("url", RELEASES_URL).format(channel=ch))
            require(isinstance(data, dict) and isinstance(data.get("releases"), list) and data["releases"], f"releases.json {ch}: no releases")
            require(str(data.get("channel-version")) == ch, f"releases.json {ch}: channel-version is {data.get('channel-version')}")
            notes.append(f"{ch}: latest {data.get('latest-release')} security={data.get('latest-release-security')} support={data.get('support-phase')}")
            for rel in data["releases"]:
                total += 1
                ver = rel.get("release-version")
                require(bool(ver), f"releases.json {ch}: release without release-version")
                if rel.get("security") is not True:
                    continue
                cves = [c.get("cve-id") for c in rel.get("cve-list") or [] if c.get("cve-id")]
                out.append(
                    Advisory(
                        feed=self.feed_id,
                        advisory_id=f"dotnet-{ver}",
                        title=f".NET {ver} security release ({len(cves)} CVEs)",
                        summary=f"Released {rel.get('release-date')}. Update the runtime to {ver} or later. CVEs: {', '.join(cves) or 'none listed'}.",
                        url=rel.get("release-notes") or "",
                        published=rel.get("release-date"),
                        severity=severity,
                        cves=cves,
                        affected=[Affected(kind="channel", name=ch, version_range=f">={ch}.0, <{ver}")],
                        keyword_matching=False,
                    )
                )
        return FeedResult(out, total, notes)
