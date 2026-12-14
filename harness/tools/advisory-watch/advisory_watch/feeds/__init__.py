"""Feed registry. To add a feed, write a FeedAdapter subclass and list it here."""
from __future__ import annotations

from .abp_github import AbpGithub
from .base import FeedAdapter, FeedResult, FetchContext
from .cisa_kev import CisaKev
from .dotnet import DotnetAnnouncements, DotnetReleases
from .fortinet_psirt import FortinetPsirt
from .github_advisories import GithubAdvisories
from .msrc import Msrc
from .nvd import Nvd

REGISTRY: dict[str, type[FeedAdapter]] = {
    cls.feed_id: cls
    for cls in (CisaKev, FortinetPsirt, Msrc, DotnetAnnouncements, DotnetReleases, AbpGithub, GithubAdvisories, Nvd)
}

__all__ = ["REGISTRY", "FeedAdapter", "FeedResult", "FetchContext"]
