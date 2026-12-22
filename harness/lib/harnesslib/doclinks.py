"""Every repo file and Markdown anchor that harness output links to, in one place.

Used by the PR comment (prcomment.py) and the Grafana dashboard generator
(harness/azure/dashboards/build_dashboard.py). Links are built from the repo the harness runs in
(GITHUB_SERVER_URL and GITHUB_REPOSITORY, or a dashboard row's `repo`) and point at HEAD, the
default branch, never at a row's commit: old rows carry commits from before a file moved, and a
link must not 404. harness/tests/test_doclinks.py checks that every path exists and every anchor
is a heading or an explicit <a id="..."> in its file.
"""
from __future__ import annotations

import re

README = "harness/README.md"
USING = "harness/docs/USING.md"  # the usage half of the Setup and usage guide, for product-repo developers
REF = "HEAD"

LINKS: dict[str, tuple[str, str]] = {
    "reading-the-results": (README, "reading-the-results"),
    "suppressions-guide": (README, "suppressions"),
    "rollout-dates": (README, "rollout-dates"),
    "response-cards": (README, "response-cards"),
    # The Setup and usage guide (USING.md): what the pull request comment and the report link to, so a
    # developer in a product repo reaches the guide at the harness release that ran.
    "guide-verdict": (USING, "reading-a-verdict-and-the-report"),
    "guide-fixing": (USING, "fixing-a-finding"),
    "guide-false-positive": (USING, "handling-a-false-positive-the-suppression-lifecycle"),
    "guide-cards": (USING, "5-response-cards"),
    # Settings files: the product repo's own copy in its settings folder (default .harness). The
    # harness repo has .harness/suppressions.yml too, so the link also resolves here. updates.yml
    # stays on the harness default: the harness repo has no .harness/updates.yml to link to.
    "suppressions-file": (".harness/suppressions.yml", ""),
    "updates-file": ("harness/config/updates.yml", ""),
    "versions-file": ("harness/versions.yml", ""),
    "changelog": ("harness/CHANGELOG.md", ""),
}


def path(key: str) -> str:
    """Repo-relative path with its anchor, for example harness/README.md#rollout-dates."""
    file, anchor = LINKS[key]
    return f"{file}#{anchor}" if anchor else file


def url(key: str, server: str, repo: str) -> str:
    """Full link into the repo at the default branch; the bare path when the repo is unknown."""
    return f"{server.rstrip('/')}/{repo}/blob/{REF}/{path(key)}" if repo else path(key)


def harness_url(key: str, server: str, source: str, version: str, repo: str = "") -> str:
    """Link into the harness's own docs (harness/README.md and so on) at the release that ran: the
    harness source repo (owner/name, from the verdict) at tag v<version>. A product repo has no
    harness/README.md of its own, so a link into it would 404. In the harness repo itself
    (source == repo), or without a release version, it is url() at HEAD."""
    src = str(source or "").strip()
    if (re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", src) and re.fullmatch(r"\d+\.\d+\.\d+(?:-beta\.[1-9]\d*)?", str(version or ""))
            and src.lower() != str(repo or "").lower()):
        return f"{server.rstrip('/')}/{src}/blob/v{version}/{path(key)}"
    return url(key, server, repo)
