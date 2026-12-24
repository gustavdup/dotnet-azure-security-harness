"""Links and Azure scopes come from where the harness runs, never from a hard-coded repo.

Every link the harness builds (PR comment, Teams cards, reports, Grafana data links) uses
GITHUB_SERVER_URL and GITHUB_REPOSITORY, or the `repo` column of each dashboard row. Azure
scopes come from the deploying subscription and the configured resource group. A copy of the
harness in another repo must therefore contain no owner/repo, subscription id or resource group
of the repo it was built in.

Scanned: code, config, workflows and the generated dashboard under `.github/` and `harness/`.
The owner/repo checks also scan Markdown there and the top-level README.md: docs use OWNER/REPO
placeholders. Exempt: test fixtures, and lines marked `# TEST REPO` (sample-repo test values).
Subscription ids and resource groups are checked in code and config only (docs name examples).

Alert contacts are always asked for at setup (harness/azure/setup.sh writes them to the ignored
setup.env), never shipped: no phone number (countrycode:number or +digits) and no e-mail address
other than placeholders anywhere under .github/ and harness/, Markdown included.
"""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCAN_DIRS = (".github", "harness")
SUFFIXES = {".py", ".yml", ".yaml", ".json", ".sh", ".bicep", ".toml", ".html", ".in", ".txt", ".example", ".kql"}
SKIP_PARTS = {"fixtures", "__pycache__", ".pytest_cache", ".venv", "node_modules", "out"}
THIS = Path(__file__).resolve()

# github.com/<owner>/... that may appear: third-party tools, feeds and APIs, and placeholders.
# For API paths (api.github.com/repos/<owner>/...) the owner is the segment after the prefix.
API_PREFIXES = {"repos", "orgs", "users"}
ALLOWED_GITHUB_OWNERS = {
    "advisories", "apps", "settings", "login", "marketplace",
    "actions", "github", "dependabot", "dotnet", "aspnetboilerplate", "gitleaks", "zricethezav",
    "rhysd", "semgrep", "returntocorp", "bridgecrewio", "azure", "microsoft", "advisory-database", "anchore",
    "o", "org", "owner", "example-owner", "OWNER", "example",
}
# docs.github.com/<lang>/... is GitHub's documentation, not a repo.
GITHUB_URL = re.compile(r"(?<!docs\.)github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)")


def _owner(o: str, r: str) -> str:
    return r if o in API_PREFIXES else o
GUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
SUBSCRIPTION = re.compile(r"(?i)(subscriptions/|subscription[\w-]*[\"' :=]+)(" + GUID + ")")
ZERO_GUID = "00000000-0000-0000-0000-000000000000"
# Resource group names are parameters. `rg-harness` is the documented default; any other
# literal rg-... name is a real resource group leaking in.
RESOURCE_GROUP = re.compile(r"\brg-[A-Za-z0-9_.()-]+")
ALLOWED_RG = {"rg-harness"}


def _files():
    for d in SCAN_DIRS:
        for p in sorted((ROOT / d).rglob("*")):
            if not p.is_file() or p.resolve() == THIS:
                continue
            if SKIP_PARTS & set(p.relative_to(ROOT).parts):
                continue
            if p.suffix in SUFFIXES or p.name in {"repo-baseline", "CODEOWNERS"}:
                yield p


def _lines():
    for p in _files():
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for n, line in enumerate(text.splitlines(), 1):
            if "# TEST REPO" in line or line.rstrip().endswith("# harness-image"):
                continue  # test values, and the release pin of this repo's own image (pin-image.sh)
            yield f"{p.relative_to(ROOT)}:{n}", line


MD_EXTRA = ("README.md",)  # top-level Markdown outside SCAN_DIRS


def _md_lines():
    """Markdown under SCAN_DIRS plus the top-level README, with the same exemptions as _lines()."""
    files = [ROOT / f for f in MD_EXTRA if (ROOT / f).is_file()]
    for d in SCAN_DIRS:
        files += [p for p in sorted((ROOT / d).rglob("*.md"))
                  if p.is_file() and not SKIP_PARTS & set(p.relative_to(ROOT).parts)]
    for p in files:
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for n, line in enumerate(text.splitlines(), 1):
            if "# TEST REPO" in line:
                continue
            yield f"{p.relative_to(ROOT)}:{n}", line


def _owner_repo_lines():
    yield from _lines()
    yield from _md_lines()


def _this_repo() -> tuple[str, str] | None:
    """owner, repo of the checkout: GITHUB_REPOSITORY in CI, else the origin remote."""
    slug = os.environ.get("GITHUB_REPOSITORY", "")
    if not slug:
        try:
            url = subprocess.run(["git", "-C", str(ROOT), "remote", "get-url", "origin"],
                                 capture_output=True, text=True, timeout=10).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            url = ""
        slug = _slug_from_remote(url)
    owner, _, repo = slug.partition("/")
    return (owner, repo) if owner and repo else None


# FIX10-9: only a github.com remote names the repo. A clone of a local mirror (origin ../harness) or
# another host gives nothing to compare against, never owner "..".
_GITHUB_REMOTE = re.compile(r"^(?:https://|ssh://git@|git@)github\.com[:/]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")


def _slug_from_remote(url: str) -> str:
    m = _GITHUB_REMOTE.match(url.strip())
    return f"{m.group(1)}/{m.group(2)}" if m and m.group(1) not in (".", "..") else ""


@pytest.mark.parametrize("url, slug", [
    ("https://github.com/acme/harness.git", "acme/harness"), ("https://github.com/acme/harness", "acme/harness"),
    ("git@github.com:acme/harness.git", "acme/harness"), ("ssh://git@github.com/acme/harness.git", "acme/harness"),
    ("../harness", ""), ("/srv/mirror/acme/harness.git", ""), ("file:///srv/acme/harness", ""),
    ("https://example.org/acme/harness.git", ""), ("", ""),
])
def test_the_repo_slug_comes_from_a_github_remote_only(url, slug):
    assert _slug_from_remote(url) == slug


def test_no_github_owner_repo_urls():
    bad = [f"{where}: github.com/{o}/{r}" for where, line in _owner_repo_lines()
           for o, r in GITHUB_URL.findall(line) if _owner(o, r) not in ALLOWED_GITHUB_OWNERS]
    assert not bad, "hard-coded GitHub repo URL (build it from GITHUB_SERVER_URL/GITHUB_REPOSITORY):\n" + "\n".join(bad)


def test_no_reference_to_the_repo_it_runs_in():
    me = _this_repo()
    if me is None:
        return  # no remote and no GITHUB_REPOSITORY: nothing to compare against
    owner, repo = me
    slug = re.compile(re.escape(f"{owner}/{repo}"), re.I)
    word = re.compile(r"(?<![A-Za-z0-9_.-])@?" + re.escape(owner) + r"(?![A-Za-z0-9_-])", re.I)
    bad = [where for where, line in _owner_repo_lines() if slug.search(line) or word.search(line)]
    assert not bad, f"the owner or repo of this checkout is hard-coded (mark sample-repo test values # TEST REPO):\n" + "\n".join(bad)


def test_no_subscription_id_or_resource_group():
    bad = []
    for where, line in _lines():
        bad += [f"{where}: subscription id" for _, g in SUBSCRIPTION.findall(line) if g != ZERO_GUID]
        bad += [f"{where}: {rg}" for rg in RESOURCE_GROUP.findall(line) if rg not in ALLOWED_RG]
    assert not bad, "hard-coded Azure subscription id or resource group (use parameters):\n" + "\n".join(bad)


PHONE = re.compile(r"(?<![\w:.-])(?:\+\d[\d ()-]{7,}\d|\d{1,3}:\d{6,14})(?![\w:])")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})")
PLACEHOLDER_MAIL_DOMAINS = ("example.com", "example.org", "example.net", "example.invalid", "example", "invalid", "test",
                            "users.noreply.github.com", "noreply.github.com", "anthropic.com")


def _all_lines():
    """Like _lines(), plus Markdown: contacts must not appear in docs either."""
    for d in SCAN_DIRS:
        for p in sorted((ROOT / d).rglob("*")):
            if not p.is_file() or p.resolve() == THIS or SKIP_PARTS & set(p.relative_to(ROOT).parts):
                continue
            if p.suffix not in SUFFIXES | {".md"} and p.name not in {"repo-baseline", "CODEOWNERS"}:
                continue
            try:
                text = p.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            for n, line in enumerate(text.splitlines(), 1):
                yield f"{p.relative_to(ROOT)}:{n}", line


def _placeholder_mail(domain: str) -> bool:
    d = domain.lower()
    return any(d == p or d.endswith("." + p) for p in PLACEHOLDER_MAIL_DOMAINS)


def test_no_phone_numbers_or_real_email_addresses():
    bad = []
    for where, line in _all_lines():
        bad += [f"{where}: phone number" for _ in PHONE.findall(line)]
        bad += [f"{where}: e-mail at {d}" for d in EMAIL.findall(line) if not _placeholder_mail(d)]
    assert not bad, "alert contacts are asked for at setup, never committed:\n" + "\n".join(bad)


def test_the_scan_sees_the_files_that_matter():
    seen = {str(p.relative_to(ROOT)) for p in _files()}
    for must in (".github/workflows/pr-gate.yml", "harness/config/checks.yml", "harness/lib/harnesslib/prcomment.py",
                 "harness/azure/dashboards/action-needed.json", "harness/azure/core/results.bicep"):
        assert must in seen, must
    md = {w.split(":", 1)[0] for w, _ in _md_lines()}
    for must in ("README.md", "harness/README.md", "harness/docs/SETUP-GUIDE.md", "harness/CHANGELOG.md",
                 "harness/github/repo-baseline/VERIFY-SAMPLE.md"):
        assert must in md, must


def test_the_patterns_catch_what_they_should():
    o, r = "acme" + "-corp", "web" + "-app"  # built at run time so this file never matches itself
    assert GITHUB_URL.findall(f"see https://github.com/{o}/{r}/blob/main/x") == [(o, r)]
    assert _owner(*GITHUB_URL.findall(f"https://api.github.com/repos/{o}/{r}/pulls")[0]) == o
    assert _owner(*GITHUB_URL.findall("https://api.github.com/repos/dotnet/core")[0]) in ALLOWED_GITHUB_OWNERS
    assert not GITHUB_URL.findall("https://docs.github.com/en/code-security/x")
    guid = "1234abcd-" + "12ab-34cd-56ef-" + "1234567890ab"
    assert SUBSCRIPTION.search(f"/subscriptions/{guid}/resourceGroups/x")
    assert SUBSCRIPTION.search(f'"subscription": "{guid}"') and SUBSCRIPTION.search(f"subscriptionId: '{guid}'")
    assert SUBSCRIPTION.search(f"/subscriptions/{ZERO_GUID}").group(2) == ZERO_GUID  # the placeholder, filtered out
    assert RESOURCE_GROUP.findall("rg-" + "prod-west") == ["rg-prod-west"]
    num = "44" + ":" + "8" + "4" * 8
    assert PHONE.findall(f"PAGE_SMS='{num}'") and PHONE.findall("call +" + "1 555 010 9999")
    assert not PHONE.findall("44:XXXXXXXXX") and not PHONE.findall("12:30") and not PHONE.findall("sha256:" + "1" * 12)
    assert EMAIL.findall("ops" + "@" + "acme.co.uk") == ["acme.co.uk"] and not _placeholder_mail("acme.co.uk")
    assert _placeholder_mail("example.invalid") and _placeholder_mail("users.noreply.github.com")
