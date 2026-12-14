"""Links and Azure scopes come from where the harness runs, never from a hard-coded repo.

Every link the harness builds (PR comment, Teams cards, reports, Grafana data links) uses
GITHUB_SERVER_URL and GITHUB_REPOSITORY, or the `repo` column of each dashboard row. Azure
scopes come from the deploying subscription and the configured resource group. A copy of the
harness in another repo must therefore contain no owner/repo, subscription id or resource group
of the repo it was built in.

Scanned: code, config, workflows and the generated dashboard under `.github/` and `harness/`.
Exempt: Markdown docs, test fixtures, and lines marked `# TEST REPO` (sample-repo test values).
"""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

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
    "rhysd", "semgrep", "returntocorp", "bridgecrewio", "azure", "microsoft", "advisory-database",
    "o", "org", "owner", "example-owner", "OWNER", "example",
}
GITHUB_URL = re.compile(r"github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)")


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
            if "# TEST REPO" in line:
                continue
            yield f"{p.relative_to(ROOT)}:{n}", line


def _this_repo() -> tuple[str, str] | None:
    """owner, repo of the checkout: GITHUB_REPOSITORY in CI, else the origin remote."""
    slug = os.environ.get("GITHUB_REPOSITORY", "")
    if not slug:
        try:
            url = subprocess.run(["git", "-C", str(ROOT), "remote", "get-url", "origin"],
                                 capture_output=True, text=True, timeout=10).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            url = ""
        m = re.search(r"[:/]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?$", url)
        slug = f"{m.group(1)}/{m.group(2)}" if m else ""
    owner, _, repo = slug.partition("/")
    return (owner, repo) if owner and repo else None


def test_no_github_owner_repo_urls():
    bad = [f"{where}: github.com/{o}/{r}" for where, line in _lines()
           for o, r in GITHUB_URL.findall(line) if _owner(o, r) not in ALLOWED_GITHUB_OWNERS]
    assert not bad, "hard-coded GitHub repo URL (build it from GITHUB_SERVER_URL/GITHUB_REPOSITORY):\n" + "\n".join(bad)


def test_no_reference_to_the_repo_it_runs_in():
    me = _this_repo()
    if me is None:
        return  # no remote and no GITHUB_REPOSITORY: nothing to compare against
    owner, repo = me
    slug = re.compile(re.escape(f"{owner}/{repo}"), re.I)
    word = re.compile(r"(?<![A-Za-z0-9_.-])@?" + re.escape(owner) + r"(?![A-Za-z0-9_-])", re.I)
    bad = [where for where, line in _lines() if slug.search(line) or word.search(line)]
    assert not bad, f"the owner or repo of this checkout is hard-coded (mark sample-repo test values # TEST REPO):\n" + "\n".join(bad)


def test_no_subscription_id_or_resource_group():
    bad = []
    for where, line in _lines():
        bad += [f"{where}: subscription id" for _, g in SUBSCRIPTION.findall(line) if g != ZERO_GUID]
        bad += [f"{where}: {rg}" for rg in RESOURCE_GROUP.findall(line) if rg not in ALLOWED_RG]
    assert not bad, "hard-coded Azure subscription id or resource group (use parameters):\n" + "\n".join(bad)


def test_the_scan_sees_the_files_that_matter():
    seen = {str(p.relative_to(ROOT)) for p in _files()}
    for must in (".github/workflows/pr-gate.yml", "harness/config/checks.yml", "harness/harnesslib/prcomment.py",
                 "harness/azure/grafana/dashboard.json", "harness/azure/main.bicep"):
        assert must in seen, must


def test_the_patterns_catch_what_they_should():
    o, r = "acme" + "-corp", "web" + "-app"  # built at run time so this file never matches itself
    assert GITHUB_URL.findall(f"see https://github.com/{o}/{r}/blob/main/x") == [(o, r)]
    assert _owner(*GITHUB_URL.findall(f"https://api.github.com/repos/{o}/{r}/pulls")[0]) == o
    assert _owner(*GITHUB_URL.findall("https://api.github.com/repos/dotnet/core")[0]) in ALLOWED_GITHUB_OWNERS
    guid = "1234abcd-" + "12ab-34cd-56ef-" + "1234567890ab"
    assert SUBSCRIPTION.search(f"/subscriptions/{guid}/resourceGroups/x")
    assert SUBSCRIPTION.search(f'"subscription": "{guid}"') and SUBSCRIPTION.search(f"subscriptionId: '{guid}'")
    assert SUBSCRIPTION.search(f"/subscriptions/{ZERO_GUID}").group(2) == ZERO_GUID  # the placeholder, filtered out
    assert RESOURCE_GROUP.findall("rg-" + "prod-west") == ["rg-prod-west"]
