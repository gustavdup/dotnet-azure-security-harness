"""GHCR housekeeping for the harness repo: delete old `ci-<commit>` and `rc-<commit>` images (3.2.0).

The harness repo's gate pushes ghcr.io/<owner>/<repo>:ci-<commit> for every pull request commit
(.github/workflows/gate.yml). Those images are only needed while the pull request is open. The
release build pushes rc-<commit> first and adds the release tag (3.3.0) to the same version only at
the end (.github/workflows/release.yml); an rc-<commit> without a release tag is a build that
stopped before its last step. This module picks the package versions that are safe to delete:

- every tag of the version is ci-<40 hex> or rc-<40 hex> (a version that also carries a release tag
  such as 3.2.0 is never touched: deleting a version deletes all of its tags);
- it has at least one tag (untagged versions may be the platform children of a multi-arch index);
- it is older than min_age_days;
- its digest is not pinned by any release (the digests in the v* tags' workflows).

The protect list fails closed (fix-330 M19): the release tags are read from the clone (--git) and
counted against the v* tags GitHub lists; a tag missing from the clone, a tag that pins no digest,
or a tag list that cannot be read stops the run (exit 2) before anything is listed or deleted.

.github/workflows/ghcr-cleanup.yml only LISTS (packages: read). Deleting is done by the package
admin from a laptop, with their own token (gh auth refresh -s read:packages,delete:packages), so
the repo keeps the Write role on its package: an Admin role would let any branch's workflow delete
a release image (harness/README.md#ghcr-housekeeping).

  python -P -m harnesslib.ghcr --owner OWNER --package NAME --repo OWNER/REPO --git . [--min-age-days 30] [--apply]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

CI_TAG = re.compile(r"^(ci|rc)-[0-9a-f]{40}$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")


def _created(v: dict) -> datetime:
    return datetime.fromisoformat(str(v.get("created_at") or v.get("updated_at")).replace("Z", "+00:00"))


def deletable(versions: list[dict], protected: set[str], now: datetime, min_age_days: int) -> list[dict]:
    """The package versions (GitHub Packages API objects) that may be deleted."""
    out = []
    cutoff = now - timedelta(days=min_age_days)
    for v in versions:
        tags = ((v.get("metadata") or {}).get("container") or {}).get("tags") or []
        digest = str(v.get("name") or "")
        if not tags or not all(CI_TAG.match(str(t)) for t in tags):
            continue
        if not DIGEST.match(digest) or digest in protected:
            continue
        try:
            if _created(v) > cutoff:
                continue
        except (TypeError, ValueError):
            continue  # no readable date: keep it
        out.append(v)
    return out


def release_digests(texts: list[str]) -> set[str]:
    """sha256 digests pinned in release workflow files (HARNESS_IMAGE: ...@sha256:...)."""
    return set(re.findall(r"^\s*HARNESS_IMAGE:.*@(sha256:[0-9a-f]{64})", "\n".join(texts), re.M))


def _git(root: str, *args: str) -> str:
    return subprocess.run(["git", "-C", root, *args], capture_output=True, text=True, check=True).stdout


def tag_pins(root: str) -> dict[str, set[str]]:
    """{v* tag: digests its workflow files pin}, from the clone at root."""
    out: dict[str, set[str]] = {}
    for tag in _git(root, "tag", "--list", "v*").split():
        files = [f for f in _git(root, "ls-tree", "--name-only", f"{tag}^{{commit}}", ".github/workflows/").split()
                 if f.endswith((".yml", ".yaml"))]
        out[tag] = release_digests([_git(root, "show", f"{tag}^{{commit}}:{f}") for f in files])
    return out


def protect_problems(pins: dict[str, set[str]], remote_tags: set[str] | None) -> list[str]:
    """Why the protect list cannot be trusted ([] when it can). remote_tags: the v* tags GitHub
    lists, None when they could not be read."""
    if remote_tags is None:
        return ["could not list the v* tags on GitHub"]
    problems = []
    missing = sorted(remote_tags - set(pins))
    if missing:
        problems.append(f"{len(missing)} v* tag(s) are not in the clone ({', '.join(missing[:5])}): fetch the tags")
    empty = sorted(t for t, d in pins.items() if not d)
    if empty:
        problems.append(f"v* tag(s) pin no image digest ({', '.join(empty[:5])})")
    return problems


def remote_tags(repo: str, token: str) -> set[str] | None:
    tags: set[str] = set()
    page = 1
    while page <= 50:
        code, body, link = _api("GET", f"/repos/{repo}/git/matching-refs/tags/v?per_page=100&page={page}", token)
        if code != 200 or not isinstance(body, list):
            return None
        tags |= {str(r.get("ref", ""))[len("refs/tags/"):] for r in body if isinstance(r, dict)}
        if 'rel="next"' not in link:
            return tags
        page += 1
    return None


def _api(method: str, path: str, token: str):
    req = urllib.request.Request("https://api.github.com" + path, method=method, headers={
        "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310
            body = r.read().decode("utf-8")
            return r.status, (json.loads(body) if body else None), r.headers.get("Link") or ""
    except urllib.error.HTTPError as exc:
        return exc.code, None, ""


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="harnesslib.ghcr")
    ap.add_argument("--owner", required=True)
    ap.add_argument("--package", required=True)
    ap.add_argument("--min-age-days", type=int, default=30)
    ap.add_argument("--repo", required=True, help="OWNER/REPO whose v* tags pin the release images")
    ap.add_argument("--git", required=True, help="a clone of that repo with every v* tag fetched")
    ap.add_argument("--protect", action="append", default=[], help="another digest to keep (repeatable)")
    ap.add_argument("--apply", action="store_true", help="delete; without it, only list")
    a = ap.parse_args(argv)
    if not NAME.match(a.owner) or not NAME.match(a.package) or a.min_age_days < 7 \
            or not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9_.-]+$", a.repo):
        print("owner, package and repo must be plain names; --min-age-days at least 7", file=sys.stderr)
        return 2
    token = (os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or "").strip()
    if not token:
        print("GH_TOKEN is not set", file=sys.stderr)
        return 2
    try:
        pins = tag_pins(a.git)
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"could not read the release tags in {a.git}: {exc}", file=sys.stderr)
        return 2
    problems = protect_problems(pins, remote_tags(a.repo, token))
    if problems:
        print("stopped, nothing listed or deleted: the release digests to protect are not complete: "
              + "; ".join(problems), file=sys.stderr)
        return 2
    protected = {d for d in a.protect if DIGEST.match(d)} | set().union(*pins.values())
    code, owner, _ = _api("GET", f"/users/{a.owner}", token)
    if code != 200 or not isinstance(owner, dict):
        print(f"could not read owner {a.owner}: HTTP {code}", file=sys.stderr)
        return 2
    base = (f"/orgs/{a.owner}" if owner.get("type") == "Organization" else f"/users/{a.owner}") \
        + f"/packages/container/{a.package}/versions"
    versions, page = [], 1
    while page <= 50:
        code, body, link = _api("GET", f"{base}?per_page=100&page={page}", token)
        if code != 200 or not isinstance(body, list):
            print(f"could not list package versions: HTTP {code}", file=sys.stderr)
            return 2
        versions += body
        if 'rel="next"' not in link:
            break
        page += 1
    picks = deletable(versions, protected, datetime.now(timezone.utc), a.min_age_days)
    print(f"{len(versions)} versions, {len(protected)} release digests protected, "
          f"{len(picks)} ci-*/rc-* versions older than {a.min_age_days} days{'' if a.apply else ' (dry run: nothing deleted)'}")
    failed = 0
    for v in picks:
        tags = ",".join(v["metadata"]["container"]["tags"])
        if not a.apply:
            print(f"would delete {v['id']} {v['name']} {tags}")
            continue
        code, _, _ = _api("DELETE", f"{base}/{int(v['id'])}", token)
        ok = code in (200, 204)
        failed += 0 if ok else 1
        print(f"{'deleted' if ok else f'FAILED (HTTP {code})'} {v['id']} {v['name']} {tags}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
