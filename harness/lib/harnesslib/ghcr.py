"""GHCR housekeeping for the harness repo: delete old `ci-<commit>` images (3.2.0).

The harness repo's gate pushes ghcr.io/<owner>/<repo>:ci-<commit> for every pull request commit
(.github/workflows/gate.yml). Those images are only needed while the pull request is open. This
module picks the package versions that are safe to delete:

- every tag of the version is ci-<40 hex> (a version that also carries a release tag such as 3.2.0
  is never touched: deleting a version deletes all of its tags);
- it has at least one tag (untagged versions may be the platform children of a multi-arch index);
- it is older than min_age_days;
- its digest is not pinned by any release (the digests in the v* tags' workflows).

Run from .github/workflows/ghcr-cleanup.yml. Without --apply it only lists what it would delete.

  python -m harnesslib.ghcr --owner OWNER --package NAME [--min-age-days 30] [--protect sha256:...] [--apply]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

CI_TAG = re.compile(r"^ci-[0-9a-f]{40}$")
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
    return set(re.findall(r"@(sha256:[0-9a-f]{64})", "\n".join(texts)))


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
    ap.add_argument("--protect", action="append", default=[], help="a digest to keep (repeatable)")
    ap.add_argument("--protect-file", action="append", default=[], help="a file whose @sha256: digests are kept")
    ap.add_argument("--apply", action="store_true", help="delete; without it, only list")
    a = ap.parse_args(argv)
    if not NAME.match(a.owner) or not NAME.match(a.package) or a.min_age_days < 7:
        print("owner and package must be plain names; --min-age-days at least 7", file=sys.stderr)
        return 2
    token = (os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or "").strip()
    if not token:
        print("GH_TOKEN is not set", file=sys.stderr)
        return 2
    protected = {d for d in a.protect if DIGEST.match(d)}
    for f in a.protect_file:
        with open(f, encoding="utf-8") as fh:
            protected |= release_digests([fh.read()])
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
          f"{len(picks)} ci-* versions older than {a.min_age_days} days{'' if a.apply else ' (dry run: nothing deleted)'}")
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
