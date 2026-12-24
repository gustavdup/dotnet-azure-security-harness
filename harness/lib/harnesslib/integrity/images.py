"""The sentinel's own reader for the scanner images it runs (round 13, I1).

The sentinel used to ask the core CLI (`python -m harnesslib image-sources` and `image-pins`) with
GH_TOKEN in the step. That imports most of the core, and much of it is not a lock path. This module
reads only the base branch's three scanner Dockerfiles (lock paths) and needs nothing else:
- each `harness/images/<tool>/Dockerfile` must be exactly one `FROM image:tag@sha256:<64 hex>` line;
- the mirror is `ghcr.io/<owner>/<repo>/scanners/<tool>:<tag>@sha256:<same digest>` (as
  mirror-scanners.yml copies it); the fallback is the Docker Hub pin with the same digest.
A test checks that it agrees with harnesslib.versions on the real tree."""
from __future__ import annotations

import re
from pathlib import Path

TOOLS = {"gitleaks": "GITLEAKS_IMAGE", "semgrep": "SEMGREP_IMAGE", "checkov": "CHECKOV_IMAGE"}
FROM = re.compile(r"^FROM\s+(?P<ref>(?P<image>[a-z0-9][a-z0-9._/-]*(?::\d+)?/?[a-z0-9._/-]*):(?P<tag>[A-Za-z0-9._-]+)"
                  r"@sha256:(?P<digest>[0-9a-f]{64}))\s*$")
SOURCE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?/[A-Za-z0-9._-]+$")
UNMIRRORED = ("mcr.microsoft.com/",)


class ImageError(ValueError):
    pass


def pin(code: Path, tool: str) -> re.Match:
    f = Path(code) / "harness" / "images" / tool / "Dockerfile"
    if f.is_symlink() or not f.is_file():
        raise ImageError(f"{tool}: no regular file harness/images/{tool}/Dockerfile")
    lines = [ln.strip() for ln in f.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.strip().startswith("#")]
    m = FROM.match(lines[0]) if len(lines) == 1 else None
    if not m:
        raise ImageError(f"{tool}: the Dockerfile must be one line 'FROM image:tag@sha256:<64 hex>'")
    return m


def sources(code: Path, source: str) -> list[tuple[str, str, str]]:
    """[(NAME_IMAGE, docker hub ref, mirror ref or '')] for the sentinel's three scanners."""
    source = (source or "").strip()
    if source and not SOURCE.match(source):
        raise ImageError(f"{source!r} is not owner/repo")
    out = []
    for tool, var in TOOLS.items():
        m = pin(code, tool)
        mirror = "" if not source or m.group("image").startswith(UNMIRRORED) else \
            f"ghcr.io/{source.lower()}/scanners/{tool}:{m.group('tag')}@sha256:{m.group('digest')}"
        out.append((var, m.group("ref"), mirror))
    return out


def write(code: Path, source: str, dest: Path) -> None:
    """One line per image, `NAME_IMAGE <hub> <mirror or ->`, for the image step's shell (no Python there)."""
    lines = [f"{v} {h} {m or '-'}" for v, h, m in sources(code, source)]
    Path(dest).write_text("".join(f"{ln}\n" for ln in lines), encoding="utf-8")
