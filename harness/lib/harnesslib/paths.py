"""Where things are: the harness code, the product repo and the product repo's settings.

Three roots, so the harness and the app need not share a repo:

  HOME      the harness tree (lib/, config/, github/, images/, report/). In a product repo's run
            it is the tree extracted from the pinned harness image ($HARNESS_HOME); in the
            harness repo itself (and embedded mode) it is the repo's own harness/ folder.
  REPO      the product repo checkout ($HARNESS_REPO_ROOT, default the working directory).
  SETTINGS  the product repo's settings folder ($HARNESS_SETTINGS_DIR, relative to REPO, normally
            .harness). Unset: HOME/config, the harness repo's own layout.

Product-owned files (app.yml, rollout.yml, suppressions.yml, estate.yml, updates.yml,
alert-routes.yml, owners.yml, guard.yml allowlists) are read from SETTINGS and fall back to the
harness default in HOME/config. Harness-owned files (checks.yml, fix-hints.yml, the guard
patterns, scanner rules and image pins) are read from HOME only: a product repo cannot switch a
check off by shipping its own copy.
"""
from __future__ import annotations

import os
from pathlib import Path

CENTRAL_ONLY = ("checks.yml", "fix-hints.yml", "agent-added.yml")


def home() -> Path:
    return Path(os.environ.get("HARNESS_HOME") or Path(__file__).resolve().parents[2]).resolve()


def repo() -> Path:
    return Path(os.environ.get("HARNESS_REPO_ROOT", ".")).resolve()


def settings_dir() -> Path:
    s = os.environ.get("HARNESS_SETTINGS_DIR", "").strip()
    if not s:
        # A local run: the repo's own .harness/ when it has one, else the harness defaults.
        own = repo() / ".harness"
        return own if own.is_dir() else home() / "config"
    p = Path(s)
    return (p if p.is_absolute() else repo() / p).resolve()


def central_config() -> Path:
    return home() / "config"


def setting(name: str) -> Path:
    """A product-owned settings file: SETTINGS/name, else the harness default."""
    if name in CENTRAL_ONLY:
        return central_config() / name
    p = settings_dir() / name
    return p if p.exists() else central_config() / name


def is_workspace() -> bool:
    """True when the harness runs from the checked-out repo itself (the harness repo, or embedded)."""
    try:
        home().relative_to(repo())
        return True
    except ValueError:
        return False


def is_central() -> bool:
    """True when the checked-out repo is the harness repo itself, whichever way the harness was loaded.

    Never decided by files in the checkout, which a product repo (or a pull request) could add.
    In a workflow run the harness step sets HARNESS_CENTRAL from GitHub's own contexts
    (job.workflow_repository == github.repository: the reusable workflow lives in this repo).
    Elsewhere: a released image whose SOURCE is this repository, or a local run of the harness
    from its own checkout (HARNESS_HOME inside the repo)."""
    flag = os.environ.get("HARNESS_CENTRAL", "").strip()
    if flag:
        return flag == "1"
    src, here = source(), os.environ.get("GITHUB_REPOSITORY", "")
    if src and here:
        return src.lower() == here.lower()
    return is_workspace()


def source() -> str:
    """Where this harness came from: owner/repo written into the image at release, else ''."""
    f = home() / "SOURCE"
    try:
        return f.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def source_label(version: str) -> str:
    """Shown on dashboard rows: '<owner/repo>@<version>' for a released image, 'workspace@<version>'."""
    return f"{source() or 'workspace'}@{version}"
