"""Harness release channel of a product repo (4.0.0): opt in to beta releases, or go back to stable.

Run from harness/lib of a harness clone (or of a released image):

  cd harness/lib
  PYTHONPATH=. python3.12 -P -m harnesslib.channel show --repo-dir /path/to/APP
  PYTHONPATH=. python3.12 -P -m harnesslib.channel set --channel beta|stable --repo-dir /path/to/APP [--source OWNER/REPO] [--dry-run]

-P keeps the current folder off the import path, so PYTHONPATH=. is what finds harnesslib.
--source (OWNER/REPO of the harness) defaults to the image's SOURCE file, else to the clone's `origin`
remote (a github.com URL); with neither, `set` stops and asks for --source.

`.harness/updates.yml` `harness_channel: stable | beta` (default stable) says which harness releases
the repo takes. A beta is vX.Y.Z-beta.N, published as a GitHub pre-release.

- `set --channel beta` writes harness_channel: beta and pins the callers once at the newest release
  (a beta, or a newer final). From then on Dependabot proposes the final release (a stable version
  newer than the pin). Dependabot offers pre-releases only to a pin that is itself a pre-release
  version (dependabot-core git_commit_checker), and it may not read a SHA pin as one, so a newer
  beta is reported by the nightly HX-VERSIONS row ("vX.Y.Z-beta.N is out") and taken by running
  `set --channel beta` again (or by merging Dependabot's pull request when it proposes one).
- `set --channel stable` writes harness_channel: stable and pins the newest final release. It never
  moves a repo back to an older version: on a beta newer than every final it changes nothing and
  says to wait for the final (Dependabot proposes it; merge that, then run this again).

Nothing is committed or pushed: the command edits the files; the change goes through a pull
request like any other (WF-02 checks the pin matches the channel). Exit codes: 0 done (or nothing
to do), 1 refused, 2 could not look up the releases, 3 configuration problem.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

from . import updates as U
from . import versions as V
from .policy import PolicyError

SETTINGS = Path(".harness") / "updates.yml"
NO_SOURCE = ("--source not given and none found: no SOURCE file (not a released image) and no github.com "
             "`origin` remote in the harness clone. Pass --source OWNER/REPO of the harness")
_GITHUB_REMOTE = re.compile(r"^(?:https://(?:[^@/]+@)?github\.com/|git@github\.com:|ssh://git@github\.com/)"
                            r"(?P<repo>[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+?)(?:\.git)?/?$")


def origin_repo(clone: Path) -> str:
    """OWNER/REPO of the github.com `origin` remote of the git clone at `clone`, else ''."""
    try:
        r = subprocess.run(["git", "-C", str(clone), "remote", "get-url", "origin"],
                           capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    m = _GITHUB_REMOTE.match(r.stdout.strip()) if r.returncode == 0 else None
    return m.group("repo") if m else ""


def default_source() -> str:
    """The harness OWNER/REPO when --source is not given: the image's SOURCE file, else the clone's origin."""
    from . import paths
    return paths.source() or origin_repo(paths.home())
_LINE = re.compile(r"^harness_channel:.*$", re.M)


def _uses(source: str) -> re.Pattern:
    return re.compile(r"(?P<head>^\s*-?\s*uses:\s*['\"]?" + re.escape(source) + r"/\.github/workflows/[^@\s'\"]+@)"
                      r"(?P<sha>[0-9a-f]{40})(?P<q>['\"]?)(?P<tail>[ \t]*#[ \t]*)(?P<ver>v?\S+)", re.M | re.I)


def workflow_files(repo: Path) -> list[Path]:
    d = Path(repo) / ".github" / "workflows"
    return sorted(list(d.glob("*.yml")) + list(d.glob("*.yaml"))) if d.is_dir() else []


def current_pins(repo: Path, source: str) -> list[str]:
    """The harness release versions the callers pin (from their # vX.Y.Z comments)."""
    out = set()
    for f in workflow_files(repo):
        for m in _uses(source).finditer(f.read_text(encoding="utf-8", errors="replace")):
            out.add(m.group("ver").removeprefix("v"))
    return sorted(out)


def choose(channel: str, pinned: list[str], releases: list[tuple[str, bool]]) -> tuple[str | None, str]:
    """(target version or None, why). None: leave the pins as they are (why says whether that is a
    refusal: it starts with 'refused')."""
    if channel not in V.CHANNELS:
        return None, f"refused: channel must be stable or beta, not {channel!r}"
    seen = [V.parse_harness_version(t) for t, pre in releases]
    ok = [r for r, (_, pre) in zip(seen, releases) if r is not None and pre == r.is_beta and V.channel_allows(channel, str(r))]
    if not ok:
        return None, f"refused: no {channel} release found"
    target = max(ok)
    have = [p for p in (V.parse_harness_version(v) for v in pinned) if p is not None]
    if not pinned:
        return None, "refused: no caller pins the harness (# vX.Y.Z comment); install the callers first"
    if len(have) != len(pinned):
        return None, f"refused: a caller pin is not a harness release version ({', '.join(pinned)})"
    cur = max(have)
    if cur > target:
        if channel == "stable":
            return None, (f"refused: the callers pin v{cur}, newer than every stable release (newest v{target}); a repo is "
                          f"never moved back to an older version. Stay on the beta channel until the final ships "
                          f"(Dependabot proposes it), merge that, then run set --channel stable again")
        return None, f"the callers pin v{cur}, the newest {channel} release is v{target}: nothing to pin"
    if cur == target and len(set(have)) == 1:
        return None, f"the callers already pin v{target}"
    return str(target), f"pin v{target} (from v{cur})"


def write_channel(text: str, channel: str) -> str:
    line = f"harness_channel: {channel}"
    if _LINE.search(text):
        return _LINE.sub(line, text, count=1)
    block = ("\n# Harness releases this repo takes (4.0.0): stable (final releases only) or beta (pre-releases\n"
             f"# vX.Y.Z-beta.N as well). Change it with {V.CHANNEL_SET_COMMAND} <stable|beta>.\n"
             f"{line}\n")
    m = re.search(r"^version:.*\n", text, re.M)
    return text[:m.end()] + block + text[m.end():] if m else block.lstrip("\n") + text


def repin(text: str, source: str, sha: str, version: str) -> tuple[str, int]:
    def sub(m: re.Match) -> str:
        return f"{m.group('head')}{sha}{m.group('q')}{m.group('tail')}v{version}"
    return _uses(source).subn(sub, text)


def run_set(repo: Path, settings: Path, source: str, channel: str, lk: V.Lookups, dry_run: bool, out=print) -> int:
    try:
        U.load_updates(settings)
    except PolicyError as exc:
        out(f"{settings}: {exc}")
        return 3
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+", source or ""):
        out(f"--source must be OWNER/REPO of the harness, not {source!r}")
        return 3
    try:
        rels = V.harness_releases(lk.gh_get, source)
    except V.LookupFailed as exc:
        out(f"could not read the releases: {exc}")
        return 2
    pinned = current_pins(repo, source)
    target, why = choose(channel, pinned, [(r.version, pre) for r, pre in rels])
    if why.startswith("refused"):
        out(why)
        return 1
    edits: dict[Path, str] = {}
    text = settings.read_text(encoding="utf-8")
    new = write_channel(text, channel)
    if new != text:
        edits[settings] = new
    if target:
        sha, problem = V.tag_commit(lk, source, f"v{target}")
        if problem or not sha or not re.fullmatch(r"[0-9a-f]{40}", sha):
            out(f"could not read the commit of tag v{target}: {problem or 'no commit'}")
            return 2
        for f in workflow_files(repo):
            t = f.read_text(encoding="utf-8")
            n, count = repin(t, source, sha, target)
            if count:
                edits[f] = n
    out(f"harness_channel: {channel}; {why}")
    for f in sorted(edits):
        out(f"  {'would change' if dry_run else 'changed'} {f.relative_to(repo) if f.is_relative_to(repo) else f}")
    if not edits:
        out("  nothing to change")
    if dry_run:
        return 0
    for f, t in edits.items():
        f.write_text(t, encoding="utf-8")
    if edits:
        out("Open a pull request with these changes (the gate checks the pin matches the channel).")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="harnesslib.channel", description="the harness release channel of a product repo")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("show", "set"):
        s = sub.add_parser(name)
        s.add_argument("--repo-dir", default=".")
        s.add_argument("--settings", help="updates.yml (default <repo-dir>/.harness/updates.yml)")
        s.add_argument("--source", default="", help="OWNER/REPO of the harness (default: the image's SOURCE "
                                                    "file, else the clone's origin remote)")
        if name == "set":
            s.add_argument("--channel", required=True, choices=V.CHANNELS)
            s.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    repo = Path(a.repo_dir).resolve()
    settings = Path(a.settings).resolve() if a.settings else repo / SETTINGS
    source = a.source or default_source()
    if a.cmd == "show":
        try:
            cfg = U.load_updates(settings)
        except PolicyError as exc:
            print(f"{settings}: {exc}")
            return 3
        pins = current_pins(repo, source) if source else []
        print(f"harness_channel: {cfg.harness_channel}; callers pin {', '.join('v' + p for p in pins) or 'nothing found'}")
        bad = [p for p in pins if V.pin_channel_problem(p, cfg.harness_channel)]
        return 1 if bad else 0
    if not source:
        print(NO_SOURCE)
        return 3
    from .releasecheck import live_gh_get
    return run_set(repo, settings, source, a.channel, V.Lookups(gh_get=live_gh_get, http_json=None), a.dry_run)


if __name__ == "__main__":
    sys.exit(main())
