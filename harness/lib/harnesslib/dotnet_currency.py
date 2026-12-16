""".NET SDK and runtime currency (PR-09 in the PR gate, EST-02 in the nightly).

Rewritten for the harness from the idea in the pre-harness proof run (check_sdk_currency.py).

Sub-checks, each one PASS or FAIL:
1. channel support: the pinned SDK's channel is not end of life, and not within `eol_warn_days`;
2. security patch: the pinned SDK is not older than the SDK in its feature band of the newest
   `security: true` release of the channel (after `grace_days`);
3. target frameworks: no project targets an end-of-life channel.

Metadata comes from builds.dotnet.microsoft.com (releases-index.json and the channel's
releases.json). If it cannot be fetched or parsed, the check is ERROR, never PASS.
"""
from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path

from .scanners import Outcome

INDEX_URL = "https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json"
ALLOWED_PREFIX = "https://builds.dotnet.microsoft.com/dotnet/release-metadata/"
_TFM = re.compile(r"<TargetFrameworks?>([^<]+)</TargetFrameworks?>")
_NET = re.compile(r"^net(\d+)\.(\d+)")


class MetadataError(Exception):
    pass


def vtuple(v: str) -> tuple:
    parts = re.split(r"[.-]", v)
    out = []
    for p in parts[:3]:
        if not p.isdigit():
            raise MetadataError(f"not a release version: {v!r}")
        out.append(int(p))
    return tuple(out)


def band(v: str) -> int:
    return vtuple(v)[2] // 100


def read_global_json(text: str) -> str:
    try:
        data = json.loads(text)
        return str(data["sdk"]["version"])
    except (json.JSONDecodeError, KeyError, TypeError) as exc:
        raise MetadataError(f"global.json has no sdk.version: {exc}") from exc


def target_frameworks(project_texts: dict[str, str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for path, text in project_texts.items():
        for m in _TFM.finditer(text):
            for tfm in m.group(1).split(";"):
                tfm = tfm.strip()
                if _NET.match(tfm):
                    out.setdefault(tfm, []).append(path)
    return out


def _channel(index: dict, channel: str) -> dict | None:
    try:
        rows = index["releases-index"]
    except (KeyError, TypeError) as exc:
        raise MetadataError("releases-index.json has no releases-index list") from exc
    return next((c for c in rows if c.get("channel-version") == channel), None)


def evaluate(
    pinned: str,
    index: dict,
    channel_releases: dict,
    today: date,
    tfms: dict[str, list[str]] | None = None,
    grace_days: int = 0,
    eol_warn_days: int = 60,
) -> Outcome:
    try:
        pinned_t = vtuple(pinned)
    except MetadataError as exc:
        return Outcome("FAIL", "sdk_pin_unreadable", 0, 1, new_findings=1, detail=str(exc))
    chan = f"{pinned_t[0]}.{pinned_t[1]}"
    problems: list[str] = []
    checks = 0
    try:
        row = _channel(index, chan)
        # 1. channel support
        checks += 1
        if row is None:
            problems.append(f"channel {chan} is not in the release index")
        else:
            eol = row.get("eol-date")
            if row.get("support-phase") == "eol" or (eol and date.fromisoformat(eol) <= today):
                problems.append(f"SDK {pinned}: channel {chan} is out of support (end of life {eol})")
            elif eol and (date.fromisoformat(eol) - today).days <= eol_warn_days:
                problems.append(f"channel {chan} reaches end of life on {eol}, within {eol_warn_days} days")
        # 2. security patch in the pinned feature band
        checks += 1
        rels = channel_releases.get("releases")
        if not isinstance(rels, list) or not rels:
            raise MetadataError(f"releases.json for {chan} has no releases")
        sec = [r for r in rels if r.get("security") is True]
        if sec:
            newest = max(sec, key=lambda r: r["release-date"])
            sdks = [s["version"] for s in newest.get("sdks") or []] or [newest["sdk"]["version"]]
            in_band = [s for s in sdks if band(s) == pinned_t[2] // 100 and vtuple(s)[:2] == pinned_t[:2]]
            age = (today - date.fromisoformat(newest["release-date"])).days
            if in_band:
                required = max(in_band, key=vtuple)
                if pinned_t < vtuple(required) and age > grace_days:
                    problems.append(
                        f"SDK {pinned} is behind security release {newest['release-version']} "
                        f"({newest['release-date']}), which ships SDK {required} in the same feature band"
                    )
            else:
                latest = max(sdks, key=vtuple)
                if vtuple(latest) > pinned_t and age > grace_days:
                    problems.append(f"SDK {pinned} is in feature band {pinned_t[2] // 100}xx, which security release "
                                    f"{newest['release-version']} no longer ships; latest SDK is {latest}")
        # 3. target frameworks
        for tfm, paths in sorted((tfms or {}).items()):
            checks += 1
            m = _NET.match(tfm)
            trow = _channel(index, f"{m.group(1)}.{m.group(2)}")
            if trow is None:
                problems.append(f"{tfm} ({paths[0]}): channel not in the release index")
            elif trow.get("support-phase") == "eol":
                problems.append(f"{tfm} is out of support since {trow.get('eol-date')} ({len(paths)} project(s), e.g. {paths[0]})")
    except (MetadataError, KeyError, TypeError, ValueError) as exc:
        return Outcome("ERROR", "release_metadata_unreadable", detail=str(exc)[:300])
    if problems:
        return Outcome("FAIL", "runtime_behind", checks - len(problems), checks, new_findings=len(problems),
                       detail="; ".join(problems))
    return Outcome("PASS", "ok", checks, checks, detail=f"SDK {pinned}, channel {chan}")


def fetch_json(http_get, url: str) -> dict:
    if not url.startswith(ALLOWED_PREFIX):
        raise MetadataError(f"refusing to fetch {url}: not on the .NET release metadata host")
    return http_get(url)


def run(repo: Path, http_get, today: date, grace_days: int = 0, eol_warn_days: int = 60,
        global_json: str = "global.json", app_root: str = ".") -> Outcome:
    """Read the repo, fetch metadata with http_get(url) -> parsed JSON, and evaluate."""
    gj = Path(repo) / global_json
    if not gj.exists():
        return Outcome("FAIL", "no_global_json", 0, 1, new_findings=1, detail=f"{global_json} not found; the SDK is not pinned")
    try:
        pinned = read_global_json(gj.read_text(encoding="utf-8"))
    except MetadataError as exc:
        return Outcome("FAIL", "global_json_unreadable", 0, 1, new_findings=1, detail=str(exc))
    projects = {str(p.relative_to(repo)): p.read_text(encoding="utf-8", errors="replace")
                for p in (Path(repo) / app_root).rglob("*.csproj") if "/bin/" not in str(p) and "/obj/" not in str(p)}
    try:
        index = fetch_json(http_get, INDEX_URL)
        t = vtuple(pinned)
        row = _channel(index, f"{t[0]}.{t[1]}")
        rel = fetch_json(http_get, row["releases.json"]) if row else {"releases": [{"release-date": "1970-01-01", "security": False}]}
    except Exception as exc:  # network or format: fail closed
        return Outcome("ERROR", "release_metadata_unavailable", detail=f"{type(exc).__name__}: {exc}"[:300])
    return evaluate(pinned, index, rel, today, target_frameworks(projects), grace_days, eol_warn_days)
