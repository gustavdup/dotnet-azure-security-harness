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


def strip_json_comments(text: str) -> str:
    """`//` and `/* */` comments out of JSON text, as the .NET SDK accepts them in global.json (FIX10-7).
    Text inside strings (a URL, a path with //) is kept, escapes included; a comment becomes spaces and
    its line breaks, so a JSON error still points at the right line."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
        elif c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                raise ValueError("a /* comment is not closed")
            out.append("".join(ch if ch == "\n" else " " for ch in text[i:j + 2]))
            i = j + 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def parse_global_json(text: str):
    """global.json as the .NET SDK reads it: a UTF-8 byte order mark and comments are fine."""
    return json.loads(strip_json_comments(text.removeprefix("\ufeff")))


def read_global_json(text: str) -> str:
    try:
        data = parse_global_json(text)
        return str(data["sdk"]["version"])
    except (ValueError, KeyError, TypeError) as exc:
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


_TFM_ELEM = re.compile(r"<(TargetFrameworks?|TargetFrameworkVersion)(?:\s[^>]*)?>([^<]*)</\1>")
_PROP = re.compile(r"<([A-Za-z_][A-Za-z0-9_.-]{0,100})(?:\s[^>]*)?>([^<]{0,300})</\1>")
_REF = re.compile(r"\$\(([A-Za-z_][A-Za-z0-9_.-]{0,100})\)")


def _skip(p: Path) -> bool:
    parts = set(p.parts)
    return "bin" in parts or "obj" in parts or "node_modules" in parts


def _props(texts) -> dict[str, str]:
    out: dict[str, str] = {}
    for t in texts:
        for m in _PROP.finditer(t):
            if m.group(1) not in ("TargetFramework", "TargetFrameworks") or "$(" not in m.group(2):
                out.setdefault(m.group(1), m.group(2).strip())
    return out


def _expand(value: str, props: dict[str, str]) -> str | None:
    for _ in range(6):
        if "$(" not in value:
            return value
        value = _REF.sub(lambda m: props.get(m.group(1), "\0"), value)
        if "\0" in value:
            return None
    return None if "$(" in value else value


def project_tfms(repo: Path, app_root: str = ".") -> tuple[dict[str, list[str]], list[str]]:
    """({tfm: [project paths]}, [projects whose target framework could not be read]) for every
    .csproj under app_root (3.3.1, R2-331-8). A project's TFM is its own <TargetFramework(s)>, or,
    when it has none, one set in a Directory.Build.props or other .props file (under app_root, or
    Directory.Build.props at the repo root); $(Property) references are expanded from the project
    and those files. A project left with no TFM, or one that names an unknown property, is unresolved:
    EST-02 and PR-09 never pass on the SDK pin alone."""
    repo = Path(repo)
    base = repo / app_root
    props_files = [p for p in base.rglob("*.props") if not _skip(p.relative_to(repo))]
    top = repo / "Directory.Build.props"
    if top.is_file() and top not in props_files:
        props_files.append(top)
    props_texts = [p.read_text(encoding="utf-8", errors="replace") for p in props_files]
    props_tfms = [(m.group(1), m.group(2)) for t in props_texts for m in _TFM_ELEM.finditer(t)]
    out: dict[str, list[str]] = {}
    unresolved: list[str] = []
    for p in sorted(base.rglob("*.csproj")):
        rel = p.relative_to(repo)
        if _skip(rel):
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        elems = [(m.group(1), m.group(2)) for m in _TFM_ELEM.finditer(text)] or props_tfms
        if not elems:
            unresolved.append(f"{rel} (no TargetFramework)")
            continue
        known = _props(props_texts + [text])
        for _name, raw in elems:
            val = _expand(raw, known)
            if val is None:
                unresolved.append(f"{rel} ({raw.strip()[:60]})")
                continue
            for tfm in val.split(";"):
                tfm = tfm.strip()
                if _NET.match(tfm):
                    out.setdefault(tfm, []).append(str(rel))
    return out, unresolved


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
        pinned = read_global_json(gj.read_text(encoding="utf-8-sig"))
    except MetadataError as exc:
        return Outcome("FAIL", "global_json_unreadable", 0, 1, new_findings=1, detail=str(exc))
    tfms, unresolved = project_tfms(Path(repo), app_root)
    try:
        index = fetch_json(http_get, INDEX_URL)
        t = vtuple(pinned)
        row = _channel(index, f"{t[0]}.{t[1]}")
        rel = fetch_json(http_get, row["releases.json"]) if row else {"releases": [{"release-date": "1970-01-01", "security": False}]}
    except Exception as exc:  # network or format: fail closed
        return Outcome("ERROR", "release_metadata_unavailable", detail=f"{type(exc).__name__}: {exc}"[:300])
    o = evaluate(pinned, index, rel, today, tfms, grace_days, eol_warn_days)
    if unresolved:
        what = f"target framework not read for {len(unresolved)} project(s): " + "; ".join(unresolved[:5])
        if o.status == "PASS":
            # The SDK pin alone proves nothing about the runtime the projects target.
            return Outcome("ERROR", "tfm_unresolved", detail=(what + ". Set <TargetFramework> in the project or a "
                                                              "Directory.Build.props as a literal netX.Y")[:400])
        o.detail = (f"{o.detail}; {what}" if o.detail else what)[:400]
    return o
