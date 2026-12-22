"""An SBOM per build (row 26): the NuGet and npm packages of the app, with versions and licences, as
a CycloneDX 1.6 JSON document. PR-11 (harnesslib.licences) judges the licences from it, and the
pr-gate job uploads it as an artefact of the build.

What it reads (nothing is installed, nothing reaches the network):
- NuGet: every `packages.lock.json` and `obj/project.assets.json` under the app root (the restore's own
  record of what it resolved), and each package's `.nuspec` from the NuGet packages folder the restore
  filled (`packageFolders` in project.assets.json, $NUGET_PACKAGES, ~/.nuget/packages). The licence
  is the nuspec's `<license type="expression">`; `type="file"` and a bare `<licenseUrl>` are recorded
  as they are and judged by PR-11 (a URL may name a known licence; a file cannot be read as one).
  A package only test projects use (a project that references Microsoft.NET.Test.Sdk) has scope
  `optional`: it is not shipped with the app.
- npm: every package-lock.json, npm-shrinkwrap.json and yarn.lock outside installed folders. Lock
  versions 2 and 3 carry each package's licence; for version 1 and yarn.lock the licence comes from
  node_modules/<name>/package.json when the packages are installed, else it is not known.
  devDependencies (`dev: true`) have scope `optional`.

The document is deterministic for the same input (components sorted, the serial number derived from
the content); only metadata.timestamp changes (SOURCE_DATE_EPOCH fixes it).
"""
from __future__ import annotations

import json
import os
import re
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, unquote

SPEC_VERSION = "1.6"
SKIP_DIRS = frozenset({".git", "node_modules", "bower_components", "jspm_packages", ".yarn", ".pnpm-store",
                       "harness-out", ".vs", ".idea"})
NPM_LOCKS = ("npm-shrinkwrap.json", "package-lock.json")
YARN_LOCK = "yarn.lock"
TEST_SDK = "microsoft.net.test.sdk"
MAX_NUSPEC_BYTES = 1_000_000
NUGET_LICENCE_URL = re.compile(r"^https?://licenses\.nuget\.org/(?P<expr>.+?)/?$", re.I)
DEPRECATED_URL = "aka.ms/deprecatelicenseurl"
# Properties this module writes on each component (PR-11 reads them back).
PROP_SOURCE = "harness:licence-source"     # nuspec-expression, nuspec-file, nuspec-url, lock, package.json, none
PROP_FOUND_IN = "harness:found-in"         # repo-relative lock or assets file (first of them)
PROP_NOTE = "harness:note"


class SbomError(Exception):
    """A lock or assets file that cannot be read: the SBOM would be incomplete (PR-11 reports ERROR)."""


@dataclass
class Component:
    ecosystem: str                  # nuget | npm
    name: str
    version: str
    licence: str = ""               # an SPDX expression, the raw text, or "" when not known
    licence_url: str = ""
    source: str = "none"            # PROP_SOURCE values
    required: bool = False          # used outside tests and devDependencies somewhere
    found_in: set = field(default_factory=set)
    note: str = ""

    @property
    def key(self) -> tuple:
        return (self.ecosystem, self.name.lower() if self.ecosystem == "nuget" else self.name, self.version.lower())

    @property
    def purl(self) -> str:
        if self.ecosystem == "npm":
            return f"pkg:npm/{quote(self.name, safe='/')}@{quote(self.version, safe='')}"
        return f"pkg:nuget/{quote(self.name, safe='')}@{quote(self.version, safe='')}"


# --------------------------------------------------------------------------- walking


def _walk(root: Path):
    """Files under root, skipping installed and tool folders (bin too, not obj: obj holds the assets)."""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and d != "bin")
        for f in sorted(filenames):
            yield Path(dirpath) / f


def _rel(root: Path, p: Path) -> str:
    try:
        return p.relative_to(root).as_posix()
    except ValueError:
        return p.as_posix()


def _load_json(p: Path, root: Path) -> dict:
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise SbomError(f"{_rel(root, p)}: not readable JSON ({str(exc)[:80]})") from None
    if not isinstance(data, dict):
        raise SbomError(f"{_rel(root, p)}: top level is not an object")
    return data


class _Collector:
    def __init__(self, root: Path):
        self.root = root
        self.items: dict[tuple, Component] = {}

    def add(self, c: Component, where: Path, required: bool) -> Component:
        have = self.items.get(c.key)
        if have is None:
            have = self.items[c.key] = c
        elif not have.licence and c.licence:
            have.licence, have.licence_url, have.source = c.licence, c.licence_url, c.source
        have.required = have.required or required
        have.found_in.add(_rel(self.root, where))
        return have


# --------------------------------------------------------------------------- NuGet


def _nuget_projects(root: Path) -> list[tuple[Path, str, dict]]:
    """(file, kind, data) for every packages.lock.json and obj/project.assets.json under root."""
    out = []
    for p in _walk(root):
        if p.name == "packages.lock.json":
            out.append((p, "lock", _load_json(p, root)))
        elif p.name == "project.assets.json" and p.parent.name == "obj":
            out.append((p, "assets", _load_json(p, root)))
    return out


def _lock_packages(data: dict) -> tuple[list[tuple[str, str]], bool]:
    """(name, version) pairs of a packages.lock.json, and whether it is a test project's."""
    pkgs, test = [], False
    for tfm in (data.get("dependencies") or {}).values():
        if not isinstance(tfm, dict):
            continue
        for name, e in tfm.items():
            if not isinstance(e, dict) or str(e.get("type", "")).lower() == "project":
                continue
            if name.lower() == TEST_SDK and str(e.get("type", "")).lower() == "direct":
                test = True
            v = str(e.get("resolved") or "").strip()
            if v:
                pkgs.append((name, v))
    return pkgs, test


def _assets_packages(data: dict) -> tuple[list[tuple[str, str]], bool, list[str]]:
    """(name, version) pairs of a project.assets.json, whether it is a test project's, and its packageFolders."""
    pkgs = []
    for k, e in (data.get("libraries") or {}).items():
        if isinstance(e, dict) and e.get("type") == "package" and "/" in k:
            name, _, v = k.partition("/")
            pkgs.append((name, v))
    test = False
    for fw in ((data.get("project") or {}).get("frameworks") or {}).values():
        if isinstance(fw, dict) and any(n.lower() == TEST_SDK for n in (fw.get("dependencies") or {})):
            test = True
    folders = [str(f) for f in (data.get("packageFolders") or {})]
    return pkgs, test, folders


def _inside(p: Path, root: Path) -> bool:
    try:
        p.resolve().relative_to(root.resolve())
        return True
    except (ValueError, OSError):
        return False


def packages_dirs(extra: list[str] | None = None, from_assets: list[str] | None = None,
                  repo_root: Path | None = None) -> list[Path]:
    """Where restored packages live: given folders first, then $NUGET_PACKAGES, ~/.nuget/packages, and
    last the packageFolders named in project.assets.json. An assets file is repo content (a pull
    request can commit one), so a packageFolders entry inside the repo is never read: a nuspec planted
    there could name a licence the real package does not have."""
    dirs = [Path(d) for d in (extra or [])]
    if os.environ.get("NUGET_PACKAGES"):
        dirs.append(Path(os.environ["NUGET_PACKAGES"]))
    dirs.append(Path.home() / ".nuget" / "packages")
    dirs += [Path(d) for d in (from_assets or []) if repo_root is None or not _inside(Path(d), repo_root)]
    seen, out = set(), []
    for d in dirs:
        if str(d) not in seen:
            seen.add(str(d))
            out.append(d)
    return out


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def read_nuspec(path: Path) -> tuple[str, str, str, str]:
    """(licence, licence_url, source, note) from a .nuspec."""
    try:
        if path.stat().st_size > MAX_NUSPEC_BYTES:
            return "", "", "none", "nuspec too large to read"
        tree = ET.fromstring(path.read_bytes())
    except (OSError, ET.ParseError) as exc:
        return "", "", "none", f"nuspec not readable ({str(exc)[:60]})"
    meta = next((e for e in tree if _local(e.tag) == "metadata"), None)
    if meta is None:
        return "", "", "none", "nuspec has no metadata"
    lic = next((e for e in meta if _local(e.tag) == "license"), None)
    url = next((e for e in meta if _local(e.tag) == "licenseUrl"), None)
    url_text = (url.text or "").strip() if url is not None else ""
    if lic is not None and (lic.text or "").strip():
        kind = (lic.get("type") or "").strip().lower()
        if kind == "expression":
            return lic.text.strip(), "", "nuspec-expression", ""
        if kind == "file":
            return "", "", "nuspec-file", f"licence in a file in the package: {lic.text.strip()[:80]}"
    if url_text and DEPRECATED_URL not in url_text.lower():
        m = NUGET_LICENCE_URL.match(url_text)
        if m:
            return unquote(m.group("expr")), url_text, "nuspec-expression", ""
        return "", url_text, "nuspec-url", ""
    return "", "", "none", "the package names no licence"


def _nuspec_for(name: str, version: str, dirs: list[Path]) -> Path | None:
    low, ver = name.lower(), version.lower()
    for d in dirs:
        p = d / low / ver / f"{low}.nuspec"
        if p.is_file():
            return p
    return None


def nuget_components(root: Path, extra_dirs: list[str] | None = None,
                     repo_root: Path | None = None) -> tuple[list[Component], int]:
    """The NuGet packages under root, and how many of them had no nuspec in any packages folder."""
    col = _Collector(root)
    assets_dirs: list[str] = []
    found = []
    for p, kind, data in _nuget_projects(root):
        if kind == "lock":
            pkgs, test = _lock_packages(data)
        else:
            pkgs, test, folders = _assets_packages(data)
            assets_dirs += folders
        found.append((p, pkgs, test))
    dirs = packages_dirs(extra_dirs, assets_dirs, repo_root=repo_root or root)
    missing = 0
    for p, pkgs, test in found:
        for name, version in pkgs:
            c = Component("nuget", name, version)
            if c.key not in col.items:
                spec = _nuspec_for(name, version, dirs)
                if spec is None:
                    missing += 1
                    c.note = "not in the NuGet packages folder (not restored)"
                else:
                    c.licence, c.licence_url, c.source, c.note = read_nuspec(spec)
            col.add(c, p, required=not test)
    return list(col.items.values()), missing


# --------------------------------------------------------------------------- npm


def _licence_value(v) -> str:
    """package.json / lock licence: a string, {type}, or the old `licenses` list."""
    if isinstance(v, str):
        return v.strip()
    if isinstance(v, dict):
        return str(v.get("type") or "").strip()
    if isinstance(v, list):
        parts = [_licence_value(x) for x in v]
        parts = [x for x in parts if x]
        return " OR ".join(f"({x})" if " " in x else x for x in parts) if len(parts) > 1 else (parts[0] if parts else "")
    return ""


def _installed_licence(lock_dir: Path, rel: str) -> str:
    p = lock_dir / rel / "package.json"
    if p.is_file():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return ""
        if isinstance(data, dict):
            return _licence_value(data.get("license") or data.get("licenses"))
    return ""


def _npm_lock(p: Path, data: dict, col: _Collector) -> None:
    d = p.parent
    pkgs = data.get("packages")
    if isinstance(pkgs, dict) and pkgs:
        for key, e in sorted(pkgs.items()):
            if not key or "node_modules/" not in key or not isinstance(e, dict) or e.get("link"):
                continue
            name = str(e.get("name") or key.rsplit("node_modules/", 1)[1])
            version = str(e.get("version") or "").strip()
            if not version:
                continue
            lic = _licence_value(e.get("license") or e.get("licenses"))
            src = "lock" if lic else "none"
            if not lic:
                lic = _installed_licence(d, key)
                src = "package.json" if lic else "none"
            dev = bool(e.get("dev")) or bool(e.get("devOptional"))
            col.add(Component("npm", name, version, licence=lic, source=src,
                              note="" if lic else "the lock file names no licence and the package is not installed"),
                    p, required=not dev)
        return

    def walk(deps: dict, prefix: str):
        for name, e in sorted((deps or {}).items()):
            if not isinstance(e, dict):
                continue
            rel = f"{prefix}node_modules/{name}"
            version = str(e.get("version") or "").strip()
            if version and not version.startswith(("file:", "link:")):
                lic = _installed_licence(d, rel)
                col.add(Component("npm", name, version, licence=lic, source="package.json" if lic else "none",
                                  note="" if lic else "lock file version 1 names no licence and the package is not installed"),
                        p, required=not e.get("dev"))
            walk(e.get("dependencies") or {}, rel + "/")
    walk(data.get("dependencies") or {}, "")


_YARN_HEADER = re.compile(r'^(?P<specs>[^\s#].*):\s*$')
_YARN_VERSION = re.compile(r'^\s+version:?\s+"?(?P<v>[^"\s]+)"?\s*$')


def _yarn_name(spec: str) -> str:
    spec = spec.strip().strip('"')
    at = spec.find("@", 1)            # a scoped name starts with @
    return spec[:at] if at > 0 else spec


def _yarn_lock(p: Path, col: _Collector) -> None:
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise SbomError(f"{_rel(col.root, p)}: not readable ({exc})") from None
    name = ""
    for line in text.splitlines():
        h = _YARN_HEADER.match(line)
        if h:
            specs = h.group("specs")
            first = specs.split(",")[0]
            own = re.search(r"@(workspace|link|portal|file):", specs)   # the repo's own code, not a package
            name = "" if own or first.strip().strip('"') == "__metadata" else _yarn_name(first)
            continue
        v = _YARN_VERSION.match(line)
        if v and name:
            ver = v.group("v")
            lic = _installed_licence(p.parent, f"node_modules/{name}")
            # yarn.lock does not say which packages are build-only: every package counts as shipped.
            col.add(Component("npm", name, ver, licence=lic, source="package.json" if lic else "none",
                              note="" if lic else "yarn.lock names no licence and the package is not installed"),
                    p, required=True)
            name = ""


def npm_components(root: Path) -> list[Component]:
    col = _Collector(root)
    for p in _walk(root):
        if p.name in NPM_LOCKS:
            if p.name == "package-lock.json" and (p.parent / "npm-shrinkwrap.json").is_file():
                continue          # npm uses the shrinkwrap when both exist
            _npm_lock(p, _load_json(p, root), col)
        elif p.name == YARN_LOCK:
            _yarn_lock(p, col)
    return list(col.items.values())


# --------------------------------------------------------------------------- the document


def _licences_entry(c: Component) -> list[dict]:
    if c.licence:
        return [{"expression": c.licence}]
    if c.licence_url:
        return [{"license": {"name": "named by URL only", "url": c.licence_url}}]
    return []


def _component(c: Component) -> dict:
    d = {"type": "library", "bom-ref": c.purl, "name": c.name, "version": c.version, "purl": c.purl,
         "scope": "required" if c.required else "optional"}
    lic = _licences_entry(c)
    if lic:
        d["licenses"] = lic
    props = [{"name": PROP_SOURCE, "value": c.source}, {"name": PROP_FOUND_IN, "value": sorted(c.found_in)[0]}]
    if c.note:
        props.append({"name": PROP_NOTE, "value": c.note})
    d["properties"] = props
    return d


def _version() -> str:
    from . import paths
    try:
        return (paths.home() / "VERSION").read_text().strip()
    except OSError:
        return "unknown"


def _timestamp(now: datetime | None) -> str:
    if now is None:
        epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
        now = datetime.fromtimestamp(int(epoch), timezone.utc) if epoch.isdigit() else datetime.now(timezone.utc)
    return now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def app_root(repo_root, app) -> Path:
    root = Path(repo_root)
    if app is not None and getattr(app, "root", ""):
        root = root / app.root
    return root.resolve()


def build(repo_root, app, packages_dirs: list[str] | None = None, now: datetime | None = None) -> dict:
    """The CycloneDX 1.6 SBOM (a dict) of the app's NuGet and npm packages. Raises SbomError when a
    lock or assets file cannot be read. metadata.properties `harness:nuget-not-restored` counts the
    NuGet packages whose nuspec was in no packages folder."""
    root = app_root(repo_root, app)
    nuget, missing = nuget_components(root, packages_dirs, repo_root=Path(repo_root))
    comps = sorted(nuget + npm_components(root), key=lambda c: (c.ecosystem, c.name.lower(), c.version))
    name = Path(getattr(app, "solution", "") or "").stem or Path(repo_root).resolve().name or "app"
    body = [_component(c) for c in comps]
    serial = uuid.uuid5(uuid.NAMESPACE_URL, "harness-sbom:" + json.dumps(body, sort_keys=True))
    return {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": _timestamp(now),
            "tools": {"components": [{"type": "application", "name": "dotnet-security-harness", "version": _version()}]},
            "component": {"type": "application", "bom-ref": "app", "name": name},
            "properties": [{"name": "harness:nuget-not-restored", "value": str(missing)},
                           {"name": "harness:nuget-packages", "value": str(len(nuget))}],
        },
        "components": body,
    }


def write(bom: dict, path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(bom, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    return p


def prop(item: dict, name: str, default: str = "") -> str:
    for x in item.get("properties") or []:
        if isinstance(x, dict) and x.get("name") == name:
            return str(x.get("value", ""))
    return default
