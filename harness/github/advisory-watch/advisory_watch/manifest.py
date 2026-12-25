"""Load and validate stack-manifest.yml."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

from .models import Component
from .versions import VersionError, is_unknown, parse_range


class ConfigError(Exception):
    """A configuration or manifest problem. The CLI exits 3 on this."""


_ID = re.compile(r"^[a-z0-9][a-z0-9-]*$")
# Every key a component or its match block may hold (3.3.0 final review F4-9): a misspelt key
# (kev_products_patterns, kev_canaries, match.kev_canary) used to load without a word, so the
# manifest silently had no KEV patterns or canary.
COMPONENT_KEYS = {"id", "name", "vendor", "product", "version", "internet_facing", "owner", "match", "kev_canary",
                  "managed_by", "scope"}
# 3.3.1 (K2). managed_by: who patches it. "vendor" (a service the vendor runs: Entra ID, the App
# Service platform) makes its advisories informational unless KEV or the vendor says customer action
# is required. scope: "estate" (a shared cloud or network component, watched once for the estate by
# the harness repo's estate-watch.yml, --scope estate) or "repo" (this repo's own code, watched by
# each repo's repo-watch.yml, --scope repo). 3.4.0.
MANAGED_BY = ("team", "vendor")
SCOPES = ("repo", "estate")
MATCH_KEYS = {"vendors", "products", "product_patterns", "kev_product_patterns", "keywords", "cpe", "packages",
              "github_repos", "dotnet_channel"}


class _NoDuplicateKeys(yaml.SafeLoader):
    """yaml.SafeLoader that refuses a key written twice in one mapping (SEC11-1). PyYAML keeps the last
    copy, so one added line could replace a value set above it (a feed turned off, a component no
    longer internet-facing) with no error. Same rule as the harness's own reader (harnesslib.weaken),
    kept here so advisory_watch stays self-contained: `<<: *anchor` merges may override, a second `<<`
    is a repeated key."""


def _no_duplicates(loader, node, deep=False):
    if isinstance(node, yaml.MappingNode):
        seen: set = set()
        merges = 0
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                merges += 1
                if merges > 1:
                    raise yaml.constructor.ConstructorError(None, None, "the key '<<' is written twice", key_node.start_mark)
                continue
            key = loader.construct_object(key_node, deep=deep)
            try:
                dup = key in seen
                seen.add(key)
            except TypeError:
                continue
            if dup:
                raise yaml.constructor.ConstructorError(None, None, f"the key {key!r} is written twice", key_node.start_mark)
    return loader.construct_mapping(node, deep=deep)


_NoDuplicateKeys.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_duplicates)


class NotYaml(yaml.YAMLError):
    """A Python error while reading (an integer over the digit limit, nesting past the recursion limit)."""


def strict_load(text: str):
    """yaml.safe_load, but a key written twice (or a recursive anchor) is a yaml.YAMLError, and so is any
    other failure to read (review of #320 M1): the caller's ConfigError, never a crash."""
    try:
        return yaml.load(text, Loader=_NoDuplicateKeys)  # noqa: S506 - a SafeLoader subclass
    except yaml.YAMLError:
        raise
    except (ValueError, TypeError, RecursionError, OverflowError) as exc:
        raise NotYaml(f"not valid YAML ({type(exc).__name__})") from None


def _list(value, where: str) -> list:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError(f"{where} must be a list")
    return value


def load_manifest(path: str | Path) -> list[Component]:
    try:
        data = strict_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot read manifest {path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("components"), list):
        raise ConfigError("manifest must have a top-level 'components' list")
    seen: set[str] = set()
    out = []
    for i, raw in enumerate(data["components"]):
        where = f"components[{i}]"
        if not isinstance(raw, dict):
            raise ConfigError(f"{where} must be a mapping")
        unknown = sorted(set(map(str, raw)) - COMPONENT_KEYS)
        if unknown:
            raise ConfigError(f"{where} has unknown keys {unknown} (known: {sorted(COMPONENT_KEYS)})")
        # version may be left out (3.4.0, D11): it reads as unknown, which matches every advisory that
        # names the product (the FortiGate while its FortiOS version is not known).
        for key in ("id", "vendor", "product", "internet_facing", "owner"):
            if key not in raw:
                raise ConfigError(f"{where} is missing '{key}'")
        cid = str(raw["id"])
        if not _ID.match(cid):
            raise ConfigError(f"{where}.id '{cid}' must be lower-case letters, digits and hyphens")
        if cid in seen:
            raise ConfigError(f"duplicate component id '{cid}'")
        seen.add(cid)
        if not isinstance(raw["internet_facing"], bool):
            raise ConfigError(f"{where}.internet_facing must be true or false")
        version = "unknown" if raw.get("version") is None else str(raw["version"]).strip()
        if not is_unknown(version):
            try:
                parse_range(version)
            except VersionError as exc:
                raise ConfigError(f"{where}.version: {exc}") from exc
        managed_by = str(raw.get("managed_by", "team"))
        if managed_by not in MANAGED_BY:
            raise ConfigError(f"{where}.managed_by must be one of {list(MANAGED_BY)}")
        scope = str(raw.get("scope", "repo"))
        if scope not in SCOPES:
            raise ConfigError(f"{where}.scope must be one of {list(SCOPES)}")
        ident = raw.get("match") or {}
        if not isinstance(ident, dict):
            raise ConfigError(f"{where}.match must be a mapping")
        unknown = sorted(set(map(str, ident)) - MATCH_KEYS)
        if unknown:
            raise ConfigError(f"{where}.match has unknown keys {unknown} (known: {sorted(MATCH_KEYS)})")
        patterns = [str(p) for p in _list(ident.get("product_patterns"), f"{where}.match.product_patterns")]
        for p in patterns:
            try:
                re.compile(p)
            except re.error as exc:
                raise ConfigError(f"{where}.match.product_patterns: bad regex {p!r}: {exc}") from exc
        kev_patterns = [str(p) for p in _list(ident.get("kev_product_patterns"), f"{where}.match.kev_product_patterns")]
        for p in kev_patterns:
            try:
                re.compile(p)
            except re.error as exc:
                raise ConfigError(f"{where}.match.kev_product_patterns: bad regex {p!r}: {exc}") from exc
        canary = [str(c).strip().upper() for c in _list(raw.get("kev_canary"), f"{where}.kev_canary")]
        for c in canary:
            if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", c):
                raise ConfigError(f"{where}.kev_canary: {c!r} is not a CVE id")
        packages = _list(ident.get("packages"), f"{where}.match.packages")
        for p in packages:
            if not isinstance(p, dict) or "ecosystem" not in p or "name" not in p:
                raise ConfigError(f"{where}.match.packages entries need ecosystem and name")
        vendors = [str(v) for v in _list(ident.get("vendors"), f"{where}.match.vendors")] or [str(raw["vendor"])]
        products = [str(v) for v in _list(ident.get("products"), f"{where}.match.products")] or [str(raw["product"])]
        out.append(
            Component(
                id=cid,
                name=str(raw.get("name", cid)),
                vendor=str(raw["vendor"]),
                product=str(raw["product"]),
                version=version,
                internet_facing=raw["internet_facing"],
                owner=str(raw["owner"]),
                vendors=vendors,
                products=products,
                product_patterns=patterns,
                keywords=[str(k) for k in _list(ident.get("keywords"), f"{where}.match.keywords")],
                cpe=[str(c) for c in _list(ident.get("cpe"), f"{where}.match.cpe")],
                packages=packages,
                github_repos=[str(r).lower() for r in _list(ident.get("github_repos"), f"{where}.match.github_repos")],
                dotnet_channel=str(ident["dotnet_channel"]) if ident.get("dotnet_channel") else None,
                kev_product_patterns=kev_patterns,
                kev_canary=canary,
                managed_by=managed_by,
                scope=scope,
            )
        )
    if not out:
        raise ConfigError("manifest has no components")
    return out


def load_yaml(path: str | Path) -> dict:
    try:
        data = strict_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{path} must be a mapping")
    return data
