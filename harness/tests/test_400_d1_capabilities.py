"""4.0.0 group D1: the capability table is general facts only, and the detector knows no specific gap
(plan 3.4 "generic by construction"). Every language, ecosystem, file type and tool name lives in
config/tool-capabilities.yml; the code that compares the two inventories names none of them."""
from __future__ import annotations

import ast
from pathlib import Path

import yaml

from harnesslib import coverage as cov

HARNESS = Path(__file__).resolve().parents[1]
LIB = HARNESS / "lib" / "harnesslib"
CAPS = HARNESS / "config" / cov.CAPABILITIES_FILE
DETECTOR_FILES = [LIB / "coverage.py", LIB / "selfimprove" / "detect_coverage.py"]


def _raw() -> dict:
    return yaml.safe_load(CAPS.read_text())


def test_the_table_loads_and_every_entry_has_the_same_shape():
    caps = cov.load_capabilities(HARNESS)
    raw = _raw()
    for section, keys in cov.SECTION_KEYS.items():
        for name, entry in raw[section].items():
            assert sorted(entry) == sorted(keys), f"{section}.{name}"
    for name, tool in raw["tools"].items():
        assert sorted(tool) == sorted(cov.TOOL_KEYS), name
        for value, c in tool["values"].items():
            assert sorted(c) == sorted(cov.COVER_KEYS), f"{name}.{value}"
    assert caps.tools and caps.languages and caps.cloud_logins and caps.skip_paths


def test_every_name_a_tool_covers_is_in_the_inventory_tables():
    raw = _raw()
    known = {k: set(raw[k]) for k in cov.COVER_KEYS}
    for name, tool in raw["tools"].items():
        for value, c in tool["values"].items():
            for k in cov.COVER_KEYS:
                assert set(c[k]) <= known[k], f"{name}.{value}.{k}"


def test_every_source_language_can_be_recognised():
    for name, e in _raw()["languages"].items():
        assert e["kind"] in ("programming", "markup", "data"), name
        assert e["extensions"] or e["filenames"] or e["interpreters"], name
        assert all(x.startswith(".") and x == x.lower() for x in e["extensions"]), name


def test_an_extension_belongs_to_one_language():
    seen = {}
    for name, e in _raw()["languages"].items():
        for x in e["extensions"]:
            assert x not in seen, f"{x}: {seen.get(x)} and {name}"
            seen[x] = name


def test_rule_language_ids_map_to_known_file_types():
    raw = _raw()
    for name, tool in raw["tools"].items():
        assert bool(tool["language_ids"]) == bool(tool["rule_files"]), name
        for lid, target in tool["language_ids"].items():
            assert target in raw["languages"] or target in raw["infrastructure"], f"{name}.language_ids.{lid}"


def _names() -> set[str]:
    raw = _raw()
    out = set()
    for k in ("languages", "ecosystems", "infrastructure", "pipelines", "tools"):
        out |= {str(n).lower() for n in raw[k]}
    for tool in raw["tools"].values():
        out |= {str(v).lower() for v in tool["values"]}
        out |= {str(v).lower() for v in tool["language_ids"]}
    return out - {"all", "auto"}


def _string_constants(path: Path) -> list[str]:
    tree = ast.parse(path.read_text())
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            out.append(node.value)
    return out


def test_the_detector_names_no_language_ecosystem_file_type_or_tool():
    names = _names()
    for f in DETECTOR_FILES:
        hits = sorted({s for s in _string_constants(f) if s.strip().lower() in names})
        assert not hits, f"{f.name} names {hits}: such facts belong in {CAPS.name}"


def test_the_table_names_no_repo():
    """General facts only: no owner/name of a repo (an action reference is a tool, not a repo)."""
    raw = _raw()
    action_refs = {str((t["match"] or {}).get("uses") or "") for t in raw["tools"].values()} | set(raw["cloud_logins"])
    text = CAPS.read_text()
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        for word in line.replace(",", " ").replace("[", " ").replace("]", " ").split():
            w = word.strip("{}'\":")
            if w.count("/") == 1 and not w.startswith(("p/", ".", "*")) and "*" not in w and "\\" not in w:
                assert any(w in ref for ref in action_refs), f"{w!r} looks like a repo name"
