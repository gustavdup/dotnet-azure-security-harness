"""Open-core rule 5 (round-13 finding I3): the core imports no add-on code, and where the core needs
an add-on screen it fails closed.

A copy of harness/lib without the add-on package (harnesslib/integrity) must import every other
module, and self-improvement must refuse to send text to a model when the phrase screen is missing.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

HARNESS = Path(__file__).resolve().parents[1]
LIB = HARNESS / "lib"
ADDON_PACKAGES = ("harnesslib/integrity",)

PROBE = r"""
import importlib, json, pkgutil, sys, harnesslib
failed = {}
for m in pkgutil.walk_packages(harnesslib.__path__, "harnesslib."):
    if m.name.endswith("__main__"):
        continue
    try:
        importlib.import_module(m.name)
    except ModuleNotFoundError as exc:
        if exc.name and not exc.name.startswith("harnesslib"):
            continue                      # a separate package not on this path (advisory_watch)
        failed[m.name] = f"{type(exc).__name__}: {exc}"
    except BaseException as exc:          # SystemExit included: an import must never exit
        failed[m.name] = f"{type(exc).__name__}: {exc}"
from harnesslib.selfimprove import roles, sanitize
out = {"failed": failed,
       "outside": roles.outside_hit({"issue": {"title": "t", "body": "plain text"}}),
       "ai": roles.ai_hidden_hit({"plan": "Fix it."}),
       "empty": roles.outside_hit({}),
       "stripped": sanitize.text("a" + chr(0x200B) + chr(0xE0101) + "b", 100)}
print(json.dumps(out))
"""


def _core_only(tmp_path) -> dict:
    lib = tmp_path / "lib"
    shutil.copytree(LIB, lib, ignore=shutil.ignore_patterns("__pycache__"))
    for pkg in ADDON_PACKAGES:
        shutil.rmtree(lib / pkg)
    r = subprocess.run([sys.executable, "-B", "-c", PROBE], capture_output=True, text=True, cwd=tmp_path,
                       env={"PYTHONPATH": str(lib), "PATH": "/usr/bin:/bin", "HARNESS_HOME": str(HARNESS)},
                       timeout=300)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


def test_every_core_module_imports_without_the_add_on(tmp_path):
    assert _core_only(tmp_path)["failed"] == {}


def test_without_the_phrase_screen_self_improvement_fails_closed(tmp_path):
    from harnesslib.selfimprove import roles
    out = _core_only(tmp_path)
    assert out["outside"] == roles.SCREEN_MISSING and out["ai"] == roles.SCREEN_MISSING
    assert out["empty"] == ""                                     # nothing to send, nothing refused
    assert out["stripped"] == "ab"                                # the core set still strips


def test_the_core_set_is_the_one_the_add_on_uses():
    from harnesslib import unicodeclass
    from harnesslib.integrity import pinject
    from harnesslib.selfimprove import sanitize
    assert pinject.HIDDEN_RX is unicodeclass.HIDDEN_RX is sanitize._HIDDEN
    assert pinject.scan_outside is unicodeclass.scan_outside


def test_no_core_module_names_the_add_on_package_in_an_import():
    import ast
    bad = []
    for f in (LIB / "harnesslib").rglob("*.py"):
        rel = f.relative_to(LIB).as_posix()
        if rel.startswith(ADDON_PACKAGES):
            continue
        for node in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom):
                mod = ("." * node.level) + (node.module or "")
                names = [a.name for a in node.names]
                if "integrity" in mod.split(".") or (mod.strip(".") == "" and "integrity" in names) \
                        or (mod.endswith("harnesslib") and "integrity" in names):
                    bad.append(f"{rel}:{node.lineno}")
            elif isinstance(node, ast.Import) and any(a.name.startswith("harnesslib.integrity") for a in node.names):
                bad.append(f"{rel}:{node.lineno}")
    assert bad == []
