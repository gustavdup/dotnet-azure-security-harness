"""4.0.0-beta.5 review round 10, group W: the minor findings of rel-review-10-FIX, one regression test each.

FIX10-3: setup.sh self-improve and doctor name the real cause when python3 is too old or lacks PyYAML.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_400_z2_setup as Z  # noqa: E402

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent


# ------------------------------------------------------------------------------- FIX10-3

OLD_PY = """#!/bin/bash
# A stock macOS python3 (3.9 from the Command Line Tools): no -P, whatever is installed.
[ "$1" = "--version" ] && { echo "Python 3.9.6"; exit 0; }
for a in "$@"; do [ "$a" = "-P" ] && { echo "Unknown option: -P" >&2; exit 2; }; done
exec "{real}" "$@"
"""

NO_YAML_PY = """#!/bin/bash
# A python3 of 3.12 without PyYAML.
[ "$1" = "--version" ] && { echo "Python 3.12.4"; exit 0; }
for a in "$@"; do case "$a" in *"import yaml"*) echo "ModuleNotFoundError: No module named 'yaml'" >&2; exit 1 ;; esac; done
exec "{real}" "$@"
"""


def _box(tmp_path, fake: str) -> Z.Box:
    box = Z.Box(tmp_path, {}, {Z.REPO: Z.GOOD})
    (box.bin / "python3").write_text(fake.replace("{real}", sys.executable))
    return box


@pytest.mark.parametrize("cmd", [["self-improve", "settings"], ["self-improve", "on"]])
def test_an_old_python_is_named_with_its_version_not_a_missing_package(tmp_path, cmd):
    box = _box(tmp_path, OLD_PY)
    p = box.run(cmd)
    out = p.stdout + p.stderr
    assert p.returncode != 0
    assert "python3 is 3.9.6" in out and "needs Python 3.11 or later" in out and "SETUP-GUIDE.md 0.4" in out, out
    assert "pip install" not in out, out


def test_a_python_without_pyyaml_says_which_python_to_install_it_into(tmp_path):
    box = _box(tmp_path, NO_YAML_PY)
    p = box.run(["self-improve", "settings"])
    out = p.stdout + p.stderr
    assert p.returncode != 0
    assert "python3 3.12.4" in out and "has no PyYAML" in out and "python3 -m pip install -r harness/requirements.txt" in out, out
    assert str(box.bin / "python3") in out, out


def test_doctor_reports_the_python_it_actually_uses(tmp_path):
    box = _box(tmp_path, OLD_PY)
    p = box.run(["doctor"], env={"STUB_AZ_SIGNED_IN": "0"})
    line = next((x for x in p.stdout.splitlines() if x.strip().startswith("python3")), "")
    assert "3.9.6" in line and str(box.bin / "python3") in line and "needs Python 3.11 or later" in line, p.stdout
    assert "python3  ok" not in p.stdout
    # A good python: ok, with its version and path.
    box2 = Z.Box(tmp_path / "good", {}, {Z.REPO: Z.GOOD})
    p = box2.run(["doctor"], env={"STUB_AZ_SIGNED_IN": "0"})
    line = next((x for x in p.stdout.splitlines() if x.strip().startswith("python3")), "")
    assert line.split()[1] == "ok," and f"{sys.version_info[0]}.{sys.version_info[1]}." in line, p.stdout


# ------------------------------------------------------------------------------- FIX10-4

def test_every_private_harness_list_names_the_release_token():
    using = (HARNESS / "docs" / "USING.md").read_text(encoding="utf-8")
    checklist = using.split("**Private harness checklist.**")[1].split("\n### ")[0]
    assert "HARNESS_RELEASE_TOKEN" in checklist and "--app dependabot" in checklist
    readme = (HARNESS / "README.md").read_text(encoding="utf-8")
    assert "HARNESS_RELEASE_TOKEN" in readme.split("**Private harness repo.**")[1].split("\n\n")[0]
    guide = (HARNESS / "docs" / "SETUP-GUIDE.md").read_text(encoding="utf-8")
    appendix_b = guide.split("## Appendix B. Every variable and secret")[1].split("\n## ")[0]
    assert "| `HARNESS_RELEASE_TOKEN` | Secret |" in appendix_b
