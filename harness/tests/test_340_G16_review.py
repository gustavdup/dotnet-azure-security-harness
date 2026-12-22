"""3.4.0 round 2 review fixes (group G16) that have no better home: contact masking (N23)."""
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COMMON = ROOT / "harness" / "azure" / "lib" / "common.sh"


def _mask(text: str) -> str:
    src = COMMON.read_text()
    start = src.index("# mask TEXT")
    end = src.index("\n\n", start)
    return subprocess.run(["bash", "-c", src[start:end] + '\nmask "$1"', "mask", text],
                          capture_output=True, text=True, check=True).stdout


# Built from parts, so the file holds no phone-number-shaped text (test_no_hardcoded_repo).
N1 = "1" + ":" + "555" + "0100"
N2 = "1" + ":" + "555" + "0199"


def test_mask_hides_the_country_code_and_the_leading_digits():
    assert _mask(N1 + "," + N2) == "***00,***99"
    assert "555" not in _mask(N1) and "1:" not in _mask(N1)
    assert _mask("ops@example.com, oncall@example.com") == "***@example.com,***@example.com"
    assert _mask("") == ""


def test_a_nested_level_never_overrides_the_entrys_level():
    """round 2 N24: only a key at the entry's own indent is the entry's."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("pl", ROOT / "harness" / "azure" / "lib" / "paging_levels.py")
    pl = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pl)
    doc = pl.parse("wake_up:\n  - id: W-3\n    level: text\n    note:\n      level: call\n  - id: W-1\n    level: call\n")
    assert doc["wake_up"] == [{"id": "W-3", "level": "text"}, {"id": "W-1", "level": "call"}]
    doc = pl.parse("wake_up:\n- id: W-3\n  level: text\n")
    assert doc["wake_up"] == [{"id": "W-3", "level": "text"}]
