"""fix-330 M8: pin-image.sh pins every workflow that carries the # harness-image line, or none."""
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PIN = ROOT / "harness" / "bin" / "pin-image.sh"
REF = "ghcr.io/o/dotnet-azure-security-harness:3.0.0@sha256:" + "a" * 64
MARKED = ("pr-gate", "repo-nightly", "repo-watch", "dependabot-auto-merge", "full-scan", "self-improve", "pin-check",
          "addon-integrity",   # 4.0.0-beta.5 SM6 (the add-on)
          "beta")              # 4.0.0-beta.7: the beta run (core)


def _tree(tmp_path):
    shutil.copytree(ROOT / ".github" / "workflows", tmp_path / ".github" / "workflows")
    return tmp_path / ".github" / "workflows"


def _run(cwd, ref=REF):
    return subprocess.run(["bash", str(PIN), ref], cwd=cwd, capture_output=True, text=True)


def _snapshot(wf):
    return {p.name: p.read_text() for p in wf.glob("*.yml")}


def test_all_five_marked_workflows_are_pinned(tmp_path):
    wf = _tree(tmp_path)
    marked = sorted(p.stem for p in wf.glob("*.yml") if "# harness-image" in p.read_text())
    assert marked == sorted(MARKED)
    r = _run(tmp_path)
    assert r.returncode == 0, r.stderr
    assert "in all 9 workflow(s)" in r.stdout
    for name in MARKED:
        assert f"  HARNESS_IMAGE: '{REF}' # harness-image\n" in (wf / f"{name}.yml").read_text()


def test_a_drifted_line_fails_and_pins_nothing(tmp_path):
    """One file's line has three spaces: the old script pinned four and succeeded."""
    wf = _tree(tmp_path)
    p = wf / "full-scan.yml"
    p.write_text(p.read_text().replace("\n  HARNESS_IMAGE:", "\n   HARNESS_IMAGE:", 1))
    before = _snapshot(wf)
    r = _run(tmp_path)
    assert r.returncode != 0
    assert "full-scan.yml" in r.stderr
    assert _snapshot(wf) == before          # nothing half-pinned


def test_marker_spacing_drift_fails(tmp_path):
    wf = _tree(tmp_path)
    p = wf / "repo-watch.yml"
    p.write_text(p.read_text().replace(" # harness-image\n", "  #harness-image\n", 1))
    r = _run(tmp_path)
    assert r.returncode != 0 and "repo-watch.yml" in r.stderr


def test_two_marked_lines_in_one_file_fail(tmp_path):
    wf = _tree(tmp_path)
    p = wf / "pr-gate.yml"
    line = next(ln for ln in p.read_text().splitlines() if ln.endswith("# harness-image"))
    p.write_text(p.read_text() + "\n" + line + "\n")
    r = _run(tmp_path)
    assert r.returncode != 0 and "pr-gate.yml" in r.stderr


def test_fewer_than_five_marked_workflows_fail(tmp_path):
    wf = _tree(tmp_path)
    (wf / "full-scan.yml").unlink()
    r = _run(tmp_path)
    assert r.returncode != 0 and "at least 9" in r.stderr


def test_ref_without_digest_is_refused(tmp_path):
    _tree(tmp_path)
    assert _run(tmp_path, "ghcr.io/o/x:3.0.0").returncode == 2
