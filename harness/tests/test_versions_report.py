"""The harness version in reports, history and dashboard, and the Versions and updates page."""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from harnesslib import __main__ as M
from harnesslib import aggregate as A
from harnesslib import harness_version
from harnesslib import report as R

HARNESS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS / "report"))
import build_dashboard as D  # noqa: E402

NOW = datetime(2026, 12, 14, 1, 0, tzinfo=timezone.utc)


def test_version_file_is_semver():
    v = (HARNESS / "VERSION").read_text().strip()
    assert v == harness_version()
    # X.Y.Z, or a beta X.Y.Z-beta.N (4.0.0); the release checks use the same pattern.
    import re
    assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-beta\.[1-9][0-9]*)?", v), v
    assert f"## {v}" in (HARNESS / "CHANGELOG.md").read_text()


def test_version_in_summary_and_history(tmp_path, config_dir):
    (tmp_path / "res").mkdir()
    v = A.aggregate(tmp_path / "res", config_dir, "pr-gate", "pull_request", {}, now=NOW)
    assert v.harness_version == harness_version()
    assert f"Harness {harness_version()}" in R.markdown(v)
    assert R.history_record(v)["harness_version"] == harness_version()
    assert json.loads(R.verdict_json(v))["harness_version"] == harness_version()


VERSIONS = {"harness_version": "1.0.0", "summary": {"behind": 1, "tracked": 3},
            "components": [{"id": "gitleaks", "name": "Gitleaks", "type": "scanner-image", "pinned": "v8.30.1", "latest": "v8.30.2",
                            "days_behind": 6, "updated_by": "docker-scanners", "pending_pr": "", "state": "FAIL", "note": "security fix waiting"},
                           {"id": "checkov", "name": "Checkov", "type": "scanner-image", "pinned": "3.4.15", "latest": "3.4.15",
                            "days_behind": None, "updated_by": "docker-scanners", "pending_pr": "", "state": "PASS", "note": ""}],
            "jobs": [{"id": "nuget", "name": "NuGet (app)", "covers": "App", "schedule": "Weekly", "last_success": "2026-12-14 06:02",
                      "open_prs": 2, "auto_merge": "Off", "state": "PASS", "note": ""}],
            "tokens": [], "inventory": []}


def test_dashboard_versions_page(tmp_path):
    hist = tmp_path / "h.json"
    hist.write_text(json.dumps([{"workflow": "repo-nightly", "run_id": "1", "timestamp": "2026-12-14T00:30:00Z", "overall": "FAIL",
                                 "checks": [], "versions": VERSIONS}]))
    html = D.build(None, [str(hist)], now=NOW)
    assert "Versions and updates" in html and f"harness v{harness_version()}" in html
    assert "id=verSel" in html and "<option value=attention selected>Needs attention" in html
    assert "Gitleaks" in html and "NuGet (app)" in html and "Security update waiting" in html


def test_dashboard_without_versions_data(tmp_path):
    html = D.build(None, [], now=NOW)
    assert "No HX-VERSIONS data yet" in html


def test_azure_dashboard_rows():
    rows = M._versions_rows(VERSIONS)
    kinds = {r["RecordType"] for r in rows}
    assert kinds == {"version_component", "update_job"}
    assert all(r["harness_version"] == "1.0.0 (workspace)" for r in rows)  # version and harness source


def test_version_rows_carry_the_release_page():
    from harnesslib import versions as V
    pin = V.Pin(key="harness-requirements:pyyaml", name="pyyaml", pinned="6.0.3", package="pyyaml")
    gh = V.Component(id="gitleaks", name="Gitleaks", type="scanner-image", updated_by="docker-scanners",
                     latest_from={"github_release": "gitleaks/gitleaks"})
    assert V.release_url(gh, pin) == "https://github.com/gitleaks/gitleaks/releases"
    py = V.Component(id="harness-requirements", name="Harness engine", type="python-requirements", updated_by="pip-harness",
                     latest_from="pypi")
    assert V.release_url(py, pin) == "https://pypi.org/project/pyyaml/"
    assert V.release_url(V.Component(id="x", name="x", type="tool", updated_by="manual", latest_from="none"), pin) == ""
    rows = M._versions_rows({"components": [{"id": "gitleaks", "release_url": "https://github.com/gitleaks/gitleaks/releases"}]})
    assert rows[0]["url"] == "https://github.com/gitleaks/gitleaks/releases"
