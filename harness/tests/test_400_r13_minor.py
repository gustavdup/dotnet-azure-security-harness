"""Review r13 minor code findings: M5 (setup.sh usage), M6 (build_dashboard.py --check), M7 (the template's
PR-07-BASICAUTH warn window)."""
from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import sys
from datetime import date
from pathlib import Path

import yaml

HARNESS = Path(__file__).resolve().parents[1]
DASH = HARNESS / "azure" / "dashboards"


def test_m5_usage_lists_self_improve_identity():
    head = (HARNESS / "azure" / "setup.sh").read_text().split("set -euo pipefail")[0]
    assert "self-improve settings|on|off|status|doctor|identity" in head
    targets = re.search(r'^SI_TARGETS="([^"]+)"', (HARNESS / "azure" / "steps" / "self-improve.sh").read_text(), re.M)
    assert targets and set(targets.group(1).split()) == {"settings", "on", "off", "status", "doctor", "identity"}
    p = subprocess.run(["bash", str(HARNESS / "azure" / "setup.sh"), "--help"], capture_output=True, text=True, timeout=60)
    assert "self-improve settings|on|off|status|doctor|identity" in p.stdout, p


def _builder(tmp_path):
    """A copy of the dashboards folder, so --check can be shown to catch a stale file without touching the real ones."""
    h = tmp_path / "harness"
    (h / "azure").mkdir(parents=True)
    for e in HARNESS.iterdir():
        if e.name != "azure":
            (h / e.name).symlink_to(e)
    for e in (HARNESS / "azure").iterdir():
        if e.name != "dashboards":
            (h / "azure" / e.name).symlink_to(e)
    d = h / "azure" / "dashboards"
    shutil.copytree(DASH, d)
    return d


def test_m6_check_writes_nothing_and_exits_1_on_drift(tmp_path):
    d = _builder(tmp_path)
    run = lambda: subprocess.run([sys.executable, str(d / "build_dashboard.py"), "--check"],  # noqa: E731
                                 capture_output=True, text=True, timeout=300, cwd=tmp_path)
    before = {f.name: f.read_bytes() for f in d.glob("*.json")}
    p = run()
    assert p.returncode == 0 and "every file is current" in p.stdout, p
    f = d / "health.json"
    f.write_text(f.read_text().replace('"title"', '"titl"', 1))
    stale = f.read_bytes()
    p = run()
    assert p.returncode == 1 and f"stale: {f.name}" in p.stdout, p
    assert f.read_bytes() == stale                       # nothing written
    assert {g.name: g.read_bytes() for g in d.glob("*.json") if g != f} == {k: v for k, v in before.items() if k != f.name}


def test_m6_the_shipped_dashboards_are_current():
    spec = importlib.util.spec_from_file_location("build_dashboard_r13", DASH / "build_dashboard.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.stale() == []


def test_m7_the_template_basicauth_window_is_weeks_not_days():
    """A new install that keeps the example dates must not block PR-07-BASICAUTH's backlog within days of beta.5."""
    roll = yaml.safe_load((HARNESS / "templates" / "settings" / "rollout.yml").read_text())
    mode = roll["gates"]["PR-07-BASICAUTH"]["mode"]
    until = date.fromisoformat(mode.removeprefix("warn-until:"))
    assert until >= date(2027, 1, 21), mode
    # in line with the other 4.0.0 warn windows of the template
    js = date.fromisoformat(roll["gates"]["PR-01-JS"]["mode"].removeprefix("warn-until:"))
    assert until <= js
