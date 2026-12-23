"""4.0.0-beta.5 FIX10-1: no test of the harness may pass or fail by the day it runs.

The suites that judge dates (quarantine expiry, dated baselines, the settings template as a team installs
it, the planted controls that copy it) run here again with the clock moved 60 and 400 days ahead, in the
test process and in every Python it starts. A test that holds a fixed date the real clock will pass (a
quarantine entry, a baseline expiry) then fails here, on the pull request that adds it, not on the day
the date passes. Only the suites listed in DATE_SUITES and DATE_PLANTS run here (the whole suite at
+400 days takes close to an hour): a new test that judges a date with the real clock belongs in the list.

The clock is moved by a throw-away virtual environment whose site-packages holds a `.pth` file: it
shifts datetime.date.today(), datetime.datetime.now() and utcnow() by N days. Children started with
sys.executable (the plants, `python -m harnesslib`) inherit it even when they clean their environment.
Nothing in harnesslib reads or offers a clock override.
"""
from __future__ import annotations

import os
import site
import subprocess
import sys
from datetime import date, timedelta
from pathlib import Path

import pytest

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent

# The test files and planted suites that judge a date against the clock.
DATE_SUITES = ["tests/test_400_d2_flaky.py", "tests/test_aggregate.py", "tests/test_final_A_rest.py"]
DATE_PLANTS = ["pipeline"]

FAKECLOCK = '''"""Test-only clock: moves datetime's today and now by DAYS days (harness/tests/test_400_fxr10_clock.py)."""
import datetime as _dt

DAYS = {days}
_OFF = _dt.timedelta(days=DAYS)
_RD, _RDT = _dt.date, _dt.datetime


class _MetaD(type):
    def __instancecheck__(cls, obj):
        return isinstance(obj, _RD)

    def __subclasscheck__(cls, sub):
        return issubclass(sub, _RD)


class _MetaDT(type):
    def __instancecheck__(cls, obj):
        return isinstance(obj, _RDT)

    def __subclasscheck__(cls, sub):
        return issubclass(sub, _RDT)


class FakeDate(_RD, metaclass=_MetaD):
    @classmethod
    def today(cls):
        d = _RD.today() + _OFF
        return _RD(d.year, d.month, d.day)


class FakeDateTime(_RDT, metaclass=_MetaDT):
    @classmethod
    def now(cls, tz=None):
        return _RDT.now(tz) + _OFF

    @classmethod
    def utcnow(cls):
        return _RDT.utcnow() + _OFF

    @classmethod
    def today(cls):
        return _RDT.today() + _OFF


_dt.date = FakeDate
_dt.datetime = FakeDateTime
'''


def _clock_python(work: Path, days: int) -> str:
    """A virtual environment that sees this interpreter's packages and runs `days` days ahead."""
    venv = work / f"venv-{days}"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(venv)], check=True, capture_output=True)
    py = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    sp = Path(subprocess.run([str(py), "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"],
                             check=True, capture_output=True, text=True).stdout.strip())
    outer = [p for p in [*site.getsitepackages(), site.getusersitepackages()] if Path(p).is_dir()]
    (sp / "aa_outer_packages.pth").write_text("".join(f"{p}\n" for p in outer))
    (sp / "harness_fakeclock.py").write_text(FAKECLOCK.format(days=days))
    (sp / "zz_harness_fakeclock.pth").write_text("import harness_fakeclock\n")
    return str(py)


def _env() -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("HARNESS_", "PYTHON"))}
    env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    return env


@pytest.mark.parametrize("days", [60, 400])
def test_the_date_suites_pass_with_the_clock_ahead(tmp_path, days):
    py = _clock_python(tmp_path, days)
    # The clock really moved, in this Python and in a child it starts with a cleaned environment.
    probe = ("import datetime, subprocess, sys; print(datetime.date.today()); print(subprocess.run("
             "[sys.executable, '-P', '-c', 'import datetime; print(datetime.datetime.now().date())'], env={}, "
             "capture_output=True, text=True).stdout.strip())")
    seen = subprocess.run([py, "-c", probe], capture_output=True, text=True, env=_env(), check=True).stdout.split()
    want = {(date.today() + timedelta(days=days + k)).isoformat() for k in (0, 1)}
    assert len(seen) == 2 and set(seen) <= want, (seen, want)

    p = subprocess.run([py, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--rootdir", ".", *DATE_SUITES],
                       cwd=HARNESS, capture_output=True, text=True, env=_env(), timeout=1200)
    assert p.returncode == 0, f"with the clock {days} days ahead:\n{p.stdout[-6000:]}\n{p.stderr[-2000:]}"
    for suite in DATE_PLANTS:
        p = subprocess.run([py, str(HARNESS / "validate" / "plants" / "run.py"), "--tree", str(ROOT), "--suite", suite,
                            "--work", str(tmp_path / f"plants-{days}-{suite}")],
                           capture_output=True, text=True, env=_env(), timeout=900)
        assert p.returncode == 0, f"planted suite {suite}, clock {days} days ahead:\n{p.stdout[-6000:]}\n{p.stderr[-2000:]}"
