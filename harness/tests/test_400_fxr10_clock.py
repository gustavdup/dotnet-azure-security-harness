"""4.0.0-beta.5 FIX10-1: no test of the harness may pass or fail by the day it runs.

The suites that read the clock run here again with the clock moved 60 and 400 days ahead, in the test
process and in every Python it starts. A test that holds a fixed date the real clock will pass (a
quarantine entry, a baseline expiry) then fails here, on the pull request that adds it, not on the day
the date passes.

Which suites: every test file and every quick planted suite whose own code reads the clock
(date.today(), datetime.now(), utcnow(), time.time()), found by searching the files, plus ALSO_DATED:
the test files whose clock is read inside harnesslib (a verdict judged with the real day). A suite that
cannot run here is in SKIP with its reason. The whole suite at +400 days takes close to an hour, so only
these run on every pull request.

The clock is moved by a throw-away virtual environment whose site-packages holds a `.pth` file: it
shifts datetime.date.today(), datetime.datetime.now(), utcnow() and time.time() by N days, and returns
dates YAML can write. Children started with sys.executable (the plants, `python -m harnesslib`, the
python3 stub of the setup.sh tests) inherit it even when they clean their environment; a child that
runs another Python from PATH does not. Nothing in harnesslib reads or offers a clock override.
"""
from __future__ import annotations

import importlib.util
import os
import re
import site
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta
from pathlib import Path

import pytest

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
PLANTS = HARNESS / "validate" / "plants"

CLOCK = re.compile(r"date\.today\(\)|datetime\.now\(|datetime\.utcnow\(|time\.time\(\)")
# The clock is read in harnesslib, not in the test file (a verdict or check judged with the real day).
ALSO_DATED = {"test_400_d2_flaky.py", "test_aggregate.py", "test_final_A_rest.py"}
SKIP = {
    "test_400_fxr10_clock.py": "this file",
}
# Planted suites: gate needs Docker; baseline takes about 3 minutes (release-suite.sh runs both).
SKIP_PLANTS = {"gate": "needs Docker", "baseline": "about 3 minutes; release-suite.sh runs it"}


def _date_suites() -> list[str]:
    files = sorted(p.name for p in (HARNESS / "tests").glob("test_*.py")
                   if p.name in ALSO_DATED or CLOCK.search(p.read_text(encoding="utf-8")))
    return [f"tests/{f}" for f in files if f not in SKIP]


def _date_plants() -> list[str]:
    spec = importlib.util.spec_from_file_location("plants_run_fxr10", PLANTS / "run.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    _, scripts = mod.load_manifest()
    return sorted(s for s, files in scripts.items() if s not in SKIP_PLANTS
                  and any(CLOCK.search((PLANTS / f).read_text(encoding="utf-8")) for f in files))


DATE_SUITES = _date_suites()
DATE_PLANTS = _date_plants()

FAKECLOCK = '''"""Test-only clock: moves today, now and time.time() by DAYS days (harness/tests/test_400_fxr10_clock.py)."""
import datetime as _dt
import time as _time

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


_real_time = _time.time


class FakeDate(_RD, metaclass=_MetaD):
    @classmethod
    def today(cls):   # from the real time.time(): date.today() itself calls the (moved) time.time()
        return _RD.fromtimestamp(_real_time()) + _OFF


class FakeDateTime(_RDT, metaclass=_MetaDT):
    @classmethod
    def now(cls, tz=None):
        return _RDT.now(tz) + _OFF

    @classmethod
    def utcnow(cls):
        return _RDT.utcnow() + _OFF

    @classmethod
    def today(cls):
        return _RDT.fromtimestamp(_real_time()) + _OFF


_time.time = lambda: _real_time() + _OFF.total_seconds()
_dt.date = FakeDate
_dt.datetime = FakeDateTime

# PyYAML imported after this registers its representers for the fake classes: give the real ones
# (what today() and now() return) the same representers, so yaml.safe_dump(date.today()) works.
try:
    import yaml as _yaml
    for _rep in (_yaml.representer.SafeRepresenter, _yaml.representer.Representer):
        _rep.add_representer(_RD, _rep.represent_date)
        _rep.add_representer(_RDT, _rep.represent_datetime)
except ImportError:
    pass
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


def test_the_lists_find_the_known_date_suites():
    assert set(ALSO_DATED) <= {Path(f).name for f in DATE_SUITES} and len(DATE_SUITES) >= 10
    assert "pipeline" in DATE_PLANTS and "gate" not in DATE_PLANTS
    assert all((HARNESS / "tests" / f).is_file() for f in set(SKIP) | ALSO_DATED)


def test_the_fake_clock_moves_today_now_and_time_and_yaml_still_writes_dates(tmp_path):
    py = _clock_python(tmp_path, 400)
    probe = ("import datetime, time, subprocess, sys, yaml; print(datetime.date.today()); "
             "print(datetime.date.fromtimestamp(time.time())); "
             "yaml.safe_dump([datetime.date.today(), datetime.datetime.now(datetime.timezone.utc), datetime.date(2027, 1, 1)]); "
             "print(subprocess.run([sys.executable, '-P', '-c', 'import datetime; print(datetime.datetime.now().date())'], "
             "env={}, capture_output=True, text=True).stdout.strip())")
    p = subprocess.run([py, "-c", probe], capture_output=True, text=True, env=_env())
    assert p.returncode == 0, p.stderr
    want = {(date.today() + timedelta(days=400 + k)).isoformat() for k in (0, 1)}
    assert len(p.stdout.split()) == 3 and set(p.stdout.split()) <= want, (p.stdout, want)


# 400 days: every suite found above. 60 days (a date a few weeks after a shipped one): the suites whose
# clock is read inside harnesslib and the planted suites, to keep the run short.
@pytest.mark.parametrize("days", [60, 400])
def test_the_date_suites_pass_with_the_clock_ahead(tmp_path, days):
    py = _clock_python(tmp_path, days)
    suites = DATE_SUITES if days == 400 else [f"tests/{f}" for f in sorted(ALSO_DATED)]
    n = max(1, min(4, os.cpu_count() or 1, len(suites)))   # in parallel shards: the selftest job has 30 minutes

    def shard(files):
        return subprocess.run([py, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--rootdir", ".", *files],
                              cwd=HARNESS, capture_output=True, text=True, env=_env(), timeout=1800)
    with ThreadPoolExecutor(max_workers=n) as ex:
        runs = list(ex.map(shard, [suites[i::n] for i in range(n)]))
    bad = [r for r in runs if r.returncode != 0]
    assert not bad, f"with the clock {days} days ahead:\n" + "\n".join(r.stdout[-5000:] + r.stderr[-1000:] for r in bad)
    for suite in DATE_PLANTS:
        p = subprocess.run([py, str(PLANTS / "run.py"), "--tree", str(ROOT), "--suite", suite,
                            "--work", str(tmp_path / f"plants-{days}-{suite}")],
                           capture_output=True, text=True, env=_env(), timeout=900)
        assert p.returncode == 0, f"planted suite {suite}, clock {days} days ahead:\n{p.stdout[-6000:]}\n{p.stderr[-2000:]}"
