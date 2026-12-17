"""3.3.1 group W3: gate plants that do not depend on the day or the hour the suite runs.

- y-checkov-first-baseline-ok failed whenever today != SNAPSHOT: the dates in .harness moved only in
  the pull request commit, so every pull request also changed rollout.yml outside `baselines:` and the
  first-baseline rule (3.3.1 F-04) never applied. The base commit's dates now move by the same days.
- a2-offset-moved assumed a base clock of UTC+2 (the template is UTC+0 since #159) and took the expected
  day from the judge's clock, so it failed near midnight. The base and the pull request now use clocks
  26 hours apart, and the expected day comes from the verdict's own generated_at."""
from __future__ import annotations

import datetime as dt
import json
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
PLANTS = ROOT / "harness" / "validate" / "plants"
sys.path.insert(0, str(PLANTS))
import gate as G  # noqa: E402


@pytest.fixture(scope="module")
def sim(tmp_path_factory):
    d = tmp_path_factory.mktemp("w3") / "sim"
    G.build_sim(ROOT, d)
    return d


def _prepared(sim, tmp_path, name, days):
    repo = tmp_path / "repo"
    shutil.copytree(sim, repo, symlinks=True)
    plant = G.SCENARIOS[name][0]
    base = G.prepare(repo, plant, name, dt.timedelta(days=days))
    changed = subprocess.run(["git", "-C", str(repo), "diff", "--name-only", base, "HEAD"], capture_output=True, text=True,
                             check=True).stdout.split()
    return repo, base, changed


@pytest.mark.parametrize("days", [0, 1, 40])
def test_the_first_baseline_plant_changes_only_the_baseline_file_on_any_day(sim, tmp_path, days):
    _, _, changed = _prepared(sim, tmp_path, "y-checkov-first-baseline-ok", days)
    assert changed == [".harness/baselines/checkov.baseline.json"]


@pytest.mark.parametrize("days", [0, 1])
def test_the_bicep_named_as_baseline_plant_still_changes_the_bicep(sim, tmp_path, days):
    _, _, changed = _prepared(sim, tmp_path, "y-checkov-baseline-names-bicep", days)
    assert "infra/main.bicep" in changed and ".harness/rollout.yml" in changed


def test_base_and_pull_request_dates_move_alike(sim, tmp_path):
    repo, base, _ = _prepared(sim, tmp_path, "y-checkov-first-baseline-ok", 1)
    base_roll = subprocess.run(["git", "-C", str(repo), "show", f"{base}:.harness/rollout.yml"], capture_output=True, text=True,
                               check=True).stdout
    tmpl = (ROOT / "harness/templates/settings/rollout.yml").read_text()
    assert base_roll != tmpl and base_roll == (repo / ".harness/rollout.yml").read_text()
    assert "2027-01-17" in base_roll and "backlog_blocks_from: 2027-01-16" not in base_roll


def test_the_plant_edits_dates_as_written(sim, tmp_path):
    """A plant that rewrites a date by its SNAPSHOT text still finds it once the base was moved."""
    _, _, changed = _prepared(sim, tmp_path, "y-checkov-baseline-names-bicep", 3)
    assert changed


def test_the_offset_plant_uses_clocks_a_full_day_apart(sim, tmp_path):
    repo, base, changed = _prepared(sim, tmp_path, "a2-offset-moved", 0)
    assert changed == [".harness/rollout.yml"]
    show = subprocess.run(["git", "-C", str(repo), "show", f"{base}:.harness/rollout.yml"], capture_output=True, text=True,
                          check=True).stdout
    assert f"timezone_offset_hours: {G.BASE_OFFSET}" in show
    assert f"timezone_offset_hours: {G.PR_OFFSET}" in (repo / ".harness/rollout.yml").read_text()
    assert G.PR_OFFSET - G.BASE_OFFSET > 24


def _verdict_ctx(tmp_path, today, generated_at, pr_off=G.PR_OFFSET):
    (tmp_path / ".harness").mkdir(exist_ok=True)
    (tmp_path / ".harness/rollout.yml").write_text(f"version: 1\ntimezone_offset_hours: {pr_off}\n")
    (tmp_path / "harness-out/archive").mkdir(parents=True, exist_ok=True)
    (tmp_path / "harness-out/archive/verdict.json").write_text(json.dumps({"today": today, "generated_at": generated_at}))
    return SimpleNamespace(rows={}, res={}, counts={}, v="", repo=tmp_path, base=tmp_path, tree=ROOT, log="", jobs=[])


WANT = G.SCENARIOS["a2-offset-moved"][2]


# Times on either side of UTC midnight, of UTC+2 midnight (the run that failed) and of the two offsets' own.
@pytest.mark.parametrize("at", ["2026-12-16T21:59:59Z", "2026-12-16T22:00:00Z", "2026-12-16T23:59:59Z", "2026-12-17T00:00:00Z",
                                "2026-12-17T09:59:59Z", "2026-12-17T10:00:00Z", "2026-12-17T11:59:59Z", "2026-12-17T12:00:00Z"])
def test_the_offset_plant_is_judged_by_the_verdicts_own_clock(tmp_path, at):
    t = dt.datetime.strptime(at, "%Y-%m-%dT%H:%M:%SZ")
    base_day = (t + dt.timedelta(hours=G.BASE_OFFSET)).date().isoformat()
    pr_day = (t + dt.timedelta(hours=G.PR_OFFSET)).date().isoformat()
    assert base_day != pr_day
    assert G.exact(WANT[0], _verdict_ctx(tmp_path, base_day, at))[0]
    # A gate that read the pull request's clock shows another day: never OK, whatever the hour.
    assert not G.exact(WANT[0], _verdict_ctx(tmp_path, pr_day, at))[0]


def test_a_scenario_that_cannot_tell_the_clocks_apart_is_not_ok(tmp_path):
    at = "2026-12-16T12:00:00Z"
    assert not G.exact(f"TODAY:{G.BASE_OFFSET}", _verdict_ctx(tmp_path, "2026-12-16", at, pr_off=G.BASE_OFFSET))[0]
    assert not G.exact("TODAY:0", _verdict_ctx(tmp_path, "2026-12-16", at, pr_off=2))[0]


def test_a_verdict_without_its_time_is_not_ok(tmp_path):
    assert not G.exact(WANT[0], _verdict_ctx(tmp_path, "2026-12-16", ""))[0]
