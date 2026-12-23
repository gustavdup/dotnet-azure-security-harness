"""4.0.0-beta.4 FIX7-8: the SI-4 artifact lookup of si-code, si-push and si-assign asks a zero once more
after a pause, and a leg that does nothing says so as a notice on the run page."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
import yaml

HARNESS = Path(__file__).resolve().parents[1]


def _workflow():
    return yaml.safe_load((HARNESS.parent / ".github" / "workflows" / "self-improve.yml").read_text())


def test_the_three_lookups_are_the_same_script():
    jobs = _workflow()["jobs"]
    runs = {j: next(s for s in jobs[j]["steps"] if s.get("id") == "todo")["run"] for j in ("si-code", "si-push", "si-assign")}
    assert len(set(runs.values())) == 1 and "sleep 10" in runs["si-code"]


def _todo_run(tmp_path, answers):
    """Run si-code's todo step with a fake gh that answers `answers` in turn (None: gh fails)."""
    script = next(s for s in _workflow()["jobs"]["si-code"]["steps"] if s.get("id") == "todo")["run"]
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    state = tmp_path / "calls"
    state.write_text("0")
    lines = "\n".join(f'  {i}) {"exit 1" if a is None else "echo " + str(a)} ;;' for i, a in enumerate(answers))
    (bin_ / "gh").write_text(f'#!/usr/bin/env bash\nn=$(cat "{state}"); echo $((n+1)) > "{state}"\ncase "$n" in\n{lines}\n  *) echo 0 ;;\nesac\n')
    (bin_ / "sleep").write_text(f'#!/usr/bin/env bash\necho "$1" >> "{tmp_path}/slept"\n')
    for f in ("gh", "sleep"):
        (bin_ / f).chmod(0o755)
    out = tmp_path / "out"
    out.write_text("")
    env = dict(os.environ, PATH=f"{bin_}:{os.environ['PATH']}", GITHUB_OUTPUT=str(out), GITHUB_REPOSITORY="acme/app",
               GITHUB_RUN_ID="1", NAME="si-start-7")
    p = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    return out.read_text(), p.stdout, int(state.read_text()), (tmp_path / "slept").exists()


@pytest.mark.parametrize("answers,found,calls,slept", [
    ([1], True, 1, False),             # there: one lookup
    ([None], True, 1, False),          # unreadable: try the download
    ([0, 1], True, 2, True),           # FIX7-8: a lagging list is asked once more after a pause
    ([0, 0], False, 2, True),          # nothing twice: a notice, not only a log line
])
def test_si4_lookup_retries_a_zero_once_and_says_when_it_skips(tmp_path, answers, found, calls, slept):
    output, log, n, waited = _todo_run(tmp_path, answers)
    assert ("found=yes" in output) is found and n == calls and waited is slept
    if not found:
        assert "::notice title=Nothing to do in this leg::" in log and "si-start-7" in log
