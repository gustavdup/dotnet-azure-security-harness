"""4.0.0-beta.7, the beta group, PR A: every pull request gate check declares its mode (light or full) in
checks.yml (PR-04 excepted, see UNDECLARED), seeded from the jobs pr-gate.yml runs in a light gate. A test keeps the two in step: a check is
light exactly when its job runs without the mode job's `light == 'false'` condition (the quick checks), and
that set of jobs is the aggregator's DRAFT_JOBS. Nothing reads `mode` to decide an outcome yet."""
from pathlib import Path

import yaml

from harnesslib import aggregate as A
from harnesslib import policy as P

ROOT = Path(__file__).resolve().parents[2]
CHECKS = ROOT / "harness" / "config" / "checks.yml"
PR_GATE = ROOT / ".github" / "workflows" / "pr-gate.yml"
FULL_ONLY = "needs.mode.outputs.light == 'false'"
NOT_SCAN_JOBS = {"mode", "verdict", "comment", "notify"}


def _raw_pr_gate() -> list[dict]:
    return yaml.safe_load(CHECKS.read_text())["workflows"]["pr-gate"]["checks"]


def _light_jobs() -> set[str]:
    jobs = yaml.safe_load(PR_GATE.read_text())["jobs"]
    return {jid for jid, j in jobs.items() if jid not in NOT_SCAN_JOBS and FULL_ONLY not in str(j.get("if", ""))}


# PR-04's lines are the context of the sentinel's K-requires-central canary patch (integrity-locked), so its
# `mode: light` lands together with that patch's update, in a pull request with the owner's label.
UNDECLARED = {"PR-04"}


def test_every_pr_gate_check_declares_its_mode():
    missing = {c["id"] for c in _raw_pr_gate() if c.get("mode") not in P.MODES}
    assert missing == UNDECLARED, missing
    # The one undeclared check runs in a light job, so it is light once declared (nothing reads mode yet).
    jobs = {c["id"]: c["job"] for c in _raw_pr_gate()}
    assert all(jobs[cid] in _light_jobs() for cid in UNDECLARED)


def test_the_light_jobs_are_the_draft_jobs():
    assert _light_jobs() == set(A.DRAFT_JOBS) == {"secrets", "semgrep", "policy"}


def test_mode_matches_the_jobs_the_light_gate_runs():
    light = _light_jobs()
    reg = P.load_registry(CHECKS)
    declared = [c for c in reg.workflows["pr-gate"] if c.id not in UNDECLARED]
    wrong = [(c.id, c.job, c.mode) for c in declared if (c.mode == "light") != (c.job in light)]
    assert not wrong, wrong
    assert sorted(c.id for c in declared if c.mode == "light") + sorted(UNDECLARED) == sorted(
        ["PR-02", "PR-02-HX", "PR-05", "PR-04-KEYS", "PR-09", "WF-01", "WF-02", "HX-SUPPRESS", "HX-BOTPR"]) + ["PR-04"]


def test_the_light_list_matches_the_guide():
    # USING.md "light gate" row names the quick checks; the registry's light list is the same set.
    text = (ROOT / "harness" / "docs" / "USING.md").read_text()
    row = next(line for line in text.splitlines() if line.startswith("| **light gate** |"))
    reg = P.load_registry(CHECKS)
    for c in reg.workflows["pr-gate"]:
        assert (f"{c.id}," in row or f"{c.id})" in row) == (c.mode == "light" or c.id in UNDECLARED), c.id


def test_the_canary_patch_still_matches_pr04():
    # Guard for the reason above: the PR-04 line stays exactly as the canary patch expects until both change.
    patch = (ROOT / "harness" / "validate" / "sentinel" / "canaries" / "K-requires-central.patch").read_text()
    old = next(ln[1:] for ln in patch.splitlines() if ln.startswith("-      - { id: PR-04,"))
    assert old in CHECKS.read_text().splitlines()


def test_a_check_without_mode_is_full():
    # A new entry (a person's, or a D14 agent-added check) that leaves mode out runs in the full gate only.
    assert P.CheckDef(id="X", name="X", owner="o").mode == "full"
