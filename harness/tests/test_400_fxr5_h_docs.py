"""4.0.0 FX-R5 group H: the docs say what the code does.

FIX5-5: the jobs that read the switch now (they pass HARNESS_SI_VARS_TOKEN) and the writing jobs that
act on the run's start value are named in USING, SELF-IMPROVEMENT and the workflow's header, and the
lists match the workflow. The upgrade steps from beta.2 name the caller line, the WF-02 step and
agents-md."""
from __future__ import annotations

from pathlib import Path

import yaml

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
WF = ROOT / ".github" / "workflows" / "self-improve.yml"
USING = (HARNESS / "docs" / "USING.md").read_text()
SI = (HARNESS / "docs" / "SELF-IMPROVEMENT.md").read_text()


def _jobs():
    data = yaml.safe_load(WF.read_text())
    reads, start = set(), set()
    for name, job in data["jobs"].items():
        text = yaml.safe_dump(job)
        if "HARNESS_SI_VARS_TOKEN" in text:
            reads.add(name)
        elif any(v == "write" for v in (job.get("permissions") or {}).values()) and name not in ("si-switch", "si-health", "si-send", "si-detect"):
            start.add(name)
    return reads, start


def test_the_jobs_that_read_the_switch_now_are_the_ones_the_docs_name():
    reads, start = _jobs()
    assert reads == {"si-roles", "si-publish", "si-code", "si-push", "si-assign", "si-approve-runs", "si-judge", "si-review"}
    header = WF.read_text().split("\n\n", 1)[0]
    for job in reads | start:
        assert f"`{job}`" in USING, job
        assert f"`{job}`" in SI, job
        assert job in header, job


def test_the_upgrade_steps_from_beta_2_are_written():
    i = USING.index("**Upgrading from 4.0.0-beta.2 to 4.0.0-beta.3**")
    text = USING[i:USING.index("### Beta releases (opt in)")]
    assert "HARNESS_SI_VARS_TOKEN: ${{ secrets.HARNESS_SI_VARS_TOKEN }}" in text
    assert "wf-expression-injection" in text and "wf-baseline" in text
    assert "agents-md --write" in text and "never at repo level" in " ".join(text.split())
