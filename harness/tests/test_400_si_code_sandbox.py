"""The code call sets CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1; Claude Code then refuses to start without
bubblewrap (live run 51270336046: provider_error "bubblewrap is required for subprocess env scrubbing").
The si-code job must install bubblewrap and prove it starts before the code call."""
from pathlib import Path

import yaml

from harnesslib.selfimprove.providers import claude_code

ROOT = Path(__file__).resolve().parents[2]
WF = ROOT / ".github" / "workflows" / "self-improve.yml"


def _steps(job):
    doc = yaml.safe_load(WF.read_text(encoding="utf-8"))
    return doc["jobs"][job]["steps"]


def test_code_call_still_scrubs_the_environment():
    assert claude_code.SCRUB_ENV == {"CLAUDE_CODE_SUBPROCESS_ENV_SCRUB": "1"}


def test_si_code_installs_and_probes_bubblewrap_before_the_code_call():
    steps = _steps("si-code")
    names = [s.get("name", "") for s in steps]
    sandbox = next(i for i, n in enumerate(names) if n.startswith("Command sandbox for the code call"))
    cli = next(i for i, n in enumerate(names) if n.startswith("AI command line"))
    code = next(i for i, s in enumerate(steps) if "self-improve code" in (s.get("run") or "")
                or "harnesslib self-improve" in (s.get("run") or "") and i > sandbox)
    assert cli < sandbox < code
    run = steps[sandbox]["run"]
    assert "bubblewrap" in run and "bwrap " in run
    assert "exit 3" in run  # a sandbox that cannot start stops the job, never a silent fallback
    cond = steps[sandbox]["if"]
    assert "claude" in cond and "foundry" in cond
