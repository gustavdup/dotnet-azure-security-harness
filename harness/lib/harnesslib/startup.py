"""PR-10 (pull requests) and EST-10 (nightly, default branch): the app starts (plan 5.2).
Selection uses the event payload only; a skipped run writes NOT_RUN not_selected with the reason
(result.not_selected), never PASS.

Stub from group F0 (4.0.0 wave 0). Owner from now on: group N2. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

CHECK_IDS = ("PR-10", "EST-10")


def selected(event: dict, smoke, changed_files: list, agent_logins: list) -> tuple:
    """(run: bool, why: str) for PR-10 under app.yml startup_smoke (app.StartupSmoke)."""
    raise NotImplementedError("harnesslib.startup: built by group N2")


def main(a) -> int:
    """`python -m harnesslib startup-smoke --check PR-10|EST-10 --select|--run`"""
    raise NotImplementedError("harnesslib.startup: built by group N2")
