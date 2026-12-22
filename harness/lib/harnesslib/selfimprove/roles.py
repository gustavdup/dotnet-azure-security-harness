"""The text roles (create_issue, review_issue, plan, review): prompt from the fixed templates in
harness/selfimprove/prompts/ plus harness-written facts, data passed as quoted data, output checked
against model.ROLE_OUTPUT_SCHEMA. Refuses to send when data is not approved, a never_send path is
in the data, or the secrets scan finds something.

Stub from group F0 (4.0.0 wave 0). Owner from now on: group A1. Keep the names and signatures
below (other groups build against them; scratchpad naming-400.md); add anything else you need.
Until built, each function raises NotImplementedError, which the CLI reports as exit 4 (never a pass).
"""
from __future__ import annotations

def run(role: str, settings, task_data: dict, provider=None):
    """providers.RoleOutput for one role (provider: an instance, else providers.get(spec.provider))."""
    raise NotImplementedError("harnesslib.selfimprove.roles: built by group A1")


def cmd_role(a) -> int:
    raise NotImplementedError("harnesslib.selfimprove.roles: built by group A1")
