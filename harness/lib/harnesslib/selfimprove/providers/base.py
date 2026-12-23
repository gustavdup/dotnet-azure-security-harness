"""The AI provider interface (4.0.0; interface owned by group F0, implementations by group A1).

One interface, four providers (plan 3.2): copilot (Copilot CLI), claude (Claude Code headless),
claude-subscription (Claude Code signed in with a Claude subscription token), foundry (Claude Code
against Microsoft Foundry), plus fake for tests and plants. A role names its
provider (config.Settings.role), so roles can mix.

Rules every provider keeps (plan 4.1, 4.4):
- RoleCall.instructions is harness-written text only. RoleCall.data is quoted data (issue text,
  evidence, a diff): it goes to the model in a file or on stdin, fenced and labelled as data, and
  never into the command line or an environment variable name.
- The command line is built from fixed strings and RoleSpec values that config.py validated; it is
  returned in RoleOutput.argv so tests can assert it holds nothing untrusted.
- Text roles run with tools "none" (or "read" for plan); only the code role gets "code".
- A value the provider cannot honour (an effort the Copilot cloud agent cannot set) is not an
  error: honours() says so, and the caller reports it.
- Output that must be JSON is checked against its schema (parse_output); a mismatch is a
  ProviderError, never repaired.

Binding contract: scratchpad naming-400.md section 7. Signatures here do not change in wave 1.
"""
from __future__ import annotations

import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from ..model import ModelError, RoleSpec, Usage, check_schema

TOOLS = ("none", "read", "code")


class ProviderError(Exception):
    """The provider could not answer, or answered outside its contract (schema, budget, timeout).
    limit: "turns" or "time" when the call ended because it reached its turn or time limit (the code
    role's edits up to then are still in the working tree; FIX5-10), else ""."""

    def __init__(self, *args, limit: str = ""):
        super().__init__(*args)
        self.limit = limit


@dataclass
class RoleCall:
    role: str                       # model.Role value
    instructions: str               # harness-written prompt (fixed template + harness facts)
    data: dict = field(default_factory=dict)   # quoted data, never instructions
    output_schema: dict | None = None          # model.ROLE_OUTPUT_SCHEMA[role]
    tools: str = "none"             # none | read | code
    workdir: str = ""               # read: a read-only checkout; code: the working tree
    max_budget_usd: float = 0.0     # 0: no cap from the caller (the per-issue budget still applies)
    max_turns: int = 0
    timeout_s: int = 1800

    def __post_init__(self):
        if self.tools not in TOOLS:
            raise ValueError(f"tools must be one of {TOOLS}")


@dataclass
class RoleOutput:
    text: str = ""
    json: dict | None = None
    usage: Usage = field(default_factory=Usage)
    honoured: dict = field(default_factory=lambda: {"model": True, "effort": True})
    notes: list = field(default_factory=list)
    argv: list = field(default_factory=list)


def parse_output(call: RoleCall, text: str) -> tuple[str, dict | None]:
    """(text, json) for a call: JSON parsed and checked when the role has an output schema."""
    if call.output_schema is None:
        return text, None
    try:
        value = json.loads(text)
        check_schema(value, call.output_schema, f"{call.role} output")
    except (ValueError, ModelError) as exc:
        raise ProviderError(f"{call.role}: output refused: {str(exc)[:300]}") from None
    return text, value


class Provider(ABC):
    name = ""
    # Names (never values) of the secrets or variables this provider needs, for doctor and status.
    credentials: tuple = ()

    @abstractmethod
    def run(self, spec: RoleSpec, call: RoleCall) -> RoleOutput:
        """One role call. Raises ProviderError; never returns partial output as success."""

    def honours(self, spec: RoleSpec) -> dict:
        """{"model": bool, "effort": bool}: whether this provider (and engine) applies them."""
        return {"model": True, "effort": True}

    def doctor(self, spec: RoleSpec, env: dict, live: bool = False) -> list:
        """Problems in plain words (empty: ready). live=True may make one tiny call (doctor --live)."""
        return [f"{self.name}: {n} is not set" for n in self.credentials if not str(env.get(n, "")).strip()]
