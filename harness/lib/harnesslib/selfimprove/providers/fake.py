"""The fake provider for tests and plants (no network, no cost). Group F0 wrote the first version
so wave 1 can test against it at once; group A1 owns it from then on and may extend it, keeping
these behaviours (other groups' tests rely on them).

    FakeProvider()                         default answers below
    FakeProvider(script={"review": [...]}) answers per role, used in order; the last one repeats
    env HARNESS_SI_FAKE_PROVIDER=<file>    the same script as JSON (for a CLI subprocess)

A scripted answer is a string (the model's raw text) or {"text": ..., "usd": ..., "error": ...};
"error" makes the call raise ProviderError. Every call is recorded in .calls as (role, spec, call),
and the prompt it would have sent (providers._cli.render, the same text a real provider sends) in
.prompts, so tests and plants can check what would leave the runner.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from .. import sanitize
from ..model import RoleSpec, Usage
from . import _cli
from .base import Provider, ProviderError, RoleCall, RoleOutput, parse_output

SCRIPT_ENV = "HARNESS_SI_FAKE_PROVIDER"
DEFAULTS = {
    "create_issue": "The harness found this and explains it here (fake provider).",
    "review_issue": json.dumps({"ok": True, "concerns": [], "risk": "low"}),
    "plan": "1. Change the smallest thing that closes the gap.\n2. Add a test for it. (fake provider)",
    "code": "",
    "review": json.dumps({"verdict": "pass", "findings": []}),
}
COST_USD = 0.01


class FakeProvider(Provider):
    name = "fake"
    withholds_paths = True   # sends nothing anywhere

    def __init__(self, script: dict | None = None, honour_effort: bool = True, never_send: tuple = (), env=None):
        if script is None and os.environ.get(SCRIPT_ENV):
            script = json.loads(Path(os.environ[SCRIPT_ENV]).read_text())
        self.script = {k: list(v) if isinstance(v, list) else [v] for k, v in (script or {}).items()}
        self.honour_effort = honour_effort
        self.calls: list = []
        self.prompts: list = []
        self.never_send = tuple(never_send)

    def honours(self, spec: RoleSpec) -> dict:
        return {"model": True, "effort": self.honour_effort}

    def run(self, spec: RoleSpec, call: RoleCall) -> RoleOutput:
        self.calls.append((call.role, spec, call))
        try:   # recording never changes the answer (data a real provider would refuse is still answered)
            self.prompts.append(_cli.render(call, sanitize.boundary()))
        except (ValueError, TypeError):
            self.prompts.append(None)
        answers = self.script.get(call.role)
        answer = (answers.pop(0) if len(answers) > 1 else answers[0]) if answers else DEFAULTS.get(call.role, "")
        usd = COST_USD
        if isinstance(answer, dict):
            if answer.get("error"):
                raise ProviderError(str(answer["error"]))
            usd = float(answer.get("usd", COST_USD))
            answer = answer.get("text", "")
        text, value = parse_output(call, answer)
        return RoleOutput(text=text, json=value, usage=Usage(usd=usd, estimated=False, tokens_in=1000, tokens_out=100),
                          honoured=self.honours(spec),
                          argv=["fake", "--role", call.role, "--model", spec.model, "--effort", spec.effort])
