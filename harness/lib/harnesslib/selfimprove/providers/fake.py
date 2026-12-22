"""The fake provider for tests and plants (no network, no cost). Group F0 wrote the first version
so wave 1 can test against it at once; group A1 owns it from then on and may extend it, keeping
these behaviours (other groups' tests rely on them).

    FakeProvider()                         default answers below
    FakeProvider(script={"review": [...]}) answers per role, used in order; the last one repeats
    env HARNESS_SI_FAKE_PROVIDER=<file>    the same script as JSON (for a CLI subprocess)

A scripted answer is a string (the model's raw text) or {"text": ..., "usd": ..., "error": ...,
"edits": {...}}; "error" makes the call raise ProviderError. "edits" (the code role only, tools
"code") changes the working tree the way a coder would: {"path": "new text"} writes a file, a null
value deletes it, so the code role works from the command line too (an end-to-end run through the
real commands). Every call is recorded in .calls as (role, spec, call), and the prompt it would have
sent (providers._cli.render, the same text a real provider sends) in .prompts, so tests and plants
can check what would leave the runner.

From a script file, each command line run starts at the first answer again, unless the file has
"_advance": true: then a used answer is taken out of the file, so the next run gets the next one
(attempt 1, then attempt 2). HARNESS_SI_FAKE_PROVIDER_LOG=<file> appends one JSON line per call
(role, tools, model, effort, max_budget_usd), never the prompt.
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
LOG_ENV = "HARNESS_SI_FAKE_PROVIDER_LOG"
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
        self.script_file = None
        if script is None and os.environ.get(SCRIPT_ENV):
            self.script_file = Path(os.environ[SCRIPT_ENV])
            script = json.loads(self.script_file.read_text())
        script = dict(script or {})
        self.advance = bool(script.pop("_advance", False)) and self.script_file is not None
        self.script = {k: list(v) if isinstance(v, list) else [v] for k, v in script.items()}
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
        self._save()
        self._log(spec, call)
        usd = COST_USD
        if isinstance(answer, dict):
            if answer.get("error"):
                raise ProviderError(str(answer["error"]))
            usd = float(answer.get("usd", COST_USD))
            if answer.get("edits") and call.tools == "code" and call.workdir:
                _edit(Path(call.workdir), answer["edits"])
            answer = answer.get("text", "")
        text, value = parse_output(call, answer)
        return RoleOutput(text=text, json=value, usage=Usage(usd=usd, estimated=False, tokens_in=1000, tokens_out=100),
                          honoured=self.honours(spec),
                          argv=["fake", "--role", call.role, "--model", spec.model, "--effort", spec.effort])

    def _save(self) -> None:
        if self.advance:
            self.script_file.write_text(json.dumps({"_advance": True, **self.script}, indent=1))

    def _log(self, spec: RoleSpec, call: RoleCall) -> None:
        log = os.environ.get(LOG_ENV, "")
        if log:
            with open(log, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"role": call.role, "tools": call.tools, "model": spec.model, "effort": spec.effort,
                                     "max_budget_usd": call.max_budget_usd}, sort_keys=True) + "\n")


def _edit(workdir: Path, edits: dict) -> None:
    """A scripted coder's edits, inside the working tree only (a path that leaves it is refused)."""
    root = workdir.resolve()
    for rel, text in edits.items():
        target = (root / str(rel)).resolve()
        if root not in target.parents:
            raise ProviderError(f"fake edit outside the working tree: {rel!r}")
        if text is None:
            target.unlink(missing_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(str(text))
