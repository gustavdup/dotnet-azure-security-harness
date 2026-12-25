"""Provider copilot: the Copilot CLI in a job (copilot -p) for the text roles and for the code role
of engine runner (plan 3.2, facts M2 to M6; group A1). The code role of engine cloud-agent is
group A3's (copilotapi.py) and never runs through this class.

Command line (fixed strings and validated settings values only):

    copilot -p "<fixed sentence>" -s --no-ask-user [--model M] --deny-tool ... [--allow-tool ...]

The prompt (instructions and quoted data) goes on stdin; the -p text is a fixed sentence that
points the CLI at it. Effort has no command-line flag: it goes in a generated settings.json
(effortLevel, with model) in a fresh COPILOT_HOME for this one call (M6). Both are to be proven
live by `self-improve doctor --live`, which checks the answer echoes a word sent on stdin.

Tools per RoleCall.tools:
    none   shell, write and url tools denied; the working folder is an empty scratch folder
    read   the same denials; the CLI's read tools work in the read-only checkout
    code   write and the build and test commands allowed; url tools, git push and download commands denied

Credentials (names only): in an organization's repo the job's own token with
`copilot-requests: write` (no secret); otherwise the secret HARNESS_SI_COPILOT_TOKEN, a fine-grained
token with the Copilot Requests permission, given to the child as COPILOT_GITHUB_TOKEN (M3, M4).
The CLI reports no cost per call: usage is estimated from the prompt and answer size.
"""
from __future__ import annotations

import json
import os
import secrets

from .. import names, sanitize
from ..model import RoleSpec
from . import _cli
from .base import Provider, ProviderError, RoleCall, RoleOutput, parse_output

STDIN_PROMPT = "Your task and its quoted data are on standard input. Follow the task as written there."
DENY_ALWAYS = ("url",)
DENY_NO_CODE = ("shell", "write")
CODE_ALLOW = ("write", "shell(dotnet:*)", "shell(git status)", "shell(git diff:*)", "shell(git log:*)")
CODE_DENY = ("shell(git push:*)", "shell(git remote:*)", "shell(git config:*)", "shell(curl:*)", "shell(wget:*)",
             "shell(gh:*)", "shell(ssh:*)", "shell(scp:*)", "shell(nc:*)")


# The Copilot API hosts (harness/config/egress.yml lists the same; a test keeps them equal). The Copilot CLI
# also needs api.github.com, which the agent container never reaches, so beta.5 refuses this provider for the
# AI roles (si-roles, si-code, si-review): egress.REFUSED, in self-improve switch and in doctor below. The
# cloud agent engine (copilotapi.py) runs on GitHub, not in the container, and is not refused by this rule.
ENDPOINTS = ("api.githubcopilot.com", "api.individual.githubcopilot.com", "api.business.githubcopilot.com")


class CopilotCli(Provider):
    name = "copilot"
    endpoints = ENDPOINTS
    credentials = (names.SECRET_COPILOT_TOKEN,)   # or none: the job token in an organization's repo
    binary = "copilot"
    # The CLI has no path-scoped read denial: roles.py keeps never_send files out of the checkout.
    withholds_paths = False

    def __init__(self, runner=None, which=None, env: dict | None = None, never_send: tuple = (), binary: str = ""):
        self.cli = _cli.Cli(binary or self.binary, runner, which)
        self.env = env
        self.never_send = tuple(never_send)

    def honours(self, spec: RoleSpec) -> dict:
        # The cloud agent has no effort setting (C5); the CLI takes effortLevel from settings.json (M6).
        return {"model": True, "effort": spec.engine != "cloud-agent"}

    def notes(self, spec: RoleSpec, call: RoleCall) -> list:
        out = []
        if spec.engine == "cloud-agent" and spec.effort:
            out.append(f"effort {spec.effort} not honoured: Copilot cloud agent has no effort setting")
        if call.max_budget_usd:
            out.append("copilot: the CLI has no spend cap per call; the per-issue budget is checked between calls")
        return out

    def tool_args(self, tools: str) -> list:
        allow, deny = (), DENY_ALWAYS
        if tools in ("none", "read"):
            deny = DENY_NO_CODE + DENY_ALWAYS
        else:
            allow, deny = CODE_ALLOW, DENY_ALWAYS + CODE_DENY
        out = []
        for t in allow:
            out += ["--allow-tool", t]
        for t in deny:
            out += ["--deny-tool", t]
        return out

    def argv(self, spec: RoleSpec, call: RoleCall) -> list:
        a = [self.cli.binary, "-p", STDIN_PROMPT, "-s", "--no-ask-user"]
        if spec.model and spec.model != "auto":
            a += ["--model", spec.model]
        return a + self.tool_args(call.tools)

    def settings_json(self, spec: RoleSpec) -> dict:
        out = {}
        if spec.model and spec.model != "auto":
            out["model"] = spec.model
        if spec.effort and spec.engine != "cloud-agent":
            out["effortLevel"] = spec.effort
        return out

    def child_env(self, home: str) -> dict:
        env = self.env if self.env is not None else os.environ
        token = _cli.first(env, names.SECRET_COPILOT_TOKEN, "COPILOT_GITHUB_TOKEN")
        extra = {"COPILOT_HOME": home}
        if token:
            extra["COPILOT_GITHUB_TOKEN"] = token
        else:   # organization billing: the job token with copilot-requests: write (M3)
            extra["GITHUB_TOKEN"] = _cli.first(env, "GITHUB_TOKEN")
        return _cli.scrubbed_env(env, extra)

    def run(self, spec: RoleSpec, call: RoleCall) -> RoleOutput:
        if spec.engine == "cloud-agent" and call.tools == "code":
            raise ProviderError("copilot: the code role with engine cloud-agent is assigned through the API, not the CLI")
        mark = sanitize.boundary()
        prompt = _cli.render(call, mark)
        argv = self.argv(spec, call)
        home = _cli.scratch_dir("si-copilot-home-")
        (home / "settings.json").write_text(json.dumps(self.settings_json(spec), indent=1) + "\n")
        cwd = call.workdir if call.tools != "none" and call.workdir else str(_cli.scratch_dir("si-role-"))
        answer = self.cli.run(argv, prompt, self.child_env(str(home)), cwd, call.timeout_s, tools=call.tools).strip()
        if call.output_schema is not None:
            answer = _strip_fence(answer)
        text, value = parse_output(call, answer)
        return RoleOutput(text=text, json=value, usage=_cli.estimate(prompt, answer), honoured=self.honours(spec),
                          notes=self.notes(spec, call), argv=argv)

    def doctor(self, spec: RoleSpec, env: dict, live: bool = False) -> list:
        problems = []
        if spec.engine != "cloud-agent":
            from ..egress import REFUSED
            problems.append(f"{self.name}: {REFUSED['copilot']}")
        if not _cli.first(env, names.SECRET_COPILOT_TOKEN, "COPILOT_GITHUB_TOKEN", "GITHUB_TOKEN"):
            problems.append(f"{self.name}: no credential: in an organization's repo give the job "
                            f"copilot-requests: write; otherwise set the secret {names.SECRET_COPILOT_TOKEN}")
        can_call = False   # refused under the agent container (beta.5); the cloud agent has no live test
        if spec.engine == "cloud-agent" and spec.effort:
            problems.append(f"{self.name}: effort {spec.effort} not honoured: Copilot cloud agent has no effort setting "
                            "(closest option: engine runner, or a stronger or lighter model)")
        return problems + (self.live_check(spec) if live and can_call else [])

    def live_check(self, spec: RoleSpec) -> list:
        word = "check-" + secrets.token_hex(4)
        call = RoleCall(role=spec.role, instructions="Reply with the word in the quoted data and nothing else.",
                        data={"word": word}, tools="none", timeout_s=180)
        try:
            out = self.run(RoleSpec(spec.role, spec.provider, spec.model, spec.effort), call)
        except ProviderError as exc:
            return [f"{self.name}: role {spec.role} (model {spec.model}, effort {spec.effort}): {exc}"]
        return [] if word in out.text else [f"{self.name}: role {spec.role}: the test call did not echo the word "
                                            "(the prompt on standard input did not arrive)"]


def _strip_fence(answer: str) -> str:
    """A JSON answer wrapped in one markdown code fence (```json ... ```) is unwrapped; nothing else is repaired."""
    s = answer.strip()
    if s.startswith("```") and s.endswith("```"):
        lines = s.split("\n")
        if len(lines) >= 3:
            return "\n".join(lines[1:-1]).strip()
    return s
