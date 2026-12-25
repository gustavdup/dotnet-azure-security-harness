"""Provider claude: Claude Code headless (claude -p --bare) with an Anthropic API key or key-less
federation (plan 3.2, facts K1 to K5; group A1).

Command line (fixed strings and validated settings values only; the prompt goes on stdin):

    claude -p --bare --output-format json [--model M] --effort E --max-turns N
           [--max-budget-usd B] [--json-schema S] --allowedTools ... --disallowedTools ... [--permission-mode acceptEdits]

Tools per RoleCall.tools:
    none   every tool denied; the working folder is an empty scratch folder
    read   Read, Glob and Grep only, in the read-only checkout; never_send paths denied for Read and Grep
    code   read tools, Edit and Write, and the build and test commands; web tools, git push and
           download commands denied. Permission rules are enforced by Claude Code, not by the model (K3).

Credentials (names only): HARNESS_SI_ANTHROPIC_API_KEY (given to the child as ANTHROPIC_API_KEY), or
key-less federation (HARNESS_SI_ANTHROPIC_FEDERATION_RULE_ID and HARNESS_SI_ANTHROPIC_ORGANIZATION_ID;
the workflow's exchange step puts the short-lived credential in ANTHROPIC_API_KEY or
ANTHROPIC_AUTH_TOKEN). Model and effort are both honoured (--model, --effort).
"""
from __future__ import annotations

import json
import os
import secrets

from .. import names, sanitize
from ..model import RoleSpec, Usage
from . import _cli
from .base import Provider, ProviderError, RoleCall, RoleOutput, parse_output

READ_TOOLS = ("Read", "Glob", "Grep")
WRITE_TOOLS = ("Edit", "Write", "NotebookEdit")
WEB_TOOLS = ("WebFetch", "WebSearch")
OTHER_TOOLS = ("Bash", "Task")
CODE_COMMANDS = ("Bash(dotnet restore:*)", "Bash(dotnet build:*)", "Bash(dotnet test:*)", "Bash(dotnet format:*)",
                 "Bash(git status:*)", "Bash(git diff:*)", "Bash(git log:*)")
CODE_DENIED = ("Bash(git push:*)", "Bash(git remote:*)", "Bash(git config:*)", "Bash(curl:*)", "Bash(wget:*)",
               "Bash(gh:*)", "Bash(ssh:*)", "Bash(scp:*)", "Bash(nc:*)")
# Variables the child may keep (besides _cli.BASE_ENV): its own credential and settings.
PASS_ENV = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL")
QUIET_ENV = {"DISABLE_AUTOUPDATER": "1", "DISABLE_TELEMETRY": "1", "DISABLE_ERROR_REPORTING": "1",
             "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"}
# The code role's build and test commands run code from the checkout: Claude Code strips its own
# credential (CLAUDE_CODE_OAUTH_TOKEN, ANTHROPIC_API_KEY, cloud keys) from every child it starts when
# this is set. It is on by default only when GITHUB_ACTIONS is true, which the allowlisted child
# environment does not carry. It also forces permission mode default: Edit, Write and the build
# commands are allowed by name (--allowedTools), so the code role keeps working.
SCRUB_ENV = {"CLAUDE_CODE_SUBPROCESS_ENV_SCRUB": "1"}


class ClaudeCode(Provider):
    name = "claude"
    credentials = (names.SECRET_ANTHROPIC_API_KEY, names.VAR_ANTHROPIC_FEDERATION_RULE_ID,
                   names.VAR_ANTHROPIC_ORGANIZATION_ID)   # the key, or the two federation variables
    binary = "claude"
    withholds_paths = True   # never_send globs become Read and Grep deny rules
    extra_denied: tuple = ()   # deny rules a subclass adds for every tools setting (claude_subscription.py)
    counts_usd = True          # the call's cost counts toward the USD limits (a subscription does not)

    def __init__(self, runner=None, which=None, env: dict | None = None, never_send: tuple = (), binary: str = ""):
        self.cli = _cli.Cli(binary or self.binary, runner, which)
        self.env = env
        self.never_send = tuple(never_send)

    # ---------------------------------------------------------------- command line
    def tool_args(self, tools: str) -> list:
        if tools == "none":
            allowed, denied = (), READ_TOOLS + WRITE_TOOLS + WEB_TOOLS + OTHER_TOOLS
        elif tools == "read":
            allowed = READ_TOOLS
            denied = WRITE_TOOLS + WEB_TOOLS + OTHER_TOOLS + tuple(
                f"{t}({g})" for g in self.never_send for t in ("Read", "Grep"))
        else:
            allowed = READ_TOOLS + ("Edit", "Write") + CODE_COMMANDS
            denied = WEB_TOOLS + ("Task", "NotebookEdit") + CODE_DENIED + tuple(
                f"{t}({g})" for g in self.never_send for t in ("Read", "Grep", "Edit", "Write"))
        denied += tuple(self.extra_denied)
        # One value per rule (the options take several values), so a glob with a comma stays whole.
        out = []
        if allowed:
            out += ["--allowedTools", *allowed]
        out += ["--disallowedTools", *denied]
        if tools == "code":
            out += ["--permission-mode", "acceptEdits"]
        return out

    def mode_args(self, call: RoleCall) -> list:
        """What keeps the child from loading anything from the runner or the checkout: --bare (no
        hooks, skills, plugins, MCP servers, auto memory or CLAUDE.md; API key or Foundry sign-in only)."""
        return ["--bare"]

    def argv(self, spec: RoleSpec, call: RoleCall) -> list:
        a = [self.cli.binary, "-p", *self.mode_args(call), "--output-format", "json"]
        if spec.model and spec.model != "auto":
            a += ["--model", spec.model]
        if spec.effort:
            a += ["--effort", spec.effort]
        a += ["--max-turns", str(_cli.turns(call))]
        if call.max_budget_usd and self.counts_usd:
            a += ["--max-budget-usd", f"{float(call.max_budget_usd):.2f}"]
        if call.output_schema is not None:
            a += ["--json-schema", json.dumps(call.output_schema, separators=(",", ":"), sort_keys=True)]
        return a + self.tool_args(call.tools)

    def child_env(self) -> dict:
        env = self.env if self.env is not None else os.environ
        extra = {k: env.get(k, "") for k in PASS_ENV}
        if not extra["ANTHROPIC_API_KEY"]:
            extra["ANTHROPIC_API_KEY"] = _cli.first(env, names.SECRET_ANTHROPIC_API_KEY)
        return _cli.scrubbed_env(env, {**extra, **QUIET_ENV})

    # ---------------------------------------------------------------- the call
    def run(self, spec: RoleSpec, call: RoleCall) -> RoleOutput:
        mark = sanitize.boundary()
        prompt = _cli.render(call, mark)
        argv = self.argv(spec, call)
        cwd = call.workdir if call.tools != "none" and call.workdir else str(_cli.scratch_dir("si-role-"))
        env = self.child_env()
        if call.tools == "code":
            env.update(SCRUB_ENV)
        try:
            raw = self.cli.run(argv, prompt, env, cwd, call.timeout_s, tools=call.tools)
        except _cli.ExitError as exc:
            # Claude Code exits 1 when the result is an error and says why in the JSON result on stdout,
            # with nothing on stderr (LIVE4-4): that reason is the error, not the tail of the JSON.
            why = self.result_error(exc.stdout)
            if why:
                raise ProviderError(f"{exc.binary}: exit {exc.returncode}: the call ended with {why}",
                                    limit=self.limit_of(why)) from None
            raise
        answer, usage = self.parse(raw, prompt)
        text, value = parse_output(call, answer)
        return RoleOutput(text=text, json=value, usage=usage, honoured=self.honours(spec),
                          notes=self.notes(spec, call), argv=argv)

    def parse(self, raw: str, prompt: str) -> tuple[str, Usage]:
        try:
            env = json.loads(raw.strip().splitlines()[-1] if raw.strip() else "")
        except (ValueError, IndexError):
            try:
                env = json.loads(raw)
            except ValueError:
                raise ProviderError(f"{self.name}: the answer is not the expected JSON envelope") from None
        if isinstance(env, list):   # stream form: the last "result" event
            env = next((e for e in reversed(env) if isinstance(e, dict) and e.get("type") == "result"), {})
        if not isinstance(env, dict) or env.get("type", "result") != "result":
            raise ProviderError(f"{self.name}: no result in the answer")
        if env.get("is_error") or str(env.get("subtype", "success")) != "success":
            why = self.error_text(env)
            raise ProviderError(f"{self.name}: the call ended with {why}", limit=self.limit_of(why))
        if env.get("structured_output") is not None:
            answer = json.dumps(env["structured_output"])
        else:
            answer = str(env.get("result") or "")
        u = env.get("usage") or {}
        tin = sum(int(u.get(k) or 0) for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"))
        tout = int(u.get("output_tokens") or 0)
        if env.get("total_cost_usd") is not None:
            usage = Usage(usd=float(env["total_cost_usd"]), estimated=False, tokens_in=tin, tokens_out=tout)
        else:
            usage = _cli.estimate(prompt, answer)
        return answer, usage

    @classmethod
    def result_error(cls, raw: str) -> str:
        """The readable reason of an error result in raw (the last stdout line), or "" when raw holds no
        result object or the result is not an error."""
        lines = (raw or "").strip().splitlines()
        try:
            env = json.loads(lines[-1]) if lines else None
        except ValueError:
            return ""
        if isinstance(env, list):
            env = next((e for e in reversed(env) if isinstance(e, dict) and e.get("type") == "result"), None)
        if not isinstance(env, dict) or env.get("type") != "result":
            return ""
        if env.get("is_error") or str(env.get("subtype", "success")) != "success":
            return cls.error_text(env)
        return ""

    @staticmethod
    def limit_of(why: str) -> str:
        """"turns" for Claude Code's turn-limit result (subtype error_max_turns), else ""."""
        return "turns" if str(why).strip() == "error_max_turns" else ""

    @staticmethod
    def error_text(env: dict) -> str:
        """The subtype, and for an API error (a failed sign-in, a usage or rate limit: is_error true
        with subtype success) the first words of its message, so the reason is readable. A message
        that holds anything like a secret is not shown."""
        subtype = str(env.get("subtype") or "an error")[:60]
        if subtype != "success":
            return subtype
        msg = str(env.get("result") or "")
        status = env.get("api_error_status")
        code = f" (API status {int(status)})" if isinstance(status, int) and not isinstance(status, bool) else ""
        if not msg.strip() or sanitize.secrets_in(msg):
            return "an error (is_error)" + code
        text = sanitize.text(msg, 160)
        return "an error: " + text + ("" if str(status) in text else code)

    def notes(self, spec: RoleSpec, call: RoleCall) -> list:
        return []

    # ---------------------------------------------------------------- doctor
    def doctor(self, spec: RoleSpec, env: dict, live: bool = False) -> list:
        problems = []
        key = _cli.first(env, names.SECRET_ANTHROPIC_API_KEY, "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")
        fed = [n for n in (names.VAR_ANTHROPIC_FEDERATION_RULE_ID, names.VAR_ANTHROPIC_ORGANIZATION_ID)
               if str(env.get(n, "")).strip()]
        if not key and len(fed) < 2:
            problems.append(f"{self.name}: set the secret HARNESS_SI_ANTHROPIC_API_KEY, or both variables "
                            "HARNESS_SI_ANTHROPIC_FEDERATION_RULE_ID and HARNESS_SI_ANTHROPIC_ORGANIZATION_ID")
        if key and len(fed) == 2:
            problems.append(f"{self.name}: both an API key and federation are set; keep one (federation needs no stored key)")
        return problems + (self.live_check(spec) if live and not problems else [])

    def live_check(self, spec: RoleSpec) -> list:
        """One tiny call that proves the model id, the effort value and the prompt path work."""
        word = "check-" + secrets.token_hex(4)
        call = RoleCall(role=spec.role, instructions="Reply with the word in the quoted data and nothing else.",
                        data={"word": word}, tools="none", max_turns=2, max_budget_usd=0.05, timeout_s=180)
        try:
            out = self.run(spec, call)
        except ProviderError as exc:
            return [f"{self.name}: role {spec.role} (model {spec.model}, effort {spec.effort}): {exc}"]
        return [] if word in out.text else [f"{self.name}: role {spec.role}: the test call did not echo the word"]
