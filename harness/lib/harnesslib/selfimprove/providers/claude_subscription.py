"""Provider claude-subscription: Claude Code headless signed in with a Claude subscription token
(`claude setup-token`; Pro, Max, Ultra, Team or Enterprise plan) instead of an API key.

The same tool rules, model and effort handling as provider claude (claude_code.py). What differs:

Credential. The secret HARNESS_SI_CLAUDE_OAUTH_TOKEN (environment harness-self-improve only) reaches the
child as CLAUDE_CODE_OAUTH_TOKEN. ANTHROPIC_API_KEY and ANTHROPIC_AUTH_TOKEN take precedence over that
token in Claude Code, so the child never gets them (nor ANTHROPIC_BASE_URL), whatever the job holds.
The token lasts one year: the variable HARNESS_SI_CLAUDE_OAUTH_TOKEN_CREATED (YYYY-MM-DD) lets health
warn 30 days before (token_expiry below).

No --bare. Bare mode does not read CLAUDE_CODE_OAUTH_TOKEN, and neither does CLAUDE_CODE_SIMPLE (the
same mode as a variable). What --bare gave, and what replaces it here:

    --bare skips                         replaced by
    hooks (user and project)             --setting-sources user with CLAUDE_CONFIG_DIR an empty scratch
                                         folder (no ~/.claude, no .claude/settings*.json of the checkout),
                                         --safe-mode, and disableAllHooks in that folder's settings.json
    skills, custom commands              --safe-mode, --disable-slash-commands, disableBundledSkills,
                                         CLAUDE_CODE_DISABLE_POLICY_SKILLS=1; the Skill tool is denied
    subagents (.claude/agents)           --safe-mode; --tools leaves no Agent tool, and Agent is denied
    MCP servers (.mcp.json, ~/.claude.json, plugins)
                                         --strict-mcp-config (no --mcp-config), --safe-mode, mcp__* denied
    claude.ai connectors, synced skills and plugins (a subscription sign-in only)
                                         ENABLE_CLAUDEAI_MCP_SERVERS=false, disableClaudeAiConnectors,
                                         syncClaudeAiSkills and syncClaudeAiPlugins false
    auto memory                          CLAUDE_CODE_DISABLE_AUTO_MEMORY=1, autoMemoryEnabled false
    CLAUDE.md (user, project, parents)   CLAUDE_CODE_DISABLE_CLAUDE_MDS=1, --safe-mode
    the tool set (Bash, read, edit)      --tools with the role's tools only (none, read, or read + edit + Bash)
    background tasks                     CLAUDE_CODE_DISABLE_BACKGROUND_TASKS=1
    session files                        --no-session-persistence (in the scratch config folder anyway)

Gaps (documented in SELF-IMPROVEMENT.md): Claude Code still adds its system reminders (bare mode does
not; no flag turns them off), and managed settings on the runner still load (as in bare mode; a hosted
runner has none). Each flag above is checked by the live test row in TO-TEST.md, because a Claude Code
release that drops a flag makes the call fail (never run without it).

Cost. A subscription is not billed per token: usage.usd is 0 (tokens are still recorded), so the USD
limits (per_issue.budget_usd, spend_usd_per_day, spend_usd_per_month) never stop or hold this provider
and --max-budget-usd is not passed. What bounds it: --max-turns on every call, per_issue.max_attempts,
actions_minutes, wall_hours and review_rounds, and auto_starts_per_day/week and open_agent_prs.
The plan's own usage limits apply on top, for the person whose token it is.
"""
from __future__ import annotations

import json
import os
from datetime import date, timedelta

from .. import names
from ..model import RoleSpec, Usage
from . import _cli
from .base import RoleCall
from .claude_code import QUIET_ENV, ClaudeCode

TOKEN_ENV = "CLAUDE_CODE_OAUTH_TOKEN"
# Credentials that beat the subscription token in Claude Code, or send it elsewhere: never in the child.
NEVER_PASS = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL")
# What --bare turned off, as variables (see the table above).
ISOLATION_ENV = {"CLAUDE_CODE_DISABLE_CLAUDE_MDS": "1", "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1",
                 "CLAUDE_CODE_DISABLE_BACKGROUND_TASKS": "1", "CLAUDE_CODE_DISABLE_POLICY_SKILLS": "1",
                 "ENABLE_CLAUDEAI_MCP_SERVERS": "false"}
# The only settings the child reads (CLAUDE_CONFIG_DIR/settings.json with --setting-sources user).
SETTINGS = {"disableAllHooks": True, "disableClaudeAiConnectors": True, "syncClaudeAiSkills": False,
            "syncClaudeAiPlugins": False, "autoMemoryEnabled": False, "disableBundledSkills": True,
            "enabledPlugins": {}}
ISOLATION_ARGS = ["--safe-mode", "--setting-sources", "user", "--strict-mcp-config", "--disable-slash-commands",
                  "--no-session-persistence"]
# The built-in tools per RoleCall.tools (--tools); everything else is not even offered.
TOOLS = {"none": "", "read": "Read,Glob,Grep", "code": "Read,Glob,Grep,Edit,Write,Bash"}

TOKEN_LIFE_DAYS = 365
WARN_DAYS = 30
# The names (never the values) the expiry messages show: the environment secret the subscription token is
# stored as, and the repo variable with the day it was made. The same strings as names.py (a test pins
# them); spelled here so the messages carry plain names, not the credential constants.
STORED_AS = "HARNESS_SI_CLAUDE_OAUTH_TOKEN"
MADE_ON_VAR = STORED_AS + "_CREATED"


WARNING = "(warning, it still works)"


def token_expiry(created: str, today: date) -> tuple[str, str]:
    """(level, message) for the token's age from HARNESS_SI_CLAUDE_OAUTH_TOKEN_CREATED. level: "" (fine),
    "info" (no date recorded), "warn" (expires within WARN_DAYS), "expired", "bad" (not YYYY-MM-DD)."""
    var = MADE_ON_VAR
    created = str(created or "").strip()
    if not created:
        return "info", (f"set the repo variable {var} to the day the subscription token was made (YYYY-MM-DD), "
                        f"so health can warn {WARN_DAYS} days before it expires (one year)")
    try:
        made = date.fromisoformat(created)
    except ValueError:
        return "bad", f"the variable {var} is not a date (YYYY-MM-DD)"
    if made > today:
        return "bad", f"the variable {var} ({created}) is in the future"
    ends = made + timedelta(days=TOKEN_LIFE_DAYS)
    if today >= ends:
        return "expired", (f"the Claude subscription token (made {created}) expired on {ends.isoformat()}: run "
                           f"claude setup-token, replace {STORED_AS} and update {var}")
    if today >= ends - timedelta(days=WARN_DAYS):
        return "warn", (f"the Claude subscription token (made {created}) expires on {ends.isoformat()} "
                        f"({(ends - today).days} days): run claude setup-token, replace "
                        f"{STORED_AS} and update {var}")
    return "", ""


class ClaudeSubscription(ClaudeCode):
    name = "claude-subscription"
    credentials = (names.SECRET_CLAUDE_OAUTH_TOKEN,)
    extra_denied = ("Agent", "Skill", "mcp__*")
    counts_usd = False

    def mode_args(self, call: RoleCall) -> list:
        return [*ISOLATION_ARGS, "--tools", TOOLS[call.tools]]

    def config_dir(self) -> str:
        """A fresh, empty Claude Code configuration folder holding only SETTINGS."""
        d = _cli.scratch_dir("si-claude-config-")
        (d / "settings.json").write_text(json.dumps(SETTINGS, sort_keys=True), encoding="utf-8")
        return str(d)

    def child_env(self) -> dict:
        env = self.env if self.env is not None else os.environ
        extra = {TOKEN_ENV: _cli.first(env, names.SECRET_CLAUDE_OAUTH_TOKEN, TOKEN_ENV),
                 "CLAUDE_CONFIG_DIR": self.config_dir(), **ISOLATION_ENV}
        out = _cli.scrubbed_env(env, {**extra, **QUIET_ENV})
        for k in NEVER_PASS:          # scrubbed_env already keeps only an allowlist; never these
            out.pop(k, None)
        return out

    def parse(self, raw: str, prompt: str) -> tuple[str, Usage]:
        answer, usage = super().parse(raw, prompt)
        # Not billed per token: no USD counts toward the limits; the turns and attempts do.
        return answer, Usage(usd=0.0, estimated=False, tokens_in=usage.tokens_in, tokens_out=usage.tokens_out)

    def notes(self, spec: RoleSpec, call: RoleCall) -> list:
        return ["claude-subscription: usage counted in turns and attempts, not USD (a subscription plan's own "
                "limits apply)"]

    def doctor(self, spec: RoleSpec, env: dict, live: bool = False) -> list:
        problems = []
        if not _cli.first(env, names.SECRET_CLAUDE_OAUTH_TOKEN, TOKEN_ENV):
            problems.append(f"{self.name}: set the secret {names.SECRET_CLAUDE_OAUTH_TOKEN} (claude setup-token, "
                            f"environment {names.ENVIRONMENT} only)")
        level, msg = token_expiry(str(env.get(names.VAR_CLAUDE_OAUTH_TOKEN_CREATED, "")), date.today())
        if level == "info":
            problems.append(f"{self.name}: {msg} (information)")
        elif level == "warn":
            # The token still works for up to 30 days: a warning, never a failing problem, and the
            # live test call still runs (SETUPREL2-6; setup's report uses the same marker).
            problems.append(f"{self.name}: {msg} {WARNING}")
        elif level:
            problems.append(f"{self.name}: {msg}")
        real = [p for p in problems if not p.endswith(("(information)", WARNING))]
        return problems + (self.live_check(spec) if live and not real else [])
