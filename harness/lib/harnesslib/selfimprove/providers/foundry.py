"""Provider foundry: Claude Code against the team's Microsoft Foundry resource (plan 3.2, facts K10 to
K12; group A1).

The same command line and tool rules as provider claude (claude_code.py); only the child's
environment differs: CLAUDE_CODE_USE_FOUNDRY=1 and ANTHROPIC_FOUNDRY_RESOURCE from the variable
HARNESS_SI_FOUNDRY_RESOURCE. No key is stored: the job signs in with azure/login (OIDC, variable
HARNESS_SI_AZURE_CLIENT_ID, role Foundry User on that one resource) and Claude Code uses that Azure
sign-in. An Anthropic API key in the job is never passed to the child.

model is a model deployed in the resource; auto leaves the choice to Claude Code's default, which
the resource may not have deployed, so doctor asks for an explicit id.
"""
from __future__ import annotations

import os

from .. import names
from ..model import RoleSpec
from . import _cli
from .claude_code import QUIET_ENV, ClaudeCode

# What the Azure sign-in left for the child (azure/login and the Azure CLI's own files).
AZURE_ENV = ("AZURE_CONFIG_DIR", "AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_SUBSCRIPTION_ID",
             "AZURE_FEDERATED_TOKEN_FILE", "AZURE_AUTHORITY_HOST", "IDENTITY_ENDPOINT", "IDENTITY_HEADER")


# The hosts Claude Code needs for this provider in the agent container (harness/config/egress.yml lists the
# same; a test keeps them equal): the resource's endpoint, and Microsoft sign-in for the Azure token. In the
# container the Azure CLI (/opt/az) and its sign-in folder are mounted from the runner (egress.py).
ENDPOINTS = ("{resource}.services.ai.azure.com", "login.microsoftonline.com")


class Foundry(ClaudeCode):
    name = "foundry"
    credentials = (names.VAR_AZURE_CLIENT_ID, names.VAR_FOUNDRY_RESOURCE)
    endpoints = ENDPOINTS

    def child_env(self) -> dict:
        env = self.env if self.env is not None else os.environ
        extra = {k: env.get(k, "") for k in AZURE_ENV}
        extra.update({"CLAUDE_CODE_USE_FOUNDRY": "1",
                      "ANTHROPIC_FOUNDRY_RESOURCE": _cli.first(env, names.VAR_FOUNDRY_RESOURCE, "ANTHROPIC_FOUNDRY_RESOURCE")})
        return _cli.scrubbed_env(env, {**extra, **QUIET_ENV})

    def notes(self, spec: RoleSpec, call) -> list:
        if spec.model == "auto":
            return ["foundry: model auto uses Claude Code's default model, which must be deployed in the resource"]
        return []

    def doctor(self, spec: RoleSpec, env: dict, live: bool = False) -> list:
        problems = [f"{self.name}: variable {n} is not set" for n in self.credentials if not str(env.get(n, "")).strip()]
        if spec.model == "auto":
            problems.append(f"{self.name}: role {spec.role} has model auto; set roles.{spec.role}.model to a model "
                            "deployed in the Foundry resource")
        return problems + (self.live_check(spec) if live and not problems else [])
