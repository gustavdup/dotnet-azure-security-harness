"""Load and validate baseline.toml."""

from __future__ import annotations

import copy
import re
import tomllib
from pathlib import Path

TIERS = ("free", "ghas")
PLANS = ("free", "pro", "team", "enterprise")
VISIBILITIES = ("private", "public", "internal")
PLACEHOLDER = "CHANGE-ME"
MAX_ENV_REVIEWERS = 6  # GitHub limit for required reviewers per environment
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


class ConfigError(Exception):
    """The config file is missing, unreadable or invalid (exit code 3)."""


DEFAULTS: dict = {
    "schema_version": 1,
    "tier": "free",
    "plan": "team",
    "expected_visibility": "private",
    "default_branch_fallback": "main",
    "config_path_in_repo": "tools/repo-baseline/baseline.toml",
    "check_id": "GH-BASELINE",
    "repo": {
        "allow_auto_merge": False,
    },
    # Repo variables the harness workflows read (HARNESS_SECRET_PROTECTION, HARNESS_CODE_SECURITY).
    # "auto": true when the feature is available (tier = "ghas", or a public repo, where secret
    # scanning, push protection, CodeQL and dependency review are free); false otherwise.
    # true or false: set it that way whatever the tier.
    "harness_variables": {
        "secret_protection": "auto",
        "code_security": "auto",
    },
    "security": {
        "dependabot_alerts": True,
        "dependabot_security_updates": True,
        "secret_scanning": True,
        "push_protection": True,
        "code_scanning": "default",
        "code_scanning_languages": ["csharp", "actions"],
        "code_scanning_query_suite": "default",
        "private_vulnerability_reporting": True,
    },
    "branch_ruleset": {
        "name": "baseline-default-branch",
        "required_approvals": 1,
        "dismiss_stale_reviews": True,
        "require_last_push_approval": True,
        "require_code_owner_review": True,
        "require_conversation_resolution": True,
        "required_status_checks": ["verdict"],
        "strict_status_checks": True,
        "block_force_push": True,
        "block_deletion": True,
        "require_linear_history": True,
        "require_signed_commits": False,
    },
    "tag_ruleset": {
        "name": "baseline-release-tags",
        "patterns": ["v*"],
        "block_update": True,
        "block_deletion": True,
        "block_force_push": True,
        "restrict_creation": False,
    },
    "environments": {},
    "actions": {
        "default_workflow_permissions": "read",
        "can_approve_pull_request_reviews": False,
        "allowed_actions": "selected",
        "github_owned_allowed": True,
        "verified_allowed": True,
        "patterns_allowed": [],
        "sha_pinning_required": False,
        "fork_pr_run_workflows": False,
        "fork_pr_require_approval": True,
    },
    "oidc": {
        "issuer": "https://token.actions.githubusercontent.com",
        "audience": "api://AzureADTokenExchange",
        "expect_default_subject_template": True,
    },
    "codeowners": {"owners": [], "paths": []},
    "dependabot": {
        "schedule_interval": "weekly",
        "schedule_day": "monday",
        "schedule_time": "06:00",
        "timezone": "UTC",
        "nuget_directory": "/",
        "open_pull_requests_limit": 10,
    },
}

ENV_DEFAULTS: dict = {
    "deploy_from": "default_branch",
    "deploy_tag_patterns": [],
    "required_reviewers": [],
    "reviewer_teams": [],
    "prevent_self_review": False,
    "wait_timer": 0,
}


def _merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def parse_config(raw: dict) -> dict:
    """Merge defaults into a raw config dict and validate it. Pure function."""
    cfg = _merge(DEFAULTS, raw)
    cfg["environments"] = {
        name: _merge(ENV_DEFAULTS, env or {}) for name, env in cfg.get("environments", {}).items()
    }
    validate(cfg)
    return cfg


def load_config(path: str | Path) -> dict:
    p = Path(path)
    try:
        with p.open("rb") as fh:
            raw = tomllib.load(fh)
    except FileNotFoundError as exc:
        raise ConfigError(f"config file not found: {p}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"config file is not valid TOML: {p}: {exc}") from exc
    return parse_config(raw)


def validate(cfg: dict) -> None:
    errors: list[str] = []
    if cfg["schema_version"] != 1:
        errors.append("schema_version must be 1")
    if cfg["tier"] not in TIERS:
        errors.append(f"tier must be one of {TIERS}")
    if cfg["plan"] not in PLANS:
        errors.append(f"plan must be one of {PLANS}")
    if cfg["expected_visibility"] not in VISIBILITIES:
        errors.append(f"expected_visibility must be one of {VISIBILITIES}")
    for k in ("secret_protection", "code_security"):
        if cfg["harness_variables"][k] not in ("auto", True, False):
            errors.append(f"harness_variables.{k} must be \"auto\", true or false")
    if not isinstance(cfg["repo"]["allow_auto_merge"], bool):
        errors.append("repo.allow_auto_merge must be true or false")
    sec = cfg["security"]
    if sec["code_scanning"] not in ("default", "advanced", "off"):
        errors.append("security.code_scanning must be default, advanced or off")
    if sec["code_scanning_query_suite"] not in ("default", "extended"):
        errors.append("security.code_scanning_query_suite must be default or extended")
    br = cfg["branch_ruleset"]
    if not isinstance(br["required_approvals"], int) or not 0 <= br["required_approvals"] <= 10:
        errors.append("branch_ruleset.required_approvals must be an integer from 0 to 10")
    if not all(isinstance(c, str) and c for c in br["required_status_checks"]):
        errors.append("branch_ruleset.required_status_checks must be non-empty strings")
    if not cfg["tag_ruleset"]["patterns"]:
        errors.append("tag_ruleset.patterns must not be empty")
    for name, env in cfg["environments"].items():
        if env["deploy_from"] not in ("default_branch", "any"):
            errors.append(f"environments.{name}.deploy_from must be default_branch or any")
        if env["deploy_from"] == "any" and env["deploy_tag_patterns"]:
            errors.append(f"environments.{name}: deploy_tag_patterns needs deploy_from = default_branch")
        total = len(env["required_reviewers"]) + len(env["reviewer_teams"])
        if total > MAX_ENV_REVIEWERS:
            errors.append(f"environments.{name}: at most {MAX_ENV_REVIEWERS} reviewers in total")
        if not isinstance(env["wait_timer"], int) or not 0 <= env["wait_timer"] <= 43200:
            errors.append(f"environments.{name}.wait_timer must be 0 to 43200 minutes")
        if env["prevent_self_review"] and total == 0:
            errors.append(f"environments.{name}: prevent_self_review needs at least one reviewer")
    act = cfg["actions"]
    if act["default_workflow_permissions"] not in ("read", "write"):
        errors.append("actions.default_workflow_permissions must be read or write")
    if act["allowed_actions"] not in ("all", "local_only", "selected"):
        errors.append("actions.allowed_actions must be all, local_only or selected")
    if errors:
        raise ConfigError("invalid config:\n  - " + "\n  - ".join(errors))


def placeholders(cfg: dict) -> list[str]:
    """Return dotted keys whose values still hold a CHANGE-ME placeholder."""
    found: list[str] = []

    def walk(node, prefix: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, f"{prefix}.{k}" if prefix else k)
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{prefix}[{i}]")
        elif isinstance(node, str) and PLACEHOLDER in node:
            found.append(prefix)

    walk(cfg, "")
    return found


def parse_repo(value: str) -> tuple[str, str]:
    if not value or not REPO_RE.match(value):
        raise ConfigError(f"--repo must look like owner/name, got {value!r}")
    owner, name = value.split("/", 1)
    return owner, name
