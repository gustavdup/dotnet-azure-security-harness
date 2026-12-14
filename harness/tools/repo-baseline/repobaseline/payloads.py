"""Pure functions: config plus repo context to GitHub REST payloads.

Nothing here touches the network, so all of it is unit tested.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Context:
    """What we know about the target repo."""

    owner: str
    repo: str
    visibility: str            # private | public | internal
    plan: str                  # free | pro | team | enterprise
    tier: str                  # free | ghas
    default_branch: str
    owner_is_org: bool | None = None   # None = unknown (offline dry-run)
    resolved: bool = False             # True when read from the real repo
    admin: bool | None = None          # token has admin on the repo (None = unknown)

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.repo}"

    @property
    def base(self) -> str:
        return f"repos/{self.owner}/{self.repo}"


@dataclass
class Capability:
    available: bool
    reason: str = ""
    needs: str = "repo admin"


def capabilities(ctx: Context) -> dict[str, Capability]:
    """Which features apply to this repo, given visibility, plan and tier.

    The plan facts below come from GitHub's docs as read in December 2026.
    Items marked VERIFY are the ones most likely to change.
    """
    public = ctx.visibility == "public"
    paid_plan = ctx.plan in ("pro", "team", "enterprise")
    ghas = ctx.tier == "ghas"
    caps: dict[str, Capability] = {}

    caps["dependabot"] = Capability(True)

    caps["secret_protection"] = Capability(
        public or ghas,
        "" if (public or ghas) else
        "tier=free: Secret Protection (secret scanning, push protection) is a paid "
        "add-on for private repos. Gitleaks in CI covers secrets until it is bought.",
        "repo admin; buying and enabling GHAS products is an org owner or billing manager task",
    )
    caps["code_security"] = Capability(
        public or ghas,
        "" if (public or ghas) else
        "tier=free: Code Security (CodeQL code scanning) is a paid add-on for private "
        "repos. Semgrep CE in CI covers static analysis until it is bought.",
        "repo admin; org code security configurations can override repo settings",
    )
    # VERIFY: GitHub documents private vulnerability reporting for public repos.
    caps["private_vulnerability_reporting"] = Capability(
        public,
        "" if public else
        "not applicable: private vulnerability reporting is offered for public repos only. "
        "On a private repo, outside reporters cannot see it anyway. # VERIFY",
    )
    caps["rulesets"] = Capability(
        public or paid_plan,
        "" if (public or paid_plan) else
        "plan=free: rulesets on private repos need GitHub Pro, Team or Enterprise.",
        "repo admin (org-level rulesets need org admin)",
    )
    caps["environments"] = Capability(
        public or paid_plan,
        "" if (public or paid_plan) else
        "plan=free: environments on private repos need GitHub Pro, Team or Enterprise.",
    )
    enterprise = ctx.plan == "enterprise"
    caps["environment_reviewers"] = Capability(
        public or enterprise,
        "" if (public or enterprise) else
        f"plan={ctx.plan}: required reviewers, prevent self-review and wait timers on "
        "private repos need GitHub Enterprise. Deployment branch limits still apply. "
        "Compensating control: the deploy workflow's green-verdict rule (PLAN D-2).",
    )
    # VERIFY: docs say patterns_allowed only applies to public repos unless the
    # private repo belongs to an enterprise.
    caps["actions_patterns"] = Capability(
        public or enterprise,
        "" if (public or enterprise) else
        f"plan={ctx.plan}: GitHub may ignore patterns_allowed on a private repo outside "
        "an enterprise, leaving GitHub-owned and verified creators only. The list is "
        "still sent. # VERIFY",
        "repo admin; an org Actions policy can override it (org admin)",
    )
    return caps


# ---------------------------------------------------------------- security

def security_and_analysis_payload(cfg: dict, ctx: Context) -> dict | None:
    """PATCH /repos/{o}/{r} body for secret scanning and push protection."""
    sec = cfg["security"]
    caps = capabilities(ctx)
    body: dict = {}
    if caps["secret_protection"].available:
        if sec["secret_scanning"]:
            body["secret_scanning"] = {"status": "enabled"}
        if sec["push_protection"]:
            body["secret_scanning_push_protection"] = {"status": "enabled"}
        # VERIFY: on a private repo with standalone Secret Protection, enabling
        # secret_scanning is what turns the product on. "advanced_security" is
        # for the old combined licence and is not sent.
    # Code Security licence switch. On a private repo the default-setup PATCH
    # needs this on first. Public repos get code scanning free and skip it.
    # VERIFY: standalone Code Security uses the "code_security" key.
    if (caps["code_security"].available and ctx.visibility != "public"
            and sec["code_scanning"] != "off"):
        body["code_security"] = {"status": "enabled"}
    if not body:
        return None
    return {"security_and_analysis": body}


def code_scanning_default_setup_payload(cfg: dict) -> dict:
    sec = cfg["security"]
    return {
        "state": "configured",
        "languages": list(sec["code_scanning_languages"]),
        "query_suite": sec["code_scanning_query_suite"],
    }


# ---------------------------------------------------------------- rulesets

def branch_ruleset_rules(cfg: dict) -> list[dict]:
    br = cfg["branch_ruleset"]
    rules: list[dict] = []
    merge_methods = ["squash", "rebase"] if br["require_linear_history"] else ["merge", "squash", "rebase"]
    rules.append({
        "type": "pull_request",
        "parameters": {
            "required_approving_review_count": br["required_approvals"],
            "dismiss_stale_reviews_on_push": br["dismiss_stale_reviews"],
            "require_code_owner_review": br["require_code_owner_review"],
            "require_last_push_approval": br["require_last_push_approval"],
            "required_review_thread_resolution": br["require_conversation_resolution"],
            "allowed_merge_methods": merge_methods,  # VERIFY: newer parameter
        },
    })
    if br["required_status_checks"]:
        rules.append({
            "type": "required_status_checks",
            "parameters": {
                "strict_required_status_checks_policy": br["strict_status_checks"],
                "do_not_enforce_on_create": False,
                "required_status_checks": [{"context": c} for c in br["required_status_checks"]],
            },
        })
    if br["block_force_push"]:
        rules.append({"type": "non_fast_forward"})
    if br["block_deletion"]:
        rules.append({"type": "deletion"})
    if br["require_linear_history"]:
        rules.append({"type": "required_linear_history"})
    if br["require_signed_commits"]:
        rules.append({"type": "required_signatures"})
    return rules


def branch_ruleset_payload(cfg: dict) -> dict:
    return {
        "name": cfg["branch_ruleset"]["name"],
        "target": "branch",
        "enforcement": "active",
        "bypass_actors": [],
        "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
        "rules": branch_ruleset_rules(cfg),
    }


def tag_ruleset_rules(cfg: dict) -> list[dict]:
    tr = cfg["tag_ruleset"]
    rules: list[dict] = []
    if tr["block_update"]:
        rules.append({"type": "update"})
    if tr["block_deletion"]:
        rules.append({"type": "deletion"})
    if tr["block_force_push"]:
        rules.append({"type": "non_fast_forward"})
    if tr["restrict_creation"]:
        rules.append({"type": "creation"})
    return rules


def tag_ruleset_payload(cfg: dict) -> dict:
    tr = cfg["tag_ruleset"]
    return {
        "name": tr["name"],
        "target": "tag",
        "enforcement": "active",
        "bypass_actors": [],
        "conditions": {
            "ref_name": {"include": [f"refs/tags/{p}" for p in tr["patterns"]], "exclude": []}
        },
        "rules": tag_ruleset_rules(cfg),
    }


# ---------------------------------------------------------------- environments

def environment_payload(env_cfg: dict, ctx: Context,
                        reviewer_ids: dict[str, int] | None = None,
                        team_ids: dict[str, int] | None = None) -> dict:
    """PUT /repos/{o}/{r}/environments/{name} body.

    reviewer_ids / team_ids map login or slug to numeric id. When missing
    (offline dry-run), a readable placeholder string is used instead.
    """
    caps = capabilities(ctx)
    body: dict = {}
    if caps["environment_reviewers"].available:
        reviewers = []
        for login in env_cfg["required_reviewers"]:
            rid = (reviewer_ids or {}).get(login, f"<id of user {login}>")
            reviewers.append({"type": "User", "id": rid})
        for slug in env_cfg["reviewer_teams"]:
            tid = (team_ids or {}).get(slug, f"<id of team {slug}>")
            reviewers.append({"type": "Team", "id": tid})
        body["wait_timer"] = env_cfg["wait_timer"]
        body["prevent_self_review"] = env_cfg["prevent_self_review"]
        body["reviewers"] = reviewers
    if env_cfg["deploy_from"] == "any":
        body["deployment_branch_policy"] = None
    else:
        body["deployment_branch_policy"] = {"protected_branches": False, "custom_branch_policies": True}
    return body


def deployment_branch_policies(env_cfg: dict, default_branch: str) -> list[dict]:
    """Desired {name, type} entries for an environment with custom policies."""
    if env_cfg["deploy_from"] == "any":
        return []
    wanted = [{"name": default_branch, "type": "branch"}]
    wanted += [{"name": p, "type": "tag"} for p in env_cfg["deploy_tag_patterns"]]
    return wanted


# ---------------------------------------------------------------- actions

def actions_permissions_payload(cfg: dict) -> dict:
    act = cfg["actions"]
    body = {"enabled": True, "allowed_actions": act["allowed_actions"]}
    if act["sha_pinning_required"]:
        body["sha_pinning_required"] = True
    return body


def selected_actions_payload(cfg: dict) -> dict | None:
    act = cfg["actions"]
    if act["allowed_actions"] != "selected":
        return None
    return {
        "github_owned_allowed": act["github_owned_allowed"],
        "verified_allowed": act["verified_allowed"],
        "patterns_allowed": list(act["patterns_allowed"]),
    }


def workflow_permissions_payload(cfg: dict) -> dict:
    act = cfg["actions"]
    return {
        "default_workflow_permissions": act["default_workflow_permissions"],
        "can_approve_pull_request_reviews": act["can_approve_pull_request_reviews"],
    }


def fork_pr_endpoint_and_payload(cfg: dict, ctx: Context) -> tuple[str, dict]:
    act = cfg["actions"]
    if ctx.visibility == "public":
        return ("actions/permissions/fork-pr-contributor-approval",
                {"approval_policy": "all_external_contributors"})
    run = act["fork_pr_run_workflows"]
    return ("actions/permissions/fork-pr-workflows-private-repos", {
        "run_workflows_from_fork_pull_requests": run,
        "send_write_tokens_to_workflows": False,
        "send_secrets_and_variables": False,
        "require_approval_for_fork_pr_workflows": act["fork_pr_require_approval"],
    })


# ---------------------------------------------------------------- OIDC

@dataclass
class FederatedCredential:
    environment: str
    name: str
    issuer: str
    subject: str
    audiences: list[str] = field(default_factory=list)


def oidc_subjects(cfg: dict, ctx: Context) -> list[FederatedCredential]:
    """Federated credentials the team must create in Entra, one per environment.

    With GitHub's default subject template, a job that names an environment
    gets sub = repo:<owner>/<repo>:environment:<env>. The branch or tag is not
    in the subject, which is why the environment's deployment branch policy
    is what limits where prod can deploy from.
    """
    out = []
    for env in cfg["environments"]:
        out.append(FederatedCredential(
            environment=env,
            name=f"github-{ctx.repo}-{env}"[:120],
            issuer=cfg["oidc"]["issuer"],
            subject=f"repo:{ctx.owner}/{ctx.repo}:environment:{env}",
            audiences=[cfg["oidc"]["audience"]],
        ))
    return out


# ---------------------------------------------------------------- harness tier variables

HARNESS_VARIABLES = {"secret_protection": "HARNESS_SECRET_PROTECTION", "code_security": "HARNESS_CODE_SECURITY"}


def harness_variables(cfg: dict, ctx: Context) -> dict[str, str]:
    """{variable name: "true" | "false"} for the repo variables the harness workflows read.

    "auto" follows the capability: on with tier = "ghas", and on any public repo, where secret
    scanning, push protection, CodeQL and dependency review are free without the paid tier."""
    caps = capabilities(ctx)
    out = {}
    for key, name in HARNESS_VARIABLES.items():
        v = cfg["harness_variables"][key]
        on = caps[key].available if v == "auto" else bool(v)
        out[name] = "true" if on else "false"
    return out
