"""Pure functions: config plus repo context to GitHub REST payloads.

Nothing here touches the network, so all of it is unit tested.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

from . import config as C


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
    # 4.0.0-beta.5 (B5E). integrity_ready: check name -> its workflow is on the default branch (MF1), read by
    # --resolve, --apply and verify; None = not read (offline), so no integrity check is added. user_ids: login ->
    # numeric GitHub user id (the review ruleset's owner bypass); a placeholder when not read.
    integrity_ready: dict | None = None
    user_ids: dict = field(default_factory=dict)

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
        "Compensating control: the deploy workflow deploys only a commit whose \"Final verdict\" "
        "passed on the default branch.",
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

# Code scanning merge protection (rule type code_scanning, REST "Create a repository ruleset").
# GitHub blocks the merge when CodeQL finds an alert at or above these thresholds, while its
# analysis of the pull request is still in progress, or when CodeQL is not configured for the repo.
CODE_SCANNING_TOOL = "CodeQL"
CODE_SCANNING_SECURITY_THRESHOLD = "high_or_higher"   # none | critical | high_or_higher | medium_or_higher | all
CODE_SCANNING_ALERTS_THRESHOLD = "errors"             # none | errors | errors_and_warnings | all


def code_scanning_rule_wanted(cfg: dict, ctx: Context | None) -> tuple[bool, str]:
    """(wanted, reason) for the ruleset's code_scanning rule.

    branch_ruleset.require_code_scanning "auto" (default): on when CodeQL runs on every pull
    request, that is when Code Security is available (a public repo, or tier = "ghas"),
    security.code_scanning is not "off", and HARNESS_CODE_SECURITY is true (the harness codeql
    workflow runs only then). A required tool that never reports blocks every merge, so the rule
    is never sent when the feature is not available, even with require_code_scanning = true."""
    want = cfg["branch_ruleset"].get("require_code_scanning", "auto")
    if want is False:
        return False, "branch_ruleset.require_code_scanning = false"
    if ctx is None:
        return False, "repo unknown"
    if not capabilities(ctx)["code_security"].available:
        return False, ("Code Security is not available (private repo without tier = \"ghas\"); "
                       "a required CodeQL result would never arrive and would block every merge")
    if cfg["security"]["code_scanning"] == "off":
        return False, "security.code_scanning = \"off\": CodeQL does not run"
    if want == "auto" and harness_variables(cfg, ctx).get("HARNESS_CODE_SECURITY") != "true":
        return False, "HARNESS_CODE_SECURITY is false: the harness codeql workflow is skipped"
    return True, ""


def code_scanning_rule() -> dict:
    return {"type": "code_scanning", "parameters": {"code_scanning_tools": [{
        "tool": CODE_SCANNING_TOOL,
        "security_alerts_threshold": CODE_SCANNING_SECURITY_THRESHOLD,
        "alerts_threshold": CODE_SCANNING_ALERTS_THRESHOLD,
    }]}}


# The pull_request parameters R-review holds. R-verdicts keeps a pull_request rule with none of them ("a pull
# request is required", 0 approvals), so the review ruleset's bypass can never skip the pull request itself.
REVIEW_PARAMS = ("required_approving_review_count", "require_code_owner_review", "require_last_push_approval")


def _merge_methods(br: dict) -> list[str]:
    return ["squash", "rebase"] if br["require_linear_history"] else ["merge", "squash", "rebase"]


def review_pull_request_rule(cfg: dict) -> dict:
    """R-review's only rule: the approvals, code-owner review and last-push approval of [branch_ruleset]."""
    br = cfg["branch_ruleset"]
    return {
        "type": "pull_request",
        "parameters": {
            "required_approving_review_count": br["required_approvals"],
            "dismiss_stale_reviews_on_push": br["dismiss_stale_reviews"],
            "require_code_owner_review": br["require_code_owner_review"],
            "require_last_push_approval": br["require_last_push_approval"],
            "required_review_thread_resolution": br["require_conversation_resolution"],
            "allowed_merge_methods": _merge_methods(br),  # VERIFY: newer parameter
        },
    }


def required_checks(cfg: dict, ctx: Context | None = None) -> list[str]:
    """The required checks of R-verdicts: the config's, plus each integrity check whose workflow is already on the
    default branch (MF1: never before, or every pull request would wait forever)."""
    out = list(cfg["branch_ruleset"]["required_status_checks"])
    ready = (ctx.integrity_ready if ctx is not None else None) or {}
    for check, _wf, _needle in C.integrity_checks(cfg):
        if ready.get(check) is True and check not in out:
            out.append(check)
    return out


# SM4: on a public repo GitHub blocks pull_request_target workflows until the owner allows them, and a blocked
# Integrity lock never reports its check.
PIN_CHECK_LOCK_NOTE = ("The Integrity lock runs on pull_request_target. Allow it first (Settings > Actions > General: "
                       "allow pull_request_target for integrity-lock.yml, with pin-check.yml), or the required check "
                       "never reports and every pull request waits.")


def pending_integrity_checks(cfg: dict, ctx: Context | None) -> list[tuple[str, str]]:
    """(check, workflow) of the integrity checks not added: their workflow is not on the default branch, or the
    plan did not read it (offline)."""
    ready = (ctx.integrity_ready if ctx is not None else None)
    return [(c, wf) for c, wf, _n in C.integrity_checks(cfg) if not (ready or {}).get(c)]


def branch_ruleset_rules(cfg: dict, ctx: Context | None = None) -> list[dict]:
    """R-verdicts: required checks, a pull request required, force push and deletion blocked, and the optional
    rules. Never a bypass actor (the floor). The review parameters live in R-review (review_ruleset_payload)."""
    br = cfg["branch_ruleset"]
    rules: list[dict] = []
    rules.append({
        "type": "pull_request",
        "parameters": {
            "required_approving_review_count": 0,
            "dismiss_stale_reviews_on_push": br["dismiss_stale_reviews"],
            "require_code_owner_review": False,
            "require_last_push_approval": False,
            "required_review_thread_resolution": br["require_conversation_resolution"],
            "allowed_merge_methods": _merge_methods(br),  # VERIFY: newer parameter
        },
    })
    # Never empty: the floor (config.floor_problems) requires "Final verdict".
    rules.append({
        "type": "required_status_checks",
        "parameters": {
            "strict_required_status_checks_policy": br["strict_status_checks"],
            "do_not_enforce_on_create": False,
            # Bound to GitHub Actions (15368): a check of the same name from any other app does not
            # satisfy the rule. A check run or commit status posted with a workflow job's own token
            # does (it belongs to this app); see config.GITHUB_ACTIONS_APP_ID for what stops that.
            "required_status_checks": [{"context": c, "integration_id": br["status_checks_integration_id"]}
                                       for c in required_checks(cfg, ctx)],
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
    if code_scanning_rule_wanted(cfg, ctx)[0]:
        rules.append(code_scanning_rule())
    return rules


def branch_ruleset_payload(cfg: dict, ctx: Context | None = None) -> dict:
    return {
        "name": cfg["branch_ruleset"]["name"],
        "target": "branch",
        "enforcement": "active",
        "bypass_actors": [],
        "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
        "rules": branch_ruleset_rules(cfg, ctx),
    }


def review_bypass_actors(cfg: dict, ctx: Context | None = None) -> list[dict]:
    """The single owner's bypass of R-review (single_owner_fallback = owner_bypass_review_ruleset): that user only,
    and only through a pull request (bypass_mode pull_request), so each use is a merged pull request that GitHub
    records as a bypass (verify lists them). [] with two or more owners or a second reviewer."""
    owner = C.review_bypass_owner(cfg)
    if not owner:
        return []
    uid = ((ctx.user_ids if ctx is not None else None) or {}).get(owner, f"<id of user {owner}>")
    return [{"actor_id": uid, "actor_type": "User", "bypass_mode": "pull_request"}]


def review_ruleset_payload(cfg: dict, ctx: Context | None = None) -> dict:
    """R-review: the code-owner review on the default branch, and the single owner's bypass (if chosen) here only."""
    return {
        "name": cfg["branch_ruleset"]["review_name"],
        "target": "branch",
        "enforcement": "active",
        "bypass_actors": review_bypass_actors(cfg, ctx),
        "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
        "rules": [review_pull_request_rule(cfg)],
    }


def tag_ruleset_rules(cfg: dict) -> list[dict]:
    """The release-tag protection ruleset: update, deletion, force push. Never creation (that is the
    creation ruleset, which may have a bypass)."""
    tr = cfg["tag_ruleset"]
    rules: list[dict] = []
    if tr["block_update"]:
        rules.append({"type": "update"})
    if tr["block_deletion"]:
        rules.append({"type": "deletion"})
    if tr["block_force_push"]:
        rules.append({"type": "non_fast_forward"})
    return rules


# GitHub's built-in "Repository admin" role as a ruleset bypass actor (RepositoryRole id 5).
ADMIN_ROLE_ID = 5
ADMIN_BYPASS = {"actor_id": ADMIN_ROLE_ID, "actor_type": "RepositoryRole", "bypass_mode": "always"}


def _tag_conditions(cfg: dict) -> dict:
    return {"ref_name": {"include": [f"refs/tags/{p}" for p in cfg["tag_ruleset"]["patterns"]], "exclude": []}}


def tag_ruleset_payload(cfg: dict) -> dict:
    """Release tags cannot be moved, deleted or force-pushed, by anyone: no bypass actor, ever (3.3.0
    final round, R2-I4: a bypass actor covers every rule of its ruleset, so the admin bypass that
    creation needs lives in tag_creation_ruleset_payload)."""
    return {
        "name": cfg["tag_ruleset"]["name"],
        "target": "tag",
        "enforcement": "active",
        "bypass_actors": [],
        "conditions": _tag_conditions(cfg),
        "rules": tag_ruleset_rules(cfg),
    }


def tag_creation_ruleset_payload(cfg: dict) -> dict | None:
    """With restrict_creation: who may create a release tag. Its only rule is creation; with
    admin_bypass the Repository admin role is its only bypass actor (nobody else creates v* tags).
    None without restrict_creation."""
    tr = cfg["tag_ruleset"]
    if not tr["restrict_creation"]:
        return None
    return {
        "name": tr["creation_name"],
        "target": "tag",
        "enforcement": "active",
        "bypass_actors": [dict(ADMIN_BYPASS)] if tr["admin_bypass"] else [],
        "conditions": _tag_conditions(cfg),
        "rules": [{"type": "creation"}],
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
        if reviewers:
            # 3.3.1 (R2-331-4): GitHub's default lets a repo admin deploy past the reviewers and the
            # wait timer. With reviewers configured, nobody skips them, an admin included.
            body["can_admins_bypass"] = False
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
    wanted += [{"name": p, "type": "branch"} for p in env_cfg.get("deploy_branch_patterns") or []
               if p != default_branch]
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


def classic_subject_prefix(owner: str, repo: str) -> str:
    return f"repo:{owner}/{repo}"


def oidc_subject_prefix(owner: str, repo: str, sub: dict | None, repo_meta: dict | None = None) -> tuple[str, str]:
    """(prefix, note) for the subject GitHub puts in this repo's OIDC tokens.

    sub is the body of GET /repos/{owner}/{repo}/actions/oidc/customization/sub, repo_meta the
    body of GET /repos/{owner}/{repo} (for the numeric ids). GitHub now issues immutable subjects
    for many repos (use_immutable_subject true): repo:<owner>@<owner id>/<repo>@<repo id>, and
    returns that prefix as sub_claim_prefix. Without an answer, the classic
    repo:<owner>/<repo> is assumed and the note says so.
    """
    classic = classic_subject_prefix(owner, repo)
    if not isinstance(sub, dict):
        return classic, ("could not read the repo's OIDC subject settings; the classic form is assumed. "
                         "Check it with: gh api repos/%s/%s/actions/oidc/customization/sub" % (owner, repo))
    if sub.get("use_default") is False:
        return classic, (f"the repo uses a custom subject template (claim keys {sub.get('include_claim_keys')}); "
                         "the subjects below are wrong for it")
    if sub.get("sub_claim_prefix"):
        return str(sub["sub_claim_prefix"]), "read from GitHub (sub_claim_prefix)"
    if sub.get("use_immutable_subject"):
        m = repo_meta or {}
        oid, rid = (m.get("owner") or {}).get("id"), m.get("id")
        if oid and rid:
            return f"repo:{owner}@{oid}/{repo}@{rid}", "immutable subject, built from the owner and repo ids"
        return classic, "immutable subject is on but the ids could not be read; the classic form is assumed (wrong)"
    return classic, "read from GitHub (classic subject)"


def read_oidc_subject_prefix(runner, owner: str, repo: str) -> tuple[str, str]:
    """Read-only lookups for oidc_subject_prefix."""
    r = runner.get(f"repos/{owner}/{repo}/actions/oidc/customization/sub")
    sub = r.data if r.ok else None
    meta = None
    if isinstance(sub, dict) and sub.get("use_immutable_subject") and not sub.get("sub_claim_prefix"):
        m = runner.get(f"repos/{owner}/{repo}")
        meta = m.data if m.ok else None
    return oidc_subject_prefix(owner, repo, sub, meta)


def fic_name(owner: str, repo: str, environment: str) -> str:
    """Federated credential name: github-<owner>-<repo>-<environment>, every character other than
    a letter, digit, - or _ replaced by -, the first 110 characters, then - and 8 characters of a sha256 of
    lower(owner/repo):environment, so a-b/c and a/b-c never share a name (3.3.0 final, R3-18). The same as fic_name() in
    harness/azure/setup.sh, so the credential this prints is the one setup.sh creates (one per repo
    and environment, so several repos can share one managed identity)."""
    raw = f"{owner}-{repo}-{environment}"
    h = hashlib.sha256(f"{owner}/{repo}".lower().encode() + b":" + environment.encode()).hexdigest()[:8]
    return ("github-" + re.sub(r"[^A-Za-z0-9_-]", "-", raw))[:110] + "-" + h


def oidc_subjects(cfg: dict, ctx: Context, prefix: str | None = None) -> list[FederatedCredential]:
    """Federated credentials the team must create in Entra, one per environment.

    A job that names an environment gets sub = <prefix>:environment:<env>, where prefix is
    repo:<owner>/<repo> (classic) or repo:<owner>@<owner id>/<repo>@<repo id> (immutable, see
    oidc_subject_prefix). The branch or tag is not in the subject, which is why the
    environment's deployment branch policy is what limits where prod can deploy from.
    """
    prefix = prefix or classic_subject_prefix(ctx.owner, ctx.repo)
    out = []
    for env in cfg["environments"]:
        out.append(FederatedCredential(
            environment=env,
            name=fic_name(ctx.owner, ctx.repo, env),
            issuer=cfg["oidc"]["issuer"],
            subject=f"{prefix}:environment:{env}",
            audiences=[cfg["oidc"]["audience"]],
        ))
    return out


# ---------------------------------------------------------------- harness tier variables

HARNESS_VARIABLES = {"secret_protection": "HARNESS_SECRET_PROTECTION", "code_security": "HARNESS_CODE_SECURITY"}
# 3.4.0: the base branches whose pull requests get the full gate (pr-gate's mode job). Not set reads
# as main; the default branch always gets the full gate.
GATE_BRANCHES = "HARNESS_GATE_BRANCHES"
GATE_BRANCHES_UNSET = "main"
VARIABLE_NAMES = (*HARNESS_VARIABLES.values(), GATE_BRANCHES)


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
    out[GATE_BRANCHES] = ",".join(C.gate_branch_patterns(cfg["harness_variables"]["gate_branches"]))
    return out
