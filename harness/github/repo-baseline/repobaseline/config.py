"""Load and validate baseline.toml."""

from __future__ import annotations

import copy
import re
import tomllib
from pathlib import Path

from . import selfimprove as SI

TIERS = ("free", "ghas")
PLANS = ("free", "pro", "team", "enterprise")
VISIBILITIES = ("private", "public", "internal")
PLACEHOLDER = "CHANGE-ME"
# The GitHub Actions app: required checks are bound to it, so a check named "Final verdict" from another
# GitHub App does not count. It does NOT exclude a check run or a commit status posted with a workflow
# job's own token (GITHUB_TOKEN with checks: write or statuses: write): both belong to this app and the
# ruleset counts them (tested live in 3.3.0, fix A2). What stops that: WF-01 (wf-check-write) fails any
# job holding those scopes, a failing real "Final verdict" blocks whatever else is posted, fork pull
# requests get a read-only token, and code owner review of /.github/ (the floor below) is what stops a
# pull request that switches the gate off and posts its own check.
GITHUB_ACTIONS_APP_ID = 15368
# The floor: protections the harness relies on, which no baseline.toml can switch off (3.3.0).
# The gate's required check. Bound to GITHUB_ACTIONS_APP_ID, always.
FLOOR_CHECK = "Final verdict"
# Booleans in [branch_ruleset] and [tag_ruleset] that must stay true.
FLOOR_BRANCH_TRUE = ("dismiss_stale_reviews", "block_force_push", "block_deletion")
FLOOR_TAG_TRUE = ("block_update", "block_deletion", "block_force_push")
# Release tags the tag floor must cover (tag_ruleset.patterns, and the live ruleset's include with no
# exclude matching one): samples of the harness's vX.Y.Z tags (R2-M1).
FLOOR_TAG_SAMPLES = ("v0.0.1", "v3.3.0", "v10.20.30")
# [security] switches that must stay on (EST-07 and HX-VERSIONS read Dependabot; secret scanning and
# push protection apply wherever the tier or visibility makes them available).
FLOOR_SECURITY_TRUE = ("dependabot_alerts", "dependabot_security_updates", "secret_scanning", "push_protection")
# [actions] values the harness relies on: a read-only default token that cannot approve pull
# requests, an allowlist, and no fork pull request runs without approval.
FLOOR_ACTIONS = {"default_workflow_permissions": ("read",), "can_approve_pull_request_reviews": (False,),
                 "allowed_actions": ("selected", "local_only"), "fork_pr_run_workflows": (False,),
                 "fork_pr_require_approval": (True,)}
# The harness settings files that grant exceptions or decide who hears about what. One list for
# codeowners.floor (verify, each must have a real owner) and for the security owner's rows in the
# CODEOWNERS block init writes (R2-M3: the security owner alone owns them).
# 4.0.0 (B1): the self-improvement settings (who may give a go-ahead, the limits), its dismissals and the
# flaky-test quarantine are exceptions too (selfimprove.SETTINGS_FILES).
SETTINGS_FILES = ("rollout.yml", "suppressions.yml", "alert-routes.yml", "accepted-access.yml", "advisory-decisions.yml",
                  *SI.SETTINGS_FILES)
# Every other file in the settings folder that decides what the gate scans or how it judges (3.3.1, G4):
# app.yml (solution, infra_dir, test projects), guard.yml, owners.yml, the update and estate settings,
# and the scanner baselines. codeowners.floor needs a real owner for each, so a CODEOWNERS that names
# only SETTINGS_FILES does not pass. init owns them through its /<settings>/ line.
SETTINGS_SCOPE_FILES = ("app.yml", "guard.yml", "owners.yml", "updates.yml", "estate.yml", "stack-manifest.yml",
                        "baselines/checkov.baseline.json", "baselines/semgrep.baseline.json")
# The environment that holds the harness secrets and the Azure identity: main only.
HARNESS_ENV = "harness-main"
# 4.0.0 (B1): the environment that holds every self-improvement secret: main only, like harness-main,
# so a workflow on a pull request branch can never read them.
SI_ENV = SI.ENVIRONMENT
# Environments that must deploy from the default branch only (the floor).
DEFAULT_BRANCH_ONLY_ENVS = (HARNESS_ENV, SI_ENV)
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
    # The harness settings folder in the target repo (codeowners.floor checks its exception and
    # routing files). Empty: the folder holding config_path_in_repo (.harness in a product repo).
    "settings_path_in_repo": "",
    "check_id": "GH-BASELINE",
    "repo": {
        "allow_auto_merge": False,
        # Delete the head branch when its pull request merges (merged branches do not pile up).
        "delete_branch_on_merge": True,
    },
    # Repo variables the harness workflows read (HARNESS_SECRET_PROTECTION, HARNESS_CODE_SECURITY).
    # "auto": true when the feature is available (tier = "ghas", or a public repo, where secret
    # scanning, push protection, CodeQL and dependency review are free); false otherwise.
    # true or false: set it that way whatever the tier.
    "harness_variables": {
        "secret_protection": "auto",
        "code_security": "auto",
        # 3.4.0: HARNESS_GATE_BRANCHES, the base branches whose pull requests get the full gate.
        # Every other pull request gets the light gate (the quick checks a draft runs). The default
        # branch always gets the full gate, listed or not.
        "gate_branches": "main",
        # 4.0.0 (B1): values for the self-improvement variables (selfimprove.MANAGED_VARIABLES), for
        # example HARNESS_AGENT_LOGINS. "" or missing: not managed here (setup sets it; verify shows
        # whether it is set). Never HARNESS_SELF_IMPROVE: setup.sh self-improve on|off owns the switch.
        "self_improve": {},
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
        "required_status_checks": ["Final verdict"],
        "status_checks_integration_id": GITHUB_ACTIONS_APP_ID,
        "strict_status_checks": True,
        "block_force_push": True,
        "block_deletion": True,
        "require_linear_history": True,
        "require_signed_commits": False,
        # "auto": add the code_scanning rule (CodeQL, security alerts high or higher, errors) when
        # CodeQL runs on every pull request (payloads.code_scanning_rule_wanted). false: never.
        "require_code_scanning": "auto",
        # The one escape from the approvals floor (required_approvals >= 1, code owner review on):
        # a repo with a single maintainer, who cannot approve their own pull requests. Needs a
        # non-empty single_maintainer_reason; verify then reports ruleset.branch.floor.approvals as
        # NOT_CONFIGURED with that reason, never PASS. A real team must not set it.
        "single_maintainer": False,
        "single_maintainer_reason": "",
        # Rulesets need a paid plan on a private repo. Without them verify reports the ruleset rows
        # ERROR ("no required check can exist"); a non-empty reason here accepts that risk and makes
        # them NOT_CONFIGURED (never PASS).
        "rulesets_unavailable_reason": "",
        # 4.0.0-beta.5 (B5E): the review ruleset (R-review) holds the code-owner review (the pull_request rule
        # with the approvals above). This ruleset (R-verdicts) keeps the required checks, force push, deletion and
        # "pull request required", with no bypass ever. A bypass covers every rule of its ruleset, so the
        # single-owner bypass ([code_owners] single_owner_fallback) can only live in the review ruleset.
        "review_name": "baseline-code-owner-review",
    },
    "tag_ruleset": {
        "name": "baseline-release-tags",
        "patterns": ["v*"],
        "block_update": True,
        "block_deletion": True,
        "block_force_push": True,
        # On by default (3.3.1, item 15): only a repo admin creates a release tag.
        "restrict_creation": True,
        # Creation lives in its own ruleset (3.3.0 final round, R2-I4): a bypass actor covers every
        # rule of its ruleset, so the update, deletion and force-push ruleset never has one.
        "creation_name": "baseline-release-tag-creation",
        # true (needs restrict_creation): the Repository admin role is the only bypass actor of the
        # creation ruleset, so only a repo admin can create a matching tag. Nobody, the admin
        # included, can move or delete one. When the config does not set it, it follows
        # restrict_creation (parse_config), so restrict_creation = false alone still loads.
        "admin_bypass": True,
    },
    "environments": {},
    # Issue and pull request labels. The required set is every label in [[labels.label]] plus
    # every label that dependabot_file uses (so a new Dependabot entry cannot reference a label
    # that does not exist: Dependabot then says "labels could not be found").
    "labels": {
        "dependabot_file": ".github/dependabot.yml",
        "default_color": "ededed",
        "label": [],
        # 4.0.0 (B1): every self-improvement label (harnesslib/selfimprove/names.py LABELS) is required.
        "self_improve": True,
    },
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
    # 4.0.0-beta.5 (B5E): the code owners of the integrity and settings paths (GitHub user logins, never a bot or
    # agent), recorded by repo-baseline init. With one owner, single_owner_fallback says how that owner's own pull
    # requests get past code-owner review: "owner_bypass_review_ruleset" (the owner alone may bypass the review
    # ruleset, through a pull request, each use listed by verify) or "second_reviewer:<login>" (that login is
    # named in the integrity block too, and there is no bypass). Empty owners: not recorded (verify FAILs).
    # note: an optional comment written after each line of the generated CODEOWNERS block (the lab marks its
    # sample owner "TEST REPO"); a seed value, never a core one.
    "code_owners": {"owners": [], "single_owner_fallback": "", "note": ""},
    # Who can sign in: verify checks that an organisation owner requires two-factor authentication.
    # A personal-account repo has no such setting; the row is NOT_CONFIGURED there, never PASS.
    "access": {"require_two_factor": True},
}

ENV_DEFAULTS: dict = {
    "deploy_from": "default_branch",
    "deploy_tag_patterns": [],
    # 4.0.0 (RB): more branches (names or GitHub globs, for example "feature/**") that may deploy, on
    # top of the default branch. Needs deploy_from = default_branch. Never on harness-main or
    # harness-self-improve (the floor).
    "deploy_branch_patterns": [],
    "required_reviewers": [],
    "reviewer_teams": [],
    "prevent_self_review": False,
    "wait_timer": 0,
}



GATE_BRANCH_RE = re.compile(r"[A-Za-z0-9._/*?+-]+")


def gate_branch_patterns(value: str) -> list[str]:
    """HARNESS_GATE_BRANCHES patterns, in order; [] when any is not a plain branch glob."""
    pats = [p for p in re.split(r"[\s,]+", value or "") if p]
    if not pats or any(not GATE_BRANCH_RE.fullmatch(p) for p in pats):
        return []
    return pats

def _merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def plan_environments(cfg: dict) -> dict:
    """The environments plan and apply manage: the config's, plus harness-self-improve with the
    default-branch-only settings when the config does not list it (4.0.0, SETUP-3). A baseline.toml
    written before 4.0.0 has no such block; without this, the owner would make the environment by hand
    (no branch limit) or the first job naming it would create it open. An explicit block wins."""
    envs = dict(cfg["environments"])
    if SI_ENV not in envs:
        envs[SI_ENV] = copy.deepcopy(ENV_DEFAULTS)
    return envs


def parse_config(raw: dict, dependabot_text: str | None = None) -> dict:
    """Merge defaults into a raw config dict and validate it. Pure function.

    dependabot_text: the content of labels.dependabot_file, if it was found (load_config reads it).
    """
    cfg = _merge(DEFAULTS, raw)
    if "admin_bypass" not in (raw.get("tag_ruleset") or {}):
        # Without a creation ruleset there is nothing to bypass; the default follows restrict_creation.
        cfg["tag_ruleset"]["admin_bypass"] = cfg["tag_ruleset"]["restrict_creation"] is True
    cfg["environments"] = {
        name: _merge(ENV_DEFAULTS, env or {}) for name, env in cfg.get("environments", {}).items()
    }
    validate(cfg)
    cfg["labels"]["required"] = required_labels(cfg, dependabot_text)
    cfg["labels"]["dependabot_found"] = dependabot_text is not None
    return cfg


_LABELS_FLOW = re.compile(r"^\s*labels:\s*\[(.*)\]\s*(#.*)?$")
_LABELS_BLOCK = re.compile(r"^(\s*)labels:\s*(#.*)?$")
_ITEM = re.compile(r"^(\s*)-\s*(.+?)\s*(#.*)?$")


def dependabot_labels(text: str) -> list[str]:
    """Every label named in a dependabot.yml, in order, without duplicates.

    Reads the two YAML forms Dependabot files use: labels: [a, b] and a block list under labels:.
    """
    out: list[str] = []
    lines = text.splitlines()
    for i, line in enumerate(lines):
        names: list[str] = []
        m = _LABELS_FLOW.match(line)
        if m:
            names = [x.strip() for x in m.group(1).split(",")]
        else:
            m = _LABELS_BLOCK.match(line)
            if m:
                indent = len(m.group(1))
                for nxt in lines[i + 1:]:
                    if not nxt.strip() or nxt.lstrip().startswith("#"):
                        continue
                    it = _ITEM.match(nxt)
                    if not it or len(it.group(1)) < indent:
                        break
                    names.append(it.group(2))
        for n in names:
            n = n.strip().strip("'\"")
            if n and n not in out:
                out.append(n)
    return out


# Labels the harness reads in every repo, self-improvement or not (4.0.0-beta.5, FR12-3: the pin
# check's intentional rollback, harnesslib/guards.py PIN_ROLLBACK_LABEL).
HARNESS_LABELS = (
    {"name": "harness-pin-rollback", "color": "b60205",
     "description": "Intentional harness rollback: the pin check accepts an older harness pin (added by write access)"},
)


def required_labels(cfg: dict, dependabot_text: str | None) -> list[dict]:
    """[{name, color, description}] the repo must have: the harness's own labels, configured labels plus Dependabot's."""
    lab = cfg["labels"]
    si = {x["name"]: x for x in SI.labels()} if lab.get("self_improve") is True else {}
    by_name = {x["name"]: {"name": x["name"], "color": str(x.get("color") or lab["default_color"]).lstrip("#").lower(),
                           "description": str(x.get("description") or "")} for x in lab["label"]}
    for x in HARNESS_LABELS:
        by_name[x["name"]] = dict(x)
    for n, x in si.items():
        # The contract's colour and description, so a task label means the same in every repo.
        by_name[n] = dict(x)
    for n in dependabot_labels(dependabot_text or ""):
        by_name.setdefault(n, {"name": n, "color": lab["default_color"], "description": "Used by .github/dependabot.yml"})
    return list(by_name.values())


def find_up(rel: str, start: Path) -> Path | None:
    """rel under start or the nearest parent that has it (the repo root for a file in the repo)."""
    for d in (start, *start.parents):
        if (d / rel).is_file():
            return d / rel
    return None


def settings_dir_in_repo(cfg: dict) -> str:
    """The harness settings folder in the target repo, without slashes ("" for the repo root)."""
    own = str(cfg.get("settings_path_in_repo") or "").strip().strip("/")
    if own:
        return own
    cfg_path = str(cfg.get("config_path_in_repo") or "").strip().lstrip("/")
    return cfg_path.rsplit("/", 1)[0] if "/" in cfg_path else ""


def load_config(path: str | Path) -> dict:
    p = Path(path)
    try:
        with p.open("rb") as fh:
            raw = tomllib.load(fh)
    except FileNotFoundError as exc:
        raise ConfigError(f"config file not found: {p}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"config file is not valid TOML: {p}: {exc}") from exc
    if "dependabot" in raw:
        # Removed in 3.2.0; refused from 3.3.0 (no section is silently ignored).
        raise ConfigError(f"{p}: the [dependabot] section was removed in 3.2.0. Delete it: .github/dependabot.yml "
                          "comes from harness/templates/dependabot/dependabot.yml and follows <settings>/updates.yml")
    rel = ((raw.get("labels") or {}).get("dependabot_file") or DEFAULTS["labels"]["dependabot_file"])
    # The repo the config belongs to first (.harness/baseline.toml -> that repo's .github/), so a
    # run from the harness checkout does not read the harness repo's own dependabot.yml.
    found = find_up(rel, p.resolve().parent) or find_up(rel, Path.cwd())
    return parse_config(raw, found.read_text(encoding="utf-8") if found else None)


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
    gb = cfg["harness_variables"]["gate_branches"]
    if not isinstance(gb, str) or not gate_branch_patterns(gb):
        errors.append("harness_variables.gate_branches must be a comma separated list of branch names or globs "
                      "(for example \"main, feature/**\"), no ! patterns")
    for k in ("allow_auto_merge", "delete_branch_on_merge"):
        if not isinstance(cfg["repo"][k], bool):
            errors.append(f"repo.{k} must be true or false")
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
    if br.get("require_code_scanning", "auto") not in ("auto", True, False):
        errors.append("branch_ruleset.require_code_scanning must be \"auto\", true or false")
    if not cfg["tag_ruleset"]["patterns"]:
        errors.append("tag_ruleset.patterns must not be empty")
    for k in ("restrict_creation", "admin_bypass"):
        if not isinstance(cfg["tag_ruleset"][k], bool):
            errors.append(f"tag_ruleset.{k} must be true or false")
    tr = cfg["tag_ruleset"]
    if not isinstance(tr["creation_name"], str) or not tr["creation_name"].strip() or tr["creation_name"] == tr["name"]:
        errors.append("tag_ruleset.creation_name must be a non-empty name other than tag_ruleset.name")
    if tr["admin_bypass"] is True and tr["restrict_creation"] is not True:
        errors.append("tag_ruleset.admin_bypass needs restrict_creation = true (the bypass is on the creation "
                      "ruleset only; nobody bypasses update or deletion)")
    errors += floor_problems(cfg)
    errors += code_owners_problems(cfg)
    for name, env in cfg["environments"].items():
        if env["deploy_from"] not in ("default_branch", "any"):
            errors.append(f"environments.{name}.deploy_from must be default_branch or any")
        if env["deploy_from"] == "any" and env["deploy_tag_patterns"]:
            errors.append(f"environments.{name}: deploy_tag_patterns needs deploy_from = default_branch")
        dbp = env["deploy_branch_patterns"]
        if not isinstance(dbp, list) or not all(isinstance(x, str) and GATE_BRANCH_RE.fullmatch(x) for x in dbp):
            errors.append(f"environments.{name}.deploy_branch_patterns must be a list of branch names or globs")
        elif env["deploy_from"] == "any" and dbp:
            errors.append(f"environments.{name}: deploy_branch_patterns needs deploy_from = default_branch")
        total = len(env["required_reviewers"]) + len(env["reviewer_teams"])
        if total > MAX_ENV_REVIEWERS:
            errors.append(f"environments.{name}: at most {MAX_ENV_REVIEWERS} reviewers in total")
        if not isinstance(env["wait_timer"], int) or not 0 <= env["wait_timer"] <= 43200:
            errors.append(f"environments.{name}.wait_timer must be 0 to 43200 minutes")
        if env["prevent_self_review"] and total == 0:
            errors.append(f"environments.{name}: prevent_self_review needs at least one reviewer")
    if not isinstance(cfg["labels"]["self_improve"], bool):
        errors.append("labels.self_improve must be true or false")
    errors += SI.config_problems(cfg["harness_variables"]["self_improve"])
    for x in cfg["labels"]["label"]:
        if not isinstance(x, dict) or not str(x.get("name") or "").strip():
            errors.append("labels.label entries need a name")
        elif x.get("color") and not re.fullmatch(r"#?[0-9A-Fa-f]{6}", str(x["color"])):
            errors.append(f"labels.label {x['name']}: color must be 6 hex digits")
    act = cfg["actions"]
    if act["default_workflow_permissions"] not in ("read", "write"):
        errors.append("actions.default_workflow_permissions must be read or write")
    if act["allowed_actions"] not in ("all", "local_only", "selected"):
        errors.append("actions.allowed_actions must be all, local_only or selected")
    if not isinstance(cfg["access"]["require_two_factor"], bool):
        errors.append("access.require_two_factor must be true or false")
    if errors:
        raise ConfigError("invalid config:\n  - " + "\n  - ".join(errors))


# ---------------------------------------------------------------- code owners (4.0.0-beta.5, B5E)

FALLBACK_BYPASS = "owner_bypass_review_ruleset"
FALLBACK_SECOND = "second_reviewer:"
LOGIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
# Logins that are agents or bots whatever the repo variables say: GitHub Actions, the Copilot cloud agent
# (copilot-swe-agent, Copilot, ...), and every App's bot login (<slug>[bot]).
AGENT_PREFIXES = ("copilot",)
AGENT_LOGINS = ("github-actions", "github-actions[bot]", "dependabot", "dependabot[bot]")


def norm_login(x) -> str:
    """A login as compared everywhere here: lower case, `@` dropped."""
    return str(x or "").strip().lstrip("@").lower()


def is_agent_login(login: str, agent_logins=()) -> bool:
    """A bot, the Copilot cloud agent, GitHub Actions or a configured agent login (with or without [bot])."""
    x = norm_login(login)
    bare = x[:-5] if x.endswith("[bot]") else x
    agents = {norm_login(a) for a in agent_logins or () if str(a).strip()}
    agents |= {a[:-5] for a in list(agents) if a.endswith("[bot]")}
    return (x.endswith("[bot]") or bare.startswith(AGENT_PREFIXES) or x in AGENT_LOGINS
            or x in agents or bare in agents)


def code_owner_logins(cfg: dict) -> list[str]:
    """[code_owners] owners, normalised, in order ([] when not recorded)."""
    out: list[str] = []
    for x in (cfg.get("code_owners") or {}).get("owners") or []:
        n = norm_login(x)
        if n and n not in out:
            out.append(n)
    return out


def second_reviewer(cfg: dict) -> str:
    fb = str((cfg.get("code_owners") or {}).get("single_owner_fallback") or "")
    return norm_login(fb[len(FALLBACK_SECOND):]) if fb.startswith(FALLBACK_SECOND) else ""


def review_bypass_owner(cfg: dict) -> str:
    """The single owner who may bypass the review ruleset (owner_bypass_review_ruleset); "" for none."""
    owners = code_owner_logins(cfg)
    fb = str((cfg.get("code_owners") or {}).get("single_owner_fallback") or "")
    return owners[0] if len(owners) == 1 and fb == FALLBACK_BYPASS else ""


def integrity_block_owners(cfg: dict) -> list[str]:
    """Who the generated CODEOWNERS block names: the recorded owners, plus the second reviewer (fallback)."""
    owners = code_owner_logins(cfg)
    sr = second_reviewer(cfg)
    return owners + ([sr] if sr and sr not in owners else [])


def code_owners_problems(cfg: dict) -> list[str]:
    co = cfg.get("code_owners")
    if not isinstance(co, dict):
        return ["code_owners must be a table"]
    errors: list[str] = []
    owners = co.get("owners")
    if not isinstance(owners, list) or not all(isinstance(x, str) for x in owners):
        return ["code_owners.owners must be a list of GitHub logins"]
    for x in owners:
        n = norm_login(x)
        if PLACEHOLDER in x:
            continue
        if not LOGIN_RE.match(n):
            errors.append(f"code_owners.owners: {x!r} is not a GitHub user login (no teams, no bots)")
        elif is_agent_login(n):
            errors.append(f"code_owners.owners: {x!r} is a bot or agent; an agent is never a code owner")
    n_owners = len(code_owner_logins(cfg))
    fb = co.get("single_owner_fallback", "")
    if not isinstance(fb, str):
        errors.append("code_owners.single_owner_fallback must be text")
    elif n_owners == 1:
        if fb == FALLBACK_BYPASS:
            pass
        elif fb.startswith(FALLBACK_SECOND):
            sr = second_reviewer(cfg)
            if not LOGIN_RE.match(sr) or is_agent_login(sr):
                errors.append(f"code_owners.single_owner_fallback: {fb!r} needs a person's GitHub login")
            elif sr in code_owner_logins(cfg):
                errors.append("code_owners.single_owner_fallback: the second reviewer must not be the owner")
        else:
            errors.append(f"code_owners.single_owner_fallback must be \"{FALLBACK_BYPASS}\" or "
                          f"\"{FALLBACK_SECOND}<login>\" with one owner (GitHub does not let an owner approve their "
                          "own pull request)")
    elif n_owners > 1 and fb:
        errors.append("code_owners.single_owner_fallback applies to one owner only; with two or more owners leave it "
                      "empty (no bypass on the review ruleset)")
    name = cfg["branch_ruleset"].get("review_name")
    if not isinstance(name, str) or not name.strip() or name == cfg["branch_ruleset"]["name"]:
        errors.append("branch_ruleset.review_name must be a non-empty name other than branch_ruleset.name")
    return errors


def is_harness_repo(cfg: dict) -> bool:
    """The harness repo itself (its settings folder is harness/config; a product repo uses .harness/)."""
    return settings_dir_in_repo(cfg) == "harness/config"


# The checks the integrity work adds to R-verdicts (4.0.0-beta.5). Each is required only once its workflow is on
# the default branch (MF1): a required check that no workflow reports blocks every merge. (check, workflow file,
# text the file must hold: the caller's job, or the job name.)
INTEGRITY_VERDICT = "Integrity verdict (base checked)"
LOCK_CHECK = "Integrity files unchanged (base checked)"
# A check from a reusable workflow is reported as "<caller job name> / <called job name>": the exact
# context the ruleset must require (the caller pin-check.yml's job "Harness pin check" calls the job
# "Pin not older than the base").
PIN_CHECK = "Harness pin check / Pin not older than the base"
PIN_CALL = "/.github/workflows/pin-check.yml@"       # the caller's call of the pin check (its readiness needle)
# 4.0.0-beta.7 (the beta group): the beta run's job name. Its checks only warn, so it is never a required check:
# the floor refuses it in baseline.toml and verify fails a ruleset that requires any context holding it
# ("Beta checks / Beta checks (beta)" in a product repo).
BETA_CHECK = "Beta checks (beta)"


def requires_beta(contexts) -> list:
    """The required check contexts that hold the beta run's name (any case)."""
    return sorted({str(c) for c in contexts or [] if BETA_CHECK.lower() in str(c or "").lower()})


# Open core (design-for-upstream rule 4): the add-on's workflows may carry the addon- prefix. A check is ready when
# its job is in either file; the check names stay (rulesets match check names, not file names).
WORKFLOW_ALIASES = {".github/workflows/integrity-lock.yml": (".github/workflows/addon-integrity-lock.yml",)}


# The Integrity add-on's checks (open core): required only when the add-on is installed, that is its
# workflow-rules.d fragment is present, as well as the caller carrying the job. The harness repo: the fragment on
# the default branch (read with the workflows). A product repo calls the central gate of this harness release, so
# the fragment in this harness folder counts. The pin check is the core's and needs no fragment.
ADDON_CHECKS = (INTEGRITY_VERDICT, LOCK_CHECK)
ADDON_FRAGMENT = "config/workflow-rules.d/addon-integrity.yml"
HARNESS_HOME = Path(__file__).resolve().parents[3]


def addon_fragment_on_branch(cfg: dict) -> str | None:
    """The repo path of the add-on fragment to read on the default branch (the harness repo), else None."""
    return f"harness/{ADDON_FRAGMENT}" if is_harness_repo(cfg) else None


def addon_fragment_local(home: Path | None = None) -> bool:
    """The add-on fragment is in this harness folder (what a product repo's central gate runs)."""
    return ((home or HARNESS_HOME) / ADDON_FRAGMENT).is_file()


def integrity_checks(cfg: dict) -> list[tuple[str, str, str]]:
    if is_harness_repo(cfg):
        return [(INTEGRITY_VERDICT, ".github/workflows/gate.yml", "integrity-verdict:"),
                (LOCK_CHECK, ".github/workflows/integrity-lock.yml", LOCK_CHECK)]
    return [(INTEGRITY_VERDICT, ".github/workflows/pr-gate.yml", "integrity-verdict:"),
            (PIN_CHECK, ".github/workflows/pin-check.yml", PIN_CALL)]


def floor_problems(cfg: dict) -> list[str]:
    """The baseline floor (3.3.0). These cannot be configured away: apply never writes, and the
    committed config never passes, a ruleset without them. verify also checks the live ruleset
    against the same floor without reading the config (verify.floor_rows)."""
    errors: list[str] = []
    br, tr = cfg["branch_ruleset"], cfg["tag_ruleset"]
    checks = br["required_status_checks"]
    if not isinstance(checks, list) or FLOOR_CHECK not in checks:
        errors.append(f"floor: branch_ruleset.required_status_checks must contain \"{FLOOR_CHECK}\" "
                      "(the gate; without it nothing blocks a merge)")
    beta = requires_beta(checks if isinstance(checks, list) else [])
    if beta:
        errors.append(f"floor: branch_ruleset.required_status_checks must not contain {', '.join(map(repr, beta))}: "
                      "the beta checks only warn and are never required (remove it)")
    iid = br["status_checks_integration_id"]
    if isinstance(iid, bool) or iid != GITHUB_ACTIONS_APP_ID:
        errors.append(f"floor: branch_ruleset.status_checks_integration_id must be {GITHUB_ACTIONS_APP_ID} "
                      "(GitHub Actions); any other app, or 0 (any source), lets a token post the check")
    for k in FLOOR_BRANCH_TRUE:
        if br[k] is not True:
            errors.append(f"floor: branch_ruleset.{k} must be true")
    for k in FLOOR_TAG_TRUE:
        if tr[k] is not True:
            errors.append(f"floor: tag_ruleset.{k} must be true (release tags must not move)")
    pats = tr["patterns"] if isinstance(tr["patterns"], list) else []
    if not all(any(isinstance(p, str) and tag_pattern_matches(p, t) for p in pats) for t in FLOOR_TAG_SAMPLES):
        errors.append(f"floor: tag_ruleset.patterns {pats} must cover every v* release tag (for example \"v*\")")
    for k in FLOOR_SECURITY_TRUE:
        if cfg["security"][k] is not True:
            errors.append(f"floor: security.{k} must be true")
    for k, allowed in FLOOR_ACTIONS.items():
        if cfg["actions"][k] not in allowed or isinstance(cfg["actions"][k], bool) != isinstance(allowed[0], bool):
            errors.append(f"floor: actions.{k} must be {' or '.join(str(x).lower() if isinstance(x, bool) else x for x in allowed)}")
    for env_name in DEFAULT_BRANCH_ONLY_ENVS:
        hm = cfg["environments"].get(env_name)
        if hm is not None and (hm["deploy_from"] != "default_branch" or hm["deploy_tag_patterns"]
                               or hm.get("deploy_branch_patterns")):
            what = ("the harness secrets and the Azure identity" if env_name == HARNESS_ENV
                    else "every self-improvement secret")
            errors.append(f"floor: environments.{env_name} must deploy from the default branch only (it holds {what})")
    if not isinstance(br.get("rulesets_unavailable_reason", ""), str):
        errors.append("branch_ruleset.rulesets_unavailable_reason must be text")
    single = br.get("single_maintainer", False)
    reason = br.get("single_maintainer_reason", "")
    if not isinstance(single, bool):
        errors.append("branch_ruleset.single_maintainer must be true or false")
    elif not isinstance(reason, str):
        errors.append("branch_ruleset.single_maintainer_reason must be text")
    elif single and not reason.strip():
        errors.append("branch_ruleset.single_maintainer = true needs a non-empty single_maintainer_reason")
    elif not single:
        if isinstance(br["required_approvals"], int) and br["required_approvals"] < 1:
            errors.append("floor: branch_ruleset.required_approvals must be at least 1 (only a single-maintainer "
                          "repo may set 0, with single_maintainer = true and a reason)")
        if br["require_code_owner_review"] is not True:
            errors.append("floor: branch_ruleset.require_code_owner_review must be true (only a single-maintainer "
                          "repo may turn it off, with single_maintainer = true and a reason)")
        if br["require_last_push_approval"] is not True:
            errors.append("floor: branch_ruleset.require_last_push_approval must be true (else a change pushed after "
                          "the approval, a workflow under /.github/ included, merges unreviewed; only a "
                          "single-maintainer repo may turn it off, with single_maintainer = true and a reason)")
    return errors


def tag_pattern_matches(pattern: str, tag: str) -> bool:
    """A ruleset ref_name pattern (fnmatch, `*` not crossing `/`; refs/tags/ prefix optional; ~ALL
    matches every ref) against a tag name."""
    if pattern == "~ALL":
        return True
    p = pattern[len("refs/tags/"):] if pattern.startswith("refs/tags/") else pattern
    if p.startswith("refs/"):
        return False
    rx = re.escape(p).replace(r"\*\*", ".*").replace(r"\*", "[^/]*").replace(r"\?", "[^/]")
    return re.fullmatch(rx, tag) is not None


def single_maintainer_gap(cfg: dict) -> str:
    """The plan WARNING and verify reason when the single-maintainer escape lowers the floor; "" if not."""
    br = cfg["branch_ruleset"]
    if not br.get("single_maintainer"):
        return ""
    if br["required_approvals"] >= 1 and br["require_code_owner_review"] and br["require_last_push_approval"]:
        return ""
    return (f"single_maintainer: required_approvals={br['required_approvals']}, "
            f"require_code_owner_review={br['require_code_owner_review']}, "
            f"require_last_push_approval={br['require_last_push_approval']}: below the floor "
            f"(approvals >= 1, code owner review, last push approval). Reason: {br['single_maintainer_reason'].strip()}")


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
