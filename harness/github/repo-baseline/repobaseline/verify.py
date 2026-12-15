"""verify mode: read-only drift check against baseline.toml.

Only GET calls. Each setting becomes one row: PASS, FAIL, INFRA or SKIPPED.
INFRA means "could not read it", never "it is fine". The overall status and
the result file follow the harness result-file contract (harness/lib/harnesslib/result.py).
"""

from __future__ import annotations

import datetime as _dt
import os
from dataclasses import dataclass
from pathlib import Path

from . import payloads as P
from .payloads import Context

PASS, FAIL, INFRA, SKIPPED = "PASS", "FAIL", "INFRA", "SKIPPED"
# A setting that cannot exist for this owner (two-factor on a personal account). Never a pass:
# left out of PASSED and TOTAL like SKIPPED, and named in the reason of an otherwise green run.
NOT_CONFIGURED = "NOT_CONFIGURED"
UNCOUNTED = (SKIPPED, NOT_CONFIGURED)
EXIT_PASS, EXIT_FAIL, EXIT_INFRA, EXIT_CONFIG = 0, 1, 2, 3


@dataclass
class Row:
    id: str
    status: str
    detail: str


# ---------------------------------------------------------------- helpers

# Fine-grained token permission each endpoint needs (repository permissions, read). Named in
# every INFRA row caused by a 401 or 403, so the fix is obvious. # VERIFY the Environments,
# Actions and Issues entries against GitHub's per-endpoint permission tables.
PERMISSIONS = [
    ("/code-scanning/", "Code scanning alerts: read"),
    ("/secret-scanning/", "Secret scanning alerts: read"),
    ("/dependabot/", "Dependabot alerts: read"),
    ("/actions/variables", "Variables: read"),
    ("/actions/oidc/", "Actions: read"),
    ("/environments", "Environments: read"),
    ("/labels", "Issues: read"),
    ("/vulnerability-alerts", "Administration: read"),
    ("/automated-security-fixes", "Administration: read"),
    ("/private-vulnerability-reporting", "Administration: read"),
    ("/rulesets", "Administration: read"),
    ("/actions/permissions", "Administration: read"),
]


def permission_for(path: str) -> str:
    for part, perm in PERMISSIONS:
        if part in path:
            return perm
    return "Metadata: read"


def token_permission_message(msg: str) -> bool:
    """GitHub's wording when the token, not the repo, is the problem."""
    m = msg.lower()
    return "resource not accessible by" in m or "personal access token" in m or "must have admin rights" in m


def classify(resp, admin: bool, path: str = "") -> tuple[str, str]:
    """Return ("ok" | "absent" | "infra", reason) for a GET response.

    404 means "switched off" only when we know we are admin. Without admin,
    GitHub returns 404 for settings it hides, so we cannot tell and say INFRA.
    401 and 403 are INFRA (the token cannot read it), naming the fine-grained
    permission the endpoint needs, unless GitHub says the plan lacks the feature.

    VERIFY: "admin" comes from permissions.admin on GET /repos/{o}/{r}. A GitHub
    App installation token (the estate-reader App) may not report admin=true
    even with Administration: read. If so, every disabled setting reports
    INFRA instead of FAIL. Check this with the real App token before relying
    on the nightly run.
    """
    s = resp.status
    if 200 <= s < 300:
        return "ok", ""
    if s == 0:
        return "infra", f"gh api failed: {resp.error or 'no response'}"
    if s in (401, 403):
        msg = (resp.data or {}).get("message", "") if isinstance(resp.data, dict) else ""
        if s == 403 and "upgrade to github" in msg.lower():
            # GitHub says the owner's plan lacks the feature. That is a known
            # state, not an unreadable one: the baseline cannot hold, so FAIL.
            return "absent", f"HTTP 403: not available on this account's plan ({msg}). " \
                             "Check 'plan' in baseline.toml"
        perm = permission_for(path or getattr(resp, "path", "") or "")
        return "infra", (f"HTTP {s}: the token cannot read this; give it the fine-grained permission "
                         f"'{perm}' (BASELINE_TOKEN, harness/docs/SETUP-GUIDE.md 1.2). {msg}").strip()
    if s == 404:
        if admin:
            return "absent", "HTTP 404"
        return "infra", "HTTP 404 without admin rights: cannot tell 'off' from 'hidden'"
    return "infra", f"HTTP {s}"


def code_scanning_off(resp) -> bool:
    """403 from the code scanning API that clearly says the feature is off (not a token problem)."""
    msg = (resp.data or {}).get("message", "") if isinstance(resp.data, dict) else ""
    m = msg.lower()
    if token_permission_message(msg):
        return False
    return ("not enabled" in m or "must be enabled" in m or "advanced security" in m
            or "code security must be" in m or "no analysis found" in m)


def _infra_rows(ids: list[str], reason: str) -> list[Row]:
    return [Row(i, INFRA, reason) for i in ids]


def compare_rule(expected: dict, actual: dict | None) -> list[str]:
    """Differences between an expected ruleset rule and the actual one."""
    if actual is None:
        return ["rule missing"]
    diffs: list[str] = []
    exp_p = expected.get("parameters", {})
    act_p = actual.get("parameters", {}) or {}
    tolerate_missing = {"allowed_merge_methods", "do_not_enforce_on_create"}  # VERIFY: newer fields
    for key, want in exp_p.items():
        if key not in act_p:
            if key not in tolerate_missing:
                diffs.append(f"{key} not set (want {want})")
            continue
        have = act_p[key]
        if key == "required_status_checks":
            want_set = {c["context"] for c in want}
            have_set = {c.get("context") for c in have}
            if want_set != have_set:
                diffs.append(f"status checks {sorted(have_set)} (want {sorted(want_set)})")
            have_src = {c.get("context"): c.get("integration_id") for c in have}
            for c in want:
                if c.get("integration_id") and c["context"] in have_src and have_src[c["context"]] != c["integration_id"]:
                    diffs.append(f"status check {c['context']} source {have_src[c['context']] or 'any app'} "
                                 f"(want app {c['integration_id']}, GitHub Actions)")
        elif key == "allowed_merge_methods":
            if set(have) != set(want):
                diffs.append(f"allowed_merge_methods {sorted(have)} (want {sorted(want)})")
        elif have != want:
            diffs.append(f"{key}={have} (want {want})")
    return diffs


def _check_ruleset(prefix: str, expected: dict, listing: list, runner, base: str, admin: bool) -> list[Row]:
    rule_ids = [f"{prefix}.{r['type']}" for r in expected["rules"]]
    all_ids = [f"{prefix}.exists", f"{prefix}.enforcement", f"{prefix}.conditions",
               f"{prefix}.bypass", *rule_ids]
    match = [r for r in listing if r.get("name") == expected["name"]
             and r.get("source_type", "Repository") == "Repository"]
    if not match:
        return [Row(f"{prefix}.exists", FAIL, f"ruleset '{expected['name']}' not found; "
                                              f"{len(all_ids) - 1} dependent settings not checked")]
    rid = match[0]["id"]
    resp = runner.get(f"{base}/rulesets/{rid}")
    kind, why = classify(resp, admin)
    if kind != "ok":
        return [Row(f"{prefix}.exists", PASS, f"id {rid}"),
                *_infra_rows(all_ids[1:], f"ruleset detail: {why}")]
    d = resp.data or {}
    rows = [Row(f"{prefix}.exists", PASS, f"id {rid}")]
    rows.append(Row(f"{prefix}.enforcement",
                    PASS if d.get("enforcement") == "active" else FAIL,
                    f"enforcement={d.get('enforcement')}"))
    want_inc = sorted(expected["conditions"]["ref_name"]["include"])
    have_inc = sorted(((d.get("conditions") or {}).get("ref_name") or {}).get("include", []))
    rows.append(Row(f"{prefix}.conditions", PASS if want_inc == have_inc else FAIL,
                    f"include={have_inc}" + ("" if want_inc == have_inc else f" (want {want_inc})")))
    if "bypass_actors" not in d:
        rows.append(Row(f"{prefix}.bypass", INFRA, "bypass_actors not returned: the token needs 'Administration: read' (repo admin)"))
    else:
        n = len(d["bypass_actors"] or [])
        rows.append(Row(f"{prefix}.bypass", PASS if n == 0 else FAIL,
                        "no bypass actors" if n == 0 else f"{n} bypass actor(s); baseline has none"))
    actual_by_type = {r.get("type"): r for r in d.get("rules", [])}
    for rule in expected["rules"]:
        diffs = compare_rule(rule, actual_by_type.get(rule["type"]))
        rows.append(Row(f"{prefix}.{rule['type']}", FAIL if diffs else PASS,
                        "; ".join(diffs) if diffs else "matches"))
    return rows


# ---------------------------------------------------------------- main check

def auto_merge_via_graphql(runner, owner: str, repo: str):
    """repository.autoMergeAllowed, or None when it cannot be read."""
    if not hasattr(runner, "graphql"):
        return None
    if not all(c.isalnum() or c in "-_." for c in owner + repo):
        return None
    r = runner.graphql(f'{{ repository(owner: "{owner}", name: "{repo}") {{ autoMergeAllowed }} }}')
    if not r.ok or not isinstance(r.data, dict):
        return None
    val = ((r.data.get("data") or {}).get("repository") or {}).get("autoMergeAllowed")
    return val if isinstance(val, bool) else None


def run_verify(cfg: dict, owner: str, repo: str, runner) -> tuple[list[Row], Context | None]:
    rows: list[Row] = []
    base = f"repos/{owner}/{repo}"
    meta = runner.get(base)
    kind, why = classify(meta, admin=False)
    if kind != "ok":
        return [Row("repo.read", INFRA, f"cannot read {owner}/{repo}: {why}")], None
    m = meta.data or {}
    admin = bool((m.get("permissions") or {}).get("admin"))
    visibility = m.get("visibility") or ("private" if m.get("private") else "public")
    ctx = Context(owner, repo, visibility, cfg["plan"], cfg["tier"],
                  m.get("default_branch") or cfg["default_branch_fallback"],
                  owner_is_org=(m.get("owner") or {}).get("type") == "Organization", resolved=True,
                  admin=admin)
    caps = P.capabilities(ctx)
    sec = cfg["security"]

    rows.append(Row("repo.visibility", PASS if visibility == cfg["expected_visibility"] else FAIL,
                    f"visibility={visibility}" + ("" if visibility == cfg["expected_visibility"]
                                                  else f" (want {cfg['expected_visibility']})")))

    want_am = cfg["repo"]["allow_auto_merge"]
    have_am = m.get("allow_auto_merge")
    if have_am is None:
        # The REST repo object hides allow_auto_merge from read-only tokens; GraphQL returns it.
        have_am = auto_merge_via_graphql(runner, owner, repo)
    if have_am is None:
        rows.append(Row("repo.allow_auto_merge", INFRA, "allow_auto_merge not returned: the token needs 'Administration: read' (or push access)"))
    else:
        rows.append(Row("repo.allow_auto_merge", PASS if have_am is want_am else FAIL,
                        f"allow_auto_merge={have_am}" + ("" if have_am is want_am else f" (want {want_am})")))

    # Harness tier variables ----------------------------------------------------
    for name, want in P.harness_variables(cfg, ctx).items():
        r = runner.get(f"{base}/actions/variables/{name}")
        k, w = classify(r, admin)
        if k == "ok":
            have = str((r.data or {}).get("value", "")).strip().lower()
            rows.append(Row(f"variables.{name}", PASS if have == want else FAIL,
                            f"{name}={have}" + ("" if have == want else f" (want {want}, from tier={cfg['tier']}, "
                                                                        f"visibility={visibility})")))
        elif k == "absent":
            # Not set reads as false in the workflows.
            rows.append(Row(f"variables.{name}", PASS if want == "false" else FAIL,
                            "not set (the workflows read it as false)" + ("" if want == "false" else f"; want {want}")))
        else:
            rows.append(Row(f"variables.{name}", INFRA, w))

    # Labels (configured plus .github/dependabot.yml) ------------------------------
    if cfg["labels"]["required"]:
        r = runner.get(f"{base}/labels?per_page=100")
        k, w = classify(r, admin)
        if k == "ok" and isinstance(r.data, list):
            have = {str(x.get("name", "")).lower() for x in r.data}
            for lab in cfg["labels"]["required"]:
                ok = lab["name"].lower() in have
                rows.append(Row(f"labels.{lab['name']}", PASS if ok else FAIL,
                                "exists" if ok else "missing: Dependabot cannot label its pull requests (plan --apply creates it)"))
        else:
            rows.append(Row("labels", INFRA, w or "cannot list labels"))

    # Security features -------------------------------------------------------
    if sec["dependabot_alerts"]:
        k, w = classify(runner.get(f"{base}/vulnerability-alerts"), admin)
        rows.append(Row("security.dependabot_alerts",
                        {"ok": PASS, "absent": FAIL}.get(k, INFRA),
                        {"ok": "enabled", "absent": "disabled"}.get(k, w)))
    if sec["dependabot_security_updates"]:
        r = runner.get(f"{base}/automated-security-fixes")
        k, w = classify(r, admin)
        if k == "ok":
            d = r.data or {}
            good = d.get("enabled") is True and d.get("paused") is not True
            rows.append(Row("security.dependabot_security_updates", PASS if good else FAIL,
                            f"enabled={d.get('enabled')} paused={d.get('paused')}"))
        else:
            rows.append(Row("security.dependabot_security_updates",
                            FAIL if k == "absent" else INFRA,
                            "disabled (Dependabot not enabled)" if k == "absent" else w))

    sa = m.get("security_and_analysis")
    cap = caps["secret_protection"]
    for key, cfg_key, rid in (("secret_scanning", "secret_scanning", "security.secret_scanning"),
                              ("secret_scanning_push_protection", "push_protection",
                               "security.push_protection")):
        if not sec[cfg_key]:
            continue
        if not cap.available:
            rows.append(Row(rid, SKIPPED, cap.reason))
        elif sa is None:
            rows.append(Row(rid, INFRA, "security_and_analysis not returned: the token needs the fine-grained "
                                        "permission 'Administration: read' (or the user repo admin or security manager)"))
        else:
            st = (sa.get(key) or {}).get("status")
            rows.append(Row(rid, PASS if st == "enabled" else FAIL, f"status={st}"))

    cap = caps["code_security"]
    mode = sec["code_scanning"]
    if mode != "off" and visibility != "public":
        rid = "security.code_security"
        if not cap.available:
            rows.append(Row(rid, SKIPPED, cap.reason))
        elif sa is None:
            rows.append(Row(rid, INFRA, "security_and_analysis not returned: the token needs the fine-grained "
                                        "permission 'Administration: read' (or the user repo admin or security manager)"))
        else:
            st = (sa.get("code_security") or {}).get("status")
            rows.append(Row(rid, PASS if st == "enabled" else FAIL, f"status={st}"))
    if mode != "off":
        rid = "security.code_scanning"
        if not cap.available:
            rows.append(Row(rid, SKIPPED, cap.reason))
        else:
            r = runner.get(f"{base}/code-scanning/default-setup")
            k, w = classify(r, admin)
            if k == "ok":
                d = r.data or {}
                state = d.get("state")
                if mode == "default":
                    missing = sorted(set(sec["code_scanning_languages"]) - set(d.get("languages") or []))
                    good = state == "configured" and not missing
                    detail = f"default setup state={state}"
                    if missing:
                        detail += f"; languages missing {missing}"
                    rows.append(Row(rid, PASS if good else FAIL, detail))
                else:
                    wf = runner.get(f"{base}/actions/workflows?per_page=100")
                    wk, ww = classify(wf, admin)
                    if wk != "ok":
                        rows.append(Row(rid, INFRA, f"workflows list: {ww}"))
                    else:
                        paths = [x.get("path", "") for x in (wf.data or {}).get("workflows", [])]
                        has = any("codeql" in p.lower() for p in paths)
                        good = state == "not-configured" and has
                        rows.append(Row(rid, PASS if good else FAIL,
                                        f"advanced setup: default setup state={state}, "
                                        f"CodeQL workflow {'found' if has else 'not found'}"))
            elif r.status == 403 and code_scanning_off(r):
                msg = (r.data or {}).get("message", "") if isinstance(r.data, dict) else ""
                rows.append(Row(rid, FAIL, f"code scanning is not enabled for this repo: {msg}"))
            else:
                rows.append(Row(rid, FAIL if k == "absent" else INFRA, w))

    if sec["private_vulnerability_reporting"]:
        cap = caps["private_vulnerability_reporting"]
        rid = "security.private_vulnerability_reporting"
        if not cap.available:
            rows.append(Row(rid, SKIPPED, cap.reason))
        else:
            r = runner.get(f"{base}/private-vulnerability-reporting")
            k, w = classify(r, admin)
            if k == "ok":
                en = (r.data or {}).get("enabled")
                rows.append(Row(rid, PASS if en is True else FAIL, f"enabled={en}"))
            else:
                rows.append(Row(rid, FAIL if k == "absent" else INFRA, w))

    # Rulesets ----------------------------------------------------------------
    cap = caps["rulesets"]
    branch_exp = P.branch_ruleset_payload(cfg, ctx)
    cs_wanted, cs_reason = P.code_scanning_rule_wanted(cfg, ctx)
    tag_exp = P.tag_ruleset_payload(cfg)
    if not cap.available:
        rows.append(Row("ruleset.branch", SKIPPED, cap.reason))
        rows.append(Row("ruleset.tag", SKIPPED, cap.reason))
    else:
        r = runner.get(f"{base}/rulesets?includes_parents=false&per_page=100")
        k, w = classify(r, admin)
        if k == "ok" and isinstance(r.data, list):
            rows += _check_ruleset("ruleset.branch", branch_exp, r.data, runner, base, admin)
            if not cs_wanted:
                rows.append(Row("ruleset.branch.code_scanning", SKIPPED, f"not required: {cs_reason}"))
            rows += _check_ruleset("ruleset.tag", tag_exp, r.data, runner, base, admin)
        else:
            reason = w or "unexpected response"
            rows += [Row("ruleset.branch", INFRA if k != "absent" else FAIL, f"rulesets list: {reason}"),
                     Row("ruleset.tag", INFRA if k != "absent" else FAIL, f"rulesets list: {reason}")]

    # Environments ------------------------------------------------------------
    cap = caps["environments"]
    rev_cap = caps["environment_reviewers"]
    if cfg["environments"]:
        if not cap.available:
            for name in cfg["environments"]:
                rows.append(Row(f"env.{name}", SKIPPED, cap.reason))
        else:
            r = runner.get(f"{base}/environments?per_page=100")
            k, w = classify(r, admin)
            if k != "ok":
                for name in cfg["environments"]:
                    rows.append(Row(f"env.{name}", INFRA, f"environments list: {w}"))
            else:
                envs = {e.get("name"): e for e in (r.data or {}).get("environments", [])}
                for name, env_cfg in cfg["environments"].items():
                    rows += _check_environment(name, env_cfg, envs.get(name), ctx, runner,
                                               base, admin, rev_cap)

    # Actions -----------------------------------------------------------------
    act = cfg["actions"]
    r = runner.get(f"{base}/actions/permissions")
    k, w = classify(r, admin)
    if k == "ok":
        d = r.data or {}
        good = d.get("enabled") is True and d.get("allowed_actions") == act["allowed_actions"]
        rows.append(Row("actions.allowed_actions", PASS if good else FAIL,
                        f"enabled={d.get('enabled')} allowed_actions={d.get('allowed_actions')}"))
        if act["sha_pinning_required"]:
            if "sha_pinning_required" not in d:
                rows.append(Row("actions.sha_pinning_required", INFRA,
                                "field not returned by the API"))
            else:
                v = d.get("sha_pinning_required")
                rows.append(Row("actions.sha_pinning_required", PASS if v is True else FAIL,
                                f"sha_pinning_required={v}"))
    else:
        rows.append(Row("actions.allowed_actions", FAIL if k == "absent" else INFRA, w))
        if act["sha_pinning_required"]:
            rows.append(Row("actions.sha_pinning_required", FAIL if k == "absent" else INFRA, w))

    if act["allowed_actions"] == "selected":
        r = runner.get(f"{base}/actions/permissions/selected-actions")
        k, w = classify(r, admin)
        if k == "ok":
            d = r.data or {}
            diffs = []
            if d.get("github_owned_allowed") != act["github_owned_allowed"]:
                diffs.append(f"github_owned_allowed={d.get('github_owned_allowed')}")
            if d.get("verified_allowed") != act["verified_allowed"]:
                diffs.append(f"verified_allowed={d.get('verified_allowed')}")
            have = set(d.get("patterns_allowed") or [])
            want = set(act["patterns_allowed"])
            if have != want:
                diffs.append(f"extra {sorted(have - want)} missing {sorted(want - have)}")
            rows.append(Row("actions.selected_actions", FAIL if diffs else PASS,
                            "; ".join(diffs) if diffs else f"{len(want)} allowlisted patterns"))
        elif r.status == 409:
            rows.append(Row("actions.selected_actions", FAIL,
                            "HTTP 409: allowed_actions is not 'selected', so no allowlist applies"))
        else:
            rows.append(Row("actions.selected_actions", FAIL if k == "absent" else INFRA, w))

    r = runner.get(f"{base}/actions/permissions/workflow")
    k, w = classify(r, admin)
    if k == "ok":
        d = r.data or {}
        v = d.get("default_workflow_permissions")
        rows.append(Row("actions.default_token_permissions",
                        PASS if v == act["default_workflow_permissions"] else FAIL,
                        f"default_workflow_permissions={v}"))
        v = d.get("can_approve_pull_request_reviews")
        rows.append(Row("actions.can_approve_pull_requests",
                        PASS if v == act["can_approve_pull_request_reviews"] else FAIL,
                        f"can_approve_pull_request_reviews={v}"))
    else:
        rows += _infra_rows(["actions.default_token_permissions",
                             "actions.can_approve_pull_requests"], w) if k != "absent" else [
            Row("actions.default_token_permissions", FAIL, w),
            Row("actions.can_approve_pull_requests", FAIL, w)]

    path, want = P.fork_pr_endpoint_and_payload(cfg, ctx)
    r = runner.get(f"{base}/{path}")
    k, w = classify(r, admin)
    rid = "actions.fork_pr_workflows"
    if k == "ok":
        d = r.data or {}
        if ctx.visibility == "public":
            v = d.get("approval_policy")
            rows.append(Row(rid, PASS if v == want["approval_policy"] else FAIL, f"approval_policy={v}"))
        else:
            run = d.get("run_workflows_from_fork_pull_requests")
            diffs = []
            if run != want["run_workflows_from_fork_pull_requests"]:
                diffs.append(f"run_workflows_from_fork_pull_requests={run}")
            if run:
                for key in ("send_write_tokens_to_workflows", "send_secrets_and_variables"):
                    if d.get(key):
                        diffs.append(f"{key}=True")
                if not d.get("require_approval_for_fork_pr_workflows"):
                    diffs.append("require_approval_for_fork_pr_workflows=False")
            rows.append(Row(rid, FAIL if diffs else PASS,
                            "; ".join(diffs) if diffs else f"run_workflows_from_fork_pull_requests={run}"))
    else:
        rows.append(Row(rid, FAIL if k == "absent" else INFRA, w))

    # Two-factor authentication -------------------------------------------------
    if cfg["access"]["require_two_factor"]:
        rows.append(two_factor_row(runner, owner, ctx))
    else:
        rows.append(Row("access.two_factor_required", SKIPPED, "off in baseline.toml ([access] require_two_factor = false)"))

    # OIDC subject template ---------------------------------------------------
    if cfg["oidc"]["expect_default_subject_template"]:
        r = runner.get(f"{base}/actions/oidc/customization/sub")
        k, w = classify(r, admin)
        if k == "ok":
            ud = (r.data or {}).get("use_default")
            prefix, _ = P.oidc_subject_prefix(owner, repo, r.data, m)
            rows.append(Row("oidc.subject_template", PASS if ud is True else FAIL,
                            f"default template: subjects are {prefix}:environment:<env>"
                            if ud is True else
                            f"custom template {r.data}: printed federated-credential subjects are wrong"))
        else:
            rows.append(Row("oidc.subject_template", INFRA, w))

    return rows, ctx


TWO_FACTOR_PERMISSION = ("an organisation owner's token, or the fine-grained organisation permission "
                         "'Administration: read'")  # VERIFY against GitHub's per-endpoint permission table
PERSONAL_TWO_FACTOR = ("personal account: GitHub has no setting that makes collaborators on a personal account's repo use "
                       "two-factor authentication, and no token can read another user's two-factor status. Move the repo "
                       "to an organisation that requires two-factor authentication, or confirm each collaborator by hand "
                       "(GH-ACCESS lists them)")


def two_factor_row(runner, owner: str, ctx: Context) -> Row:
    """access.two_factor_required: the owning organisation requires two-factor authentication.
    PASS only when GitHub returns two_factor_requirement_enabled=true. The field is shown to
    organisation owners only, so a missing field is INFRA (cannot read), never PASS."""
    rid = "access.two_factor_required"
    if not ctx.owner_is_org:
        return Row(rid, NOT_CONFIGURED, PERSONAL_TWO_FACTOR)
    r = runner.get(f"orgs/{owner}")
    if not r.ok or not isinstance(r.data, dict):
        msg = (r.data or {}).get("message", "") if isinstance(r.data, dict) else (r.error or "")
        return Row(rid, INFRA, f"HTTP {r.status}: cannot read organisation {owner}; needs {TWO_FACTOR_PERMISSION}. {msg}".strip())
    v = r.data.get("two_factor_requirement_enabled")
    if v is None:
        return Row(rid, INFRA, f"two_factor_requirement_enabled not returned: the token needs {TWO_FACTOR_PERMISSION}")
    if v is True:
        return Row(rid, PASS, "organisation requires two-factor authentication")
    return Row(rid, FAIL, "organisation does not require two-factor authentication: turn on Organization settings > "
                          "Authentication security > Require two-factor authentication (members without it are removed; "
                          "warn them first)")


def _check_environment(name, env_cfg, env, ctx, runner, base, admin, rev_cap) -> list[Row]:
    p = f"env.{name}"
    has_reviewers = bool(env_cfg["required_reviewers"] or env_cfg["reviewer_teams"])
    if env is None:
        return [Row(f"{p}.exists", FAIL, f"environment '{name}' not found; "
                                        "its protection settings are not checked")]
    rows = [Row(f"{p}.exists", PASS, "present")]

    dbp = env.get("deployment_branch_policy")
    if env_cfg["deploy_from"] == "any":
        rows.append(Row(f"{p}.deployment_branches", PASS if dbp is None else FAIL,
                        "all branches" if dbp is None else f"policy={dbp} (want all branches)"))
    elif not dbp or not dbp.get("custom_branch_policies") or dbp.get("protected_branches"):
        rows.append(Row(f"{p}.deployment_branches", FAIL,
                        f"policy={dbp} (want custom branch and tag policies)"))
    else:
        r = runner.get(f"{base}/environments/{name}/deployment-branch-policies?per_page=100")
        k, w = classify(r, admin)
        if k != "ok":
            rows.append(Row(f"{p}.deployment_branches", INFRA, w))
        else:
            have = {(x.get("name"), x.get("type", "branch")) for x in (r.data or {}).get("branch_policies", [])}
            want = {(x["name"], x["type"]) for x in P.deployment_branch_policies(env_cfg, ctx.default_branch)}
            ok = have == want
            detail = ", ".join(f"{t}:{n}" for n, t in sorted(have)) or "none"
            if not ok:
                detail += f" (want {', '.join(f'{t}:{n}' for n, t in sorted(want))})"
            rows.append(Row(f"{p}.deployment_branches", PASS if ok else FAIL, detail))

    if has_reviewers:
        if not rev_cap.available:
            for s in ("reviewers", "prevent_self_review", "wait_timer"):
                rows.append(Row(f"{p}.{s}", SKIPPED, rev_cap.reason))
        else:
            rules = env.get("protection_rules") or []
            rr = next((x for x in rules if x.get("type") == "required_reviewers"), None)
            wt = next((x for x in rules if x.get("type") == "wait_timer"), None)
            have = set()
            for rv in (rr or {}).get("reviewers", []):
                who = rv.get("reviewer") or {}
                have.add(("User", who.get("login")) if rv.get("type") == "User" else ("Team", who.get("slug")))
            want = {("User", u) for u in env_cfg["required_reviewers"]} | \
                   {("Team", t) for t in env_cfg["reviewer_teams"]}
            rows.append(Row(f"{p}.reviewers", PASS if have == want else FAIL,
                            f"{sorted(n for _, n in have)}" + ("" if have == want
                                                               else f" (want {sorted(n for _, n in want)})")))
            psr = (rr or {}).get("prevent_self_review")
            rows.append(Row(f"{p}.prevent_self_review",
                            PASS if bool(psr) == env_cfg["prevent_self_review"] else FAIL,
                            f"prevent_self_review={psr}"))
            wv = (wt or {}).get("wait_timer", 0)
            rows.append(Row(f"{p}.wait_timer", PASS if wv == env_cfg["wait_timer"] else FAIL,
                            f"wait_timer={wv}"))
    return rows


# ---------------------------------------------------------------- summary and result file

def summarise(rows: list[Row]) -> dict:
    counted = [r for r in rows if r.status not in UNCOUNTED]
    passed = sum(1 for r in counted if r.status == PASS)
    fails = sum(1 for r in counted if r.status == FAIL)
    infra = sum(1 for r in counted if r.status == INFRA)
    total = len(counted)
    not_configured = sum(1 for r in rows if r.status == NOT_CONFIGURED)
    skipped = len(rows) - total - not_configured
    if fails:
        status, code, reason = FAIL, EXIT_FAIL, f"drift fail={fails} infra={infra}"
    elif infra:
        status, code, reason = INFRA, EXIT_INFRA, f"unreadable infra={infra}"
    elif total == 0:
        status, code, reason = INFRA, EXIT_INFRA, "no_checks"
    elif passed != total:
        status, code, reason = INFRA, EXIT_INFRA, "passed_not_equal_total"
    else:
        status, code, reason = PASS, EXIT_PASS, "all_settings_match"
    if skipped and status == PASS:
        reason += f" skipped={skipped}"
    if not_configured and status == PASS:
        reason += f" not_configured={not_configured}"
    return {"status": status, "exit": code, "reason": reason, "passed": passed,
            "total": total, "fails": fails, "infra": infra, "skipped": skipped,
            "not_configured": not_configured}


def run_id() -> str:
    rid, attempt = os.environ.get("GITHUB_RUN_ID"), os.environ.get("GITHUB_RUN_ATTEMPT", "1")
    if rid:
        return f"{rid}-{attempt}"
    return "local-" + _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def result_detail(rows: list[Row]) -> str:
    """One line for the result file's DETAIL (the run summary, Azure and the dashboard show it): every
    NOT_CONFIGURED row with its reason, then the ids of FAIL and INFRA rows. At most 400 characters."""
    parts = [f"{r.id} NOT_CONFIGURED: {r.detail.split(':', 1)[0]}: {r.detail.split(':', 1)[-1].split('.')[0].strip()}"
             for r in rows if r.status == NOT_CONFIGURED]
    for st in (FAIL, INFRA):
        ids = [r.id for r in rows if r.status == st]
        if ids:
            parts.append(f"{st}: {', '.join(ids)}")
    return " ".join("; ".join(parts).split())[:400]


def write_result(path: Path, check_id: str, status: str, reason: str,
                 passed: int = 0, total: int = 0, new_findings: int = 0, detail: str = "") -> None:
    """Write the harness key-value result file. Refuses PASS unless PASSED == TOTAL > 0."""
    if status == PASS and (passed != total or total == 0):
        status, reason = INFRA, "pass_refused_passed_not_equal_total"
    path.parent.mkdir(parents=True, exist_ok=True)
    body = "\n".join([
        f"CHECK_ID={check_id}",
        f"STATUS={status}",
        f"REASON={reason.replace(' ', '_')}",
        f"PASSED={passed}",
        f"TOTAL={total}",
        f"NEW_FINDINGS={new_findings}",
        "BACKLOG_FINDINGS=0",
        f"RUN_ID={run_id()}",
        f"COMMIT={os.environ.get('GITHUB_SHA', 'none')}",
    ] + ([f"DETAIL={' '.join(detail.split())[:400]}"] if detail.strip() else [])) + "\n"
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(body)
    tmp.replace(path)


def render_report(rows: list[Row], summary: dict, repo: str, ctx: Context | None, admin_note: str) -> str:
    lines = [f"Drift report for `{repo}`", ""]
    if ctx:
        lines.append(f"Repo: visibility={ctx.visibility}, default branch={ctx.default_branch}, "
                     f"owner is {'an organisation' if ctx.owner_is_org else 'a user account'}. {admin_note}")
        lines.append("")
    lines += ["| Setting | Result | Detail |", "|---|---|---|"]
    for r in rows:
        lines.append(f"| `{r.id}` | {r.status} | {r.detail.replace('|', '/')} |")
    lines += ["", f"STATUS={summary['status']} PASSED={summary['passed']} TOTAL={summary['total']} "
                  f"FAIL={summary['fails']} INFRA={summary['infra']} SKIPPED={summary['skipped']} "
                  f"NOT_CONFIGURED={summary.get('not_configured', 0)} "
                  f"exit={summary['exit']}"]
    return "\n".join(lines)
