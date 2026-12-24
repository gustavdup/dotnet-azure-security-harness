"""Turn config plus context into an ordered list of API steps.

Pure: the same input gives the same steps. Dry-run prints them, --apply
executes them, the unit tests assert on them.
"""

from __future__ import annotations

import json
import shlex
from dataclasses import dataclass, field

from . import config as C
from . import payloads as P
from . import selfimprove as SI
from .payloads import Context


@dataclass
class Step:
    kind: str                 # write | skip | note
    why: str
    method: str = ""
    path: str = ""
    body: dict | None = None
    needs: str = "repo admin"
    note: str = ""
    # Rulesets only: the diff against the live ruleset (when it was read), the changes that make
    # it weaker, and live rules of a type this tool does not manage (the PUT would drop them).
    diff: list[str] = field(default_factory=list)
    weaker: list[str] = field(default_factory=list)
    unknown: list[str] = field(default_factory=list)

    def gh_command(self) -> str:
        if self.kind != "write":
            return ""
        cmd = f"gh api --method {self.method} {shlex.quote(self.path)}"
        if self.body is None:
            return cmd
        return cmd + " --input - <<'JSON'\n" + json.dumps(self.body, indent=2) + "\nJSON"


@dataclass
class Existing:
    """Read-only lookups made before --apply, so writes are idempotent."""

    rulesets: dict[str, int] = field(default_factory=dict)            # name -> id
    branch_policies: dict[str, set] = field(default_factory=dict)     # env -> {(name, type)}
    reviewer_ids: dict[str, int] = field(default_factory=dict)        # login -> id
    team_ids: dict[str, int] = field(default_factory=dict)            # slug -> id
    variables: dict[str, str | None] = field(default_factory=dict)    # name -> value (None = not set)
    labels: set[str] | None = None                                     # names, lower case (None = not read)
    ruleset_detail: dict[str, dict] = field(default_factory=dict)      # name -> live ruleset (GET by id)


# Rule types this tool writes (payloads.branch_ruleset_rules and tag_ruleset_rules). A live rule of
# any other type was added by hand or by another tool: the PUT would drop it, so apply refuses
# unless --drop-unknown-rules.
MANAGED_RULE_TYPES = {"pull_request", "required_status_checks", "non_fast_forward", "deletion",
                      "required_linear_history", "required_signatures", "code_scanning", "update", "creation"}
# Boolean parameters where true is the stronger value.
STRONGER_TRUE = {"dismiss_stale_reviews_on_push", "require_code_owner_review", "require_last_push_approval",
                 "required_review_thread_resolution", "strict_required_status_checks_policy"}
STRONGER_FALSE = {"do_not_enforce_on_create"}


def _actor(a: dict) -> tuple:
    return (a.get("actor_type"), a.get("actor_id"), a.get("bypass_mode", "always"))


def _norm_conditions(c: dict | None) -> dict:
    c = c or {}
    out = {k: v for k, v in c.items() if k != "ref_name"}
    rn = c.get("ref_name") or {}
    out["ref_name"] = {"include": sorted(rn.get("include") or []), "exclude": sorted(rn.get("exclude") or [])}
    return out


def ruleset_diff(desired: dict, live: dict | None) -> tuple[list[str], list[str], list[str], dict]:
    """(diff lines, weaker lines, unknown rule types, body to send) for desired vs the live ruleset.

    The body keeps live parameters this tool does not manage inside the rules it does manage (for
    example require_extra_approval_for_unattributed_changes), so a PUT never resets them silently.
    Unknown rule types are reported, not kept: apply refuses until the owner passes
    --drop-unknown-rules."""
    if live is None:
        return [f"creates ruleset '{desired['name']}'"], [], [], desired
    diff: list[str] = []
    weaker: list[str] = []
    body = {**desired, "rules": []}
    if "target" in live and live.get("target") != desired["target"]:
        # 3.3.1 (R2-331-1): a target change moves the ruleset off the refs it protected.
        diff.append(f"target {live.get('target')} -> {desired['target']}")
        weaker.append(f"target {live.get('target')} -> {desired['target']}: no longer applies to "
                      f"{live.get('target') or 'its current'} refs")
    if live.get("enforcement") != desired["enforcement"]:
        diff.append(f"enforcement {live.get('enforcement')} -> {desired['enforcement']}")
    lc, dc = _norm_conditions(live.get("conditions")), _norm_conditions(desired["conditions"])
    if lc != dc:
        diff.append(f"conditions {lc} -> {dc}")
        # Narrower is weaker (R2-M1): an include dropped or an exclude added.
        lost_inc = sorted(set(lc["ref_name"]["include"]) - set(dc["ref_name"]["include"]))
        new_exc = sorted(set(dc["ref_name"]["exclude"]) - set(lc["ref_name"]["exclude"]))
        if lost_inc:
            weaker.append(f"conditions: no longer applies to {lost_inc}")
        if new_exc:
            weaker.append(f"conditions: adds exclude {new_exc}")
    have_b = {_actor(a) for a in live.get("bypass_actors") or []}
    want_b = {_actor(a) for a in desired["bypass_actors"]}
    for a in sorted(want_b - have_b, key=str):
        diff.append(f"adds bypass actor {a}")
        weaker.append(f"adds bypass actor {a}")
    for a in sorted(have_b - want_b, key=str):
        diff.append(f"removes bypass actor {a}")
    live_rules = {r.get("type"): r for r in live.get("rules") or []}
    want_types = [r["type"] for r in desired["rules"]]
    unknown = sorted(t for t in live_rules if t not in want_types and t not in MANAGED_RULE_TYPES)
    for t in sorted(t for t in live_rules if t not in want_types):
        diff.append(f"removes rule {t}" + ("" if t in MANAGED_RULE_TYPES else " (not managed by this tool)"))
        if t in MANAGED_RULE_TYPES:
            weaker.append(f"removes rule {t}")
    for rule in desired["rules"]:
        t = rule["type"]
        have = live_rules.get(t)
        if have is None:
            diff.append(f"adds rule {t}")
            body["rules"].append(rule)
            continue
        want_p = rule.get("parameters")
        have_p = have.get("parameters") or {}
        if want_p is None:
            body["rules"].append(rule)
            continue
        merged = dict(want_p)
        for k, v in have_p.items():
            if k not in want_p:
                merged[k] = v   # kept: not managed here
        body["rules"].append({"type": t, "parameters": merged})
        for k, w in want_p.items():
            if k not in have_p:
                diff.append(f"{t}.{k} set to {w}")
                continue
            h = have_p[k]
            if k == "required_status_checks":
                hs = {(c.get("context"), c.get("integration_id")) for c in h}
                ws = {(c.get("context"), c.get("integration_id")) for c in w}
                if hs != ws:
                    diff.append(f"{t}.required_status_checks {sorted(hs, key=str)} -> {sorted(ws, key=str)}")
                    lost = hs - ws
                    if lost:
                        weaker.append(f"{t}: drops required check(s) {sorted(lost, key=str)}")
                continue
            if k == "allowed_merge_methods":
                if set(h) != set(w):
                    diff.append(f"{t}.allowed_merge_methods {sorted(h)} -> {sorted(w)}")
                    if set(w) - set(h):
                        weaker.append(f"{t}: allows merge methods {sorted(set(w) - set(h))}")
                continue
            if h == w:
                continue
            diff.append(f"{t}.{k} {h} -> {w}")
            if k == "required_approving_review_count" and isinstance(h, int) and w < h:
                weaker.append(f"{t}.{k} {h} -> {w}")
            elif k in STRONGER_TRUE and h is True and w is not True:
                weaker.append(f"{t}.{k} true -> false")
            elif k in STRONGER_FALSE and h is False and w is True:
                weaker.append(f"{t}.{k} false -> true")
            elif k == "code_scanning_tools":
                weaker.append(f"{t}.code_scanning_tools changed (check thresholds)")
    return diff, weaker, unknown, body


def _ruleset_step(why: str, body: dict, ctx: Context, existing: Existing | None) -> Step:
    base = ctx.base
    name = body["name"]
    if existing is None:
        return Step("write", why, "POST", f"{base}/rulesets", body,
                    note=f"Idempotent: --apply first lists rulesets and uses "
                         f"PUT {base}/rulesets/<id> if one named '{name}' exists. "
                         f"Run with --resolve to see the diff against the live ruleset.")
    if name in existing.rulesets:
        rid = existing.rulesets[name]
        diff, weaker, unknown, sent = ruleset_diff(body, existing.ruleset_detail.get(name))
        return Step("write", why, "PUT", f"{base}/rulesets/{rid}", sent,
                    note=f"Ruleset '{name}' exists (id {rid}): replaced in place." +
                         ("" if diff else " No change."),
                    diff=diff, weaker=weaker, unknown=unknown)
    return Step("write", why, "POST", f"{base}/rulesets", body,
                note=f"No ruleset named '{name}': created.", diff=[f"creates ruleset '{name}'"])


def build_plan(cfg: dict, ctx: Context, existing: Existing | None = None) -> list[Step]:
    caps = P.capabilities(ctx)
    sec = cfg["security"]
    base = ctx.base
    steps: list[Step] = []

    # 0. Repo merge settings -------------------------------------------------
    am = cfg["repo"]["allow_auto_merge"]
    dbm = cfg["repo"]["delete_branch_on_merge"]
    steps.append(Step("write", f"Allow auto-merge {'on' if am else 'off'} (harness/config/updates.yml auto_merge); "
                               f"delete head branches on merge {'on' if dbm else 'off'}",
                      "PATCH", base, {"allow_auto_merge": am, "delete_branch_on_merge": dbm},
                      note="Auto-merge on only when an update job in updates.yml has auto_merge other than off."))

    # 0b. Harness tier variables (read by pr-gate and repo-nightly) ----------
    for name, value in P.harness_variables(cfg, ctx).items():
        why = f"Repo variable {name}={value} (tier={cfg['tier']}, visibility={ctx.visibility})"
        body = {"name": name, "value": value}
        if existing is not None and name in existing.variables:
            have = existing.variables[name]
            if have == value:
                steps.append(Step("note", why, note="Already set."))
            elif have is None:
                steps.append(Step("write", why, "POST", f"{base}/actions/variables", body, note="Not set: created."))
            else:
                steps.append(Step("write", why, "PATCH", f"{base}/actions/variables/{name}", body,
                                  note=f"Was {have!r}: updated."))
        else:
            steps.append(Step("write", why, "PATCH", f"{base}/actions/variables/{name}", body,
                              note="Idempotent: --apply reads the variable first and uses POST "
                                   f"{base}/actions/variables if it is not set."))

    # 0c. Self-improvement variables (4.0.0, B1) ---------------------------------
    # The master switch is never written here: `setup.sh self-improve on|off` owns it, so an apply can
    # neither switch self-improvement on nor undo a person's choice. Off is the default.
    steps.append(Step("note", f"Repo variable {SI.VAR_SWITCH} (self-improvement master switch)",
                      note="Not managed by repo-baseline: `setup.sh self-improve on|off` sets it; unset or anything "
                           "but \"on\" is off. Its secrets go in environment "
                           f"'{SI.ENVIRONMENT}' only, never at repo level (verify: secrets.self_improve)."))
    for name, value in SI.managed_values(cfg).items():
        why = f"Repo variable {name}={value} (self-improvement, [harness_variables] self_improve)"
        body = {"name": name, "value": value}
        have = existing.variables.get(name, "?") if existing is not None else "?"
        if have == value:
            steps.append(Step("note", why, note="Already set."))
        elif have is None:
            steps.append(Step("write", why, "POST", f"{base}/actions/variables", body, note="Not set: created."))
        elif have != "?":
            steps.append(Step("write", why, "PATCH", f"{base}/actions/variables/{name}", body,
                              note=f"Was {have!r}: updated."))
        else:
            steps.append(Step("write", why, "PATCH", f"{base}/actions/variables/{name}", body,
                              note="Idempotent: --apply reads the variable first and uses POST "
                                   f"{base}/actions/variables if it is not set."))

    # 1. Security features ---------------------------------------------------
    if sec["dependabot_alerts"]:
        steps.append(Step("write", "Dependabot alerts on", "PUT", f"{base}/vulnerability-alerts"))
    if sec["dependabot_security_updates"]:
        steps.append(Step("write", "Dependabot security updates on", "PUT",
                          f"{base}/automated-security-fixes",
                          note="Needs Dependabot alerts on first (step order matters)."))

    sa = P.security_and_analysis_payload(cfg, ctx)
    cap = caps["secret_protection"]
    if sa:
        parts = []
        if "secret_scanning" in sa["security_and_analysis"] or \
                "secret_scanning_push_protection" in sa["security_and_analysis"]:
            parts.append("Secret Protection: secret scanning and push protection on")
        if "code_security" in sa["security_and_analysis"]:
            parts.append("Code Security on")
        steps.append(Step("write", "; ".join(parts), "PATCH", base, sa,
                          needs=cap.needs if cap.available else caps["code_security"].needs))
    if not cap.available and (sec["secret_scanning"] or sec["push_protection"]):
        steps.append(Step("skip", "Secret scanning and push protection", note=cap.reason))

    cap = caps["code_security"]
    if sec["code_scanning"] == "off":
        steps.append(Step("note", "Code scanning", note="security.code_scanning = off: not managed."))
    elif not cap.available:
        steps.append(Step("skip", f"Code scanning ({sec['code_scanning']} setup)", note=cap.reason))
    elif sec["code_scanning"] == "default":
        steps.append(Step("write", "CodeQL default setup (Code Security)", "PATCH",
                          f"{base}/code-scanning/default-setup",
                          P.code_scanning_default_setup_payload(cfg), needs=cap.needs,
                          note="Returns 202 and runs asynchronously. C# uses build-mode none."))
    else:
        steps.append(Step("write", "CodeQL default setup off (advanced setup is used)", "PATCH",
                          f"{base}/code-scanning/default-setup", {"state": "not-configured"},
                          needs=cap.needs,
                          note="Advanced setup: commit .github/workflows/codeql.yml yourself. "
                               "This tool does not write workflows."))

    cap = caps["private_vulnerability_reporting"]
    if sec["private_vulnerability_reporting"]:
        if cap.available:
            steps.append(Step("write", "Private vulnerability reporting on", "PUT",
                              f"{base}/private-vulnerability-reporting"))
        else:
            steps.append(Step("skip", "Private vulnerability reporting", note=cap.reason))

    # 2 and 3. Rulesets --------------------------------------------------------
    cap = caps["rulesets"]
    if cap.available:
        # 4.0.0-beta.5 (B5E): two default-branch rulesets. R-review first, so when the old single ruleset is split
        # the code-owner review exists before R-verdicts drops its approvals (never open in between).
        review = P.review_ruleset_payload(cfg, ctx)
        review_step = _ruleset_step("Default-branch review ruleset (R-review: code-owner review)", review, ctx, existing)
        owner = C.review_bypass_owner(cfg)
        if owner:
            review_step.note = (review_step.note + " " if review_step.note else "") + (
                f"WARNING: one code owner ({owner}). GitHub does not let an owner approve their own pull request, so "
                f"{owner} may bypass THIS ruleset only (Q18), and only by merging a pull request (bypass_mode "
                "pull_request); a bypass covers a whole ruleset, which is why the review rule has its own. The "
                "required checks (R-verdicts) have no bypass. verify lists every use (ruleset.review.bypass_uses). "
                "At hand-over: add a second owner (repo-baseline code-owners) and this bypass goes.")
        steps.append(review_step)
        verdicts = _ruleset_step("Default-branch ruleset (R-verdicts: required checks, no bypass)",
                                 P.branch_ruleset_payload(cfg, ctx), ctx, existing)
        # The approvals, code-owner review and last-push approval move to R-review (the step above): not weaker when
        # R-review asks at least as much as the live R-verdicts did. Otherwise weaker, said against R-review.
        live_v = (existing.ruleset_detail.get(cfg["branch_ruleset"]["name"]) if existing else None) or {}
        live_pr = {r.get("type"): (r.get("parameters") or {}) for r in live_v.get("rules") or []}.get("pull_request") or {}
        want = review["rules"][0]["parameters"]
        kept = []
        for w in verdicts.weaker:
            key = next((k for k in P.REVIEW_PARAMS if w.startswith(f"pull_request.{k} ")), None)
            if key is None:
                kept.append(w)
                continue
            have = live_pr.get(key)
            if key == "required_approving_review_count":
                if isinstance(have, int) and want[key] < have:
                    kept.append(f"pull_request.{key} {have} -> {want[key]} (now in R-review)")
            elif have is True and want[key] is not True:
                kept.append(f"pull_request.{key} true -> false (now in R-review)")
        # A bypass on R-review that the live R-review lacks covers the moved rules: the move loosens them (review
        # MF-1), so the moved rules stay WEAKER and apply needs --allow-weaker.
        live_r = (existing.ruleset_detail.get(review["name"]) if existing else None) or {}
        def _actors(rs):
            return {(a.get("actor_type"), str(a.get("actor_id")), a.get("bypass_mode", "always"))
                    for a in rs.get("bypass_actors") or []}
        new_bypass = _actors(review) - _actors(live_r)
        if new_bypass:
            for key in P.REVIEW_PARAMS:
                have = live_pr.get(key)
                if (key == "required_approving_review_count" and isinstance(have, int) and have > 0) or have is True:
                    line = f"pull_request.{key} moves to R-review, which the single owner may bypass"
                    if not any(x.startswith(f"pull_request.{key} ") for x in kept):
                        kept.append(line)
        verdicts.weaker = kept
        steps.append(verdicts)
        pending = P.pending_integrity_checks(cfg, ctx)
        if pending:
            read = ctx.integrity_ready is not None
            steps.append(Step("note", "Integrity required checks not added yet (MF1)", note="; ".join(
                f"\"{c}\": add after the caller is on the default branch ({wf} "
                + ("not there, without that job, or the add-on not installed" if read else "not read: run plan --resolve") + ")"
                for c, wf in pending)))
        if C.is_harness_repo(cfg) and P.PIN_CHECK_LOCK_NOTE:
            steps.append(Step("note", f"\"{C.LOCK_CHECK}\" needs pull_request_target allowed", note=P.PIN_CHECK_LOCK_NOTE))
        # Creation first: when the old single tag ruleset (creation and an admin bypass) is split, the
        # creation ruleset exists before the protection ruleset loses its creation rule and bypass,
        # so tag creation is never open in between.
        creation = P.tag_creation_ruleset_payload(cfg)
        if creation is not None:
            steps.append(_ruleset_step("Release-tag creation ruleset", creation, ctx, existing))
        tag_step = _ruleset_step("Release-tag ruleset (no bypass)", P.tag_ruleset_payload(cfg), ctx, existing)
        if creation is not None:
            # The creation rule moves to the creation ruleset (step above): not weaker.
            tag_step.weaker = [w for w in tag_step.weaker if w != "removes rule creation"]
        steps.append(tag_step)
    else:
        steps.append(Step("skip", "Branch and tag rulesets", note=cap.reason))

    # 4. Environments ---------------------------------------------------------
    cap = caps["environments"]
    rev_cap = caps["environment_reviewers"]
    # harness-self-improve is planned even when baseline.toml does not list it (C.plan_environments).
    for env_name, env_cfg in C.plan_environments(cfg).items():
        if not cap.available:
            steps.append(Step("skip", f"Environment '{env_name}'", note=cap.reason))
            continue
        body = P.environment_payload(env_cfg, ctx,
                                     existing.reviewer_ids if existing else None,
                                     existing.team_ids if existing else None)
        note = ""
        has_reviewers = env_cfg["required_reviewers"] or env_cfg["reviewer_teams"]
        if has_reviewers and existing is None and rev_cap.available:
            note = ("--apply first resolves reviewer ids with GET users/<login> "
                    "and GET orgs/<org>/teams/<slug>.")
        steps.append(Step("write", f"Environment '{env_name}'", "PUT",
                          f"{base}/environments/{env_name}", body, note=note))
        if has_reviewers and not rev_cap.available:
            steps.append(Step("skip", f"Environment '{env_name}': required reviewers, "
                                      "prevent self-review, wait timer", note=rev_cap.reason))
        wanted = P.deployment_branch_policies(env_cfg, ctx.default_branch)
        have = existing.branch_policies.get(env_name, set()) if existing else set()
        for pol in wanted:
            if (pol["name"], pol["type"]) in have:
                steps.append(Step("note", f"Environment '{env_name}' deploys from {pol['type']} "
                                          f"'{pol['name']}'", note="Already present."))
                continue
            steps.append(Step("write", f"Environment '{env_name}' deploys from {pol['type']} '{pol['name']}'",
                              "POST", f"{base}/environments/{env_name}/deployment-branch-policies",
                              pol,
                              note="" if existing else "Idempotent: --apply lists existing "
                                                        "policies first and skips ones present."))
        if existing:
            extra = have - {(p["name"], p["type"]) for p in wanted}
            for name, typ in sorted(extra):
                steps.append(Step("note", f"Environment '{env_name}' has extra {typ} policy '{name}'",
                                  note="Not removed automatically. Delete it by hand if unintended; "
                                       "verify reports it as FAIL."))

    # 4b. Labels (configured plus every label .github/dependabot.yml uses) -------
    if not cfg["labels"]["dependabot_found"]:
        steps.append(Step("note", f"{cfg['labels']['dependabot_file']} not found from here",
                          note="Only the labels in baseline.toml are planned. Run from the repo checkout."))
    for lab in cfg["labels"]["required"]:
        if existing is not None and existing.labels is not None and lab["name"].lower() in existing.labels:
            steps.append(Step("skip", f"Label '{lab['name']}' exists", note="Already on the repo; not changed."))
            continue
        steps.append(Step("write", f"Label '{lab['name']}' ({lab['description'] or 'no description'})", "POST",
                          f"{base}/labels", dict(lab), needs="write access",
                          note="" if existing is not None else
                          "Idempotent: --apply lists the labels first and creates only missing ones."))

    # 5. Actions ---------------------------------------------------------------
    org_note = "repo admin; an org Actions policy can lock this (org admin), and the PUT then fails with 409"
    steps.append(Step("write", "Actions: allowed actions policy", "PUT",
                      f"{base}/actions/permissions", P.actions_permissions_payload(cfg), needs=org_note))
    sel = P.selected_actions_payload(cfg)
    if sel is not None:
        pat_cap = caps["actions_patterns"]
        steps.append(Step("write", "Actions: GitHub-owned, verified and allowlist", "PUT",
                          f"{base}/actions/permissions/selected-actions", sel, needs=pat_cap.needs,
                          note=pat_cap.reason))
    steps.append(Step("write", "Actions: GITHUB_TOKEN read-only, cannot approve pull requests", "PUT",
                      f"{base}/actions/permissions/workflow", P.workflow_permissions_payload(cfg),
                      needs=org_note))
    path, body = P.fork_pr_endpoint_and_payload(cfg, ctx)
    steps.append(Step("write", "Actions: fork pull request workflows", "PUT", f"{base}/{path}", body,
                      needs="repo admin; for an org-owned private repo the org must allow fork "
                            "workflows before a repo can loosen it (org admin) # VERIFY. "
                            "Confirmed readable on a user-owned private repo."))
    return steps


def render_plan(steps: list[Step], ctx: Context, cfg: dict) -> str:
    """Human-readable dry-run text. Plain Markdown-friendly output."""
    lines: list[str] = []
    n = 0
    for s in steps:
        if s.kind == "write":
            n += 1
            lines.append(f"### [{n:02d}] {s.why}")
            lines.append(f"needs: {s.needs}")
            if s.note:
                lines.append(f"note: {s.note}")
            for d in s.diff:
                lines.append(f"diff: {d}")
            for w in s.weaker:
                lines.append(f"WEAKER: {w} (apply refuses without --allow-weaker)")
            for u in s.unknown:
                lines.append(f"UNKNOWN RULE: live rule '{u}' is not managed by this tool and the PUT would drop it "
                             "(apply refuses without --drop-unknown-rules)")
            lines.append("```")
            lines.append(s.gh_command())
            lines.append("```")
        elif s.kind == "skip":
            lines.append(f"### [SKIP] {s.why}")
            lines.append(f"why: {s.note}")
        else:
            lines.append(f"### [NOTE] {s.why}")
            if s.note:
                lines.append(s.note)
        lines.append("")
    return "\n".join(lines)


def render_oidc(cfg: dict, ctx: Context, prefix: str | None = None, note: str = "") -> str:
    lines = [
        "Federated credentials to create in Entra ID, one per environment, on the user-assigned",
        "managed identity GitHub Actions logs in as (harness/azure/setup.sh stage E1 creates the",
        "identity id-harness-github and these credentials with the same names):",
        f"Subject prefix: {prefix or P.classic_subject_prefix(ctx.owner, ctx.repo)}"
        + (f" ({note})" if note else " (classic form, not read from GitHub)"),
        "",
    ]
    for fc in P.oidc_subjects(cfg, ctx, prefix):
        lines += [
            f"- environment `{fc.environment}`",
            f"  - name:     {fc.name}",
            f"  - issuer:   {fc.issuer}",
            f"  - subject:  {fc.subject}",
            f"  - audience: {', '.join(fc.audiences)}",
            "  - Azure CLI (<rg> and <identity> as in harness/azure/setup.env: RESOURCE_GROUP, IDENTITY_NAME):",
            "    ```",
            f"    az identity federated-credential create --resource-group <rg> --identity-name <identity> \\",
            f"      --name {fc.name} --issuer {fc.issuer} \\",
            f"      --subject '{fc.subject}' --audiences {', '.join(fc.audiences)}",
            "    ```",
        ]
    lines += [
        "",
        "With an app registration instead of the managed identity, use the same name, issuer,",
        "subject and audience with `az ad app federated-credential create --id <app-object-id>`.",
    ]
    lines += [
        "",
        "Subject claim implications:",
        "- Every deploy job must set `environment: <name>`. A job without it gets a",
        f"  different subject (for example `{prefix or 'repo:' + ctx.full_name}:ref:refs/heads/main`",
        f"  or `{prefix or 'repo:' + ctx.full_name}:pull_request`) and Azure refuses the token.",
        "- The subject carries the environment, not the branch. The environment's",
        "  deployment branch policy (default branch plus release tags for prod) is",
        "  therefore what stops a feature branch from getting the prod identity.",
        "- Renaming the repo, the owner or an environment changes the subject and",
        "  breaks the login until the federated credential is updated.",
        "- Do not create a wildcard or `pull_request` credential for any environment.",
        "- GitHub may issue immutable subjects (repo:<owner>@<owner id>/<repo>@<repo id>).",
        "  The oidc command reads the exact prefix from",
        "  GET /repos/{owner}/{repo}/actions/oidc/customization/sub (sub_claim_prefix);",
        "  use --offline only when you cannot reach GitHub (classic form, may be wrong).",
        "- If the org or repo customises the OIDC subject template, these subjects are",
        "  wrong. verify checks the repo template. # VERIFY org-level template too",
    ]
    return "\n".join(lines)
