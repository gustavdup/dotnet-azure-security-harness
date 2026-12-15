"""Turn config plus context into an ordered list of API steps.

Pure: the same input gives the same steps. Dry-run prints them, --apply
executes them, the unit tests assert on them.
"""

from __future__ import annotations

import json
import shlex
from dataclasses import dataclass, field

from . import payloads as P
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


def _ruleset_step(why: str, body: dict, ctx: Context, existing: Existing | None) -> Step:
    base = ctx.base
    name = body["name"]
    if existing is None:
        return Step("write", why, "POST", f"{base}/rulesets", body,
                    note=f"Idempotent: --apply first lists rulesets and uses "
                         f"PUT {base}/rulesets/<id> if one named '{name}' exists.")
    if name in existing.rulesets:
        rid = existing.rulesets[name]
        return Step("write", why, "PUT", f"{base}/rulesets/{rid}", body,
                    note=f"Ruleset '{name}' exists (id {rid}): replaced in place.")
    return Step("write", why, "POST", f"{base}/rulesets", body,
                note=f"No ruleset named '{name}': created.")


def build_plan(cfg: dict, ctx: Context, existing: Existing | None = None) -> list[Step]:
    caps = P.capabilities(ctx)
    sec = cfg["security"]
    base = ctx.base
    steps: list[Step] = []

    # 0. Repo merge settings -------------------------------------------------
    am = cfg["repo"]["allow_auto_merge"]
    steps.append(Step("write", f"Allow auto-merge {'on' if am else 'off'} (harness/config/updates.yml auto_merge)",
                      "PATCH", base, {"allow_auto_merge": am},
                      note="On only when an update job in updates.yml has auto_merge other than off."))

    # 0b. Harness tier variables (read by pr-gate and nightly-estate) ----------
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
        steps.append(_ruleset_step("Default-branch ruleset", P.branch_ruleset_payload(cfg, ctx), ctx, existing))
        steps.append(_ruleset_step("Release-tag ruleset", P.tag_ruleset_payload(cfg), ctx, existing))
    else:
        steps.append(Step("skip", "Branch and tag rulesets", note=cap.reason))

    # 4. Environments ---------------------------------------------------------
    cap = caps["environments"]
    rev_cap = caps["environment_reviewers"]
    for env_name, env_cfg in cfg["environments"].items():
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
