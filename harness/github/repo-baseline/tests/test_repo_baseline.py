"""Unit tests. No network: gh is never called. Run with:

    python3.12 -m unittest discover -s tests -v
"""

from __future__ import annotations

import copy
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from repobaseline import config as C  # noqa: E402
from repobaseline import generate as G  # noqa: E402
from repobaseline import owners as O  # noqa: E402
from repobaseline import payloads as P  # noqa: E402
from repobaseline import planner as PL  # noqa: E402
from repobaseline import selfimprove as SI  # noqa: E402
from repobaseline import verify as V  # noqa: E402
from repobaseline.gh import GhRunner, Response, WriteRefused, parse_include_output  # noqa: E402

REPO_CONFIG = Path(__file__).resolve().parent.parent / "baseline.toml"


def base_cfg(**over) -> dict:
    raw = {
        "tier": "free",
        "plan": "team",
        "environments": {
            "dev": {},
            "prod": {"deploy_tag_patterns": ["v*"], "required_reviewers": ["alice", "bob"],
                     "prevent_self_review": True},
        },
        "actions": {"patterns_allowed": ["azure/login@*"]},
        "codeowners": {"owners": ["@org/sec"], "paths": ["/.github/", "/infra/", "/harness/"]},
        # 4.0.0-beta.5 (B5E): two recorded code owners, so no bypass on the review ruleset.
        "code_owners": {"owners": ["lead", "sec"]},
    }
    raw.update(over)
    return C.parse_config(raw)


def ctx(visibility="private", plan="team", tier="free", branch="main") -> P.Context:
    return P.Context("o", "r", visibility, plan, tier, branch)


class ConfigTests(unittest.TestCase):
    def test_repo_config_file_loads(self):
        cfg = C.load_config(REPO_CONFIG)
        self.assertEqual(cfg["tier"], "free")
        self.assertIn("prod", cfg["environments"])

    def test_defaults_merged(self):
        cfg = base_cfg()
        self.assertEqual(cfg["branch_ruleset"]["required_approvals"], 1)
        self.assertEqual(cfg["environments"]["dev"]["wait_timer"], 0)

    def test_invalid_tier_rejected(self):
        with self.assertRaises(C.ConfigError):
            base_cfg(tier="gold")

    def test_prevent_self_review_needs_reviewer(self):
        with self.assertRaises(C.ConfigError):
            base_cfg(environments={"prod": {"prevent_self_review": True}})

    def test_too_many_reviewers_rejected(self):
        with self.assertRaises(C.ConfigError):
            base_cfg(environments={"prod": {"required_reviewers": [f"u{i}" for i in range(7)]}})

    def test_placeholders_found(self):
        # baseline.toml in this repo holds real values; test the placeholder check on a copy
        # with the template's CHANGE-ME reviewer.
        cfg = base_cfg(environments={"prod": {"required_reviewers": [C.PLACEHOLDER]}})
        found = C.placeholders(cfg)
        self.assertIn("environments.prod.required_reviewers[0]", found)
        self.assertEqual(C.placeholders(base_cfg()), [])

    def test_parse_repo(self):
        self.assertEqual(C.parse_repo("a/b"), ("a", "b"))
        for bad in ("", "a", "a/b/c", "a b/c"):
            with self.assertRaises(C.ConfigError):
                C.parse_repo(bad)


class CapabilityTests(unittest.TestCase):
    def test_free_private_skips_ghas(self):
        caps = P.capabilities(ctx())
        self.assertFalse(caps["secret_protection"].available)
        self.assertFalse(caps["code_security"].available)
        self.assertIn("tier=free", caps["secret_protection"].reason)

    def test_ghas_private_enables_ghas(self):
        caps = P.capabilities(ctx(tier="ghas"))
        self.assertTrue(caps["secret_protection"].available)
        self.assertTrue(caps["code_security"].available)

    def test_public_gets_free_features(self):
        caps = P.capabilities(ctx(visibility="public", plan="free"))
        self.assertTrue(caps["secret_protection"].available)
        self.assertTrue(caps["private_vulnerability_reporting"].available)
        self.assertTrue(caps["rulesets"].available)

    def test_reviewers_need_enterprise_on_private(self):
        self.assertFalse(P.capabilities(ctx(plan="team"))["environment_reviewers"].available)
        self.assertTrue(P.capabilities(ctx(plan="enterprise"))["environment_reviewers"].available)

    def test_free_plan_private_no_rulesets(self):
        self.assertFalse(P.capabilities(ctx(plan="free"))["rulesets"].available)


class PayloadTests(unittest.TestCase):
    def test_branch_ruleset(self):
        body = P.branch_ruleset_payload(base_cfg())
        self.assertEqual(body["target"], "branch")
        self.assertEqual(body["enforcement"], "active")
        self.assertEqual(body["bypass_actors"], [])
        self.assertEqual(body["conditions"]["ref_name"]["include"], ["~DEFAULT_BRANCH"])
        types = [r["type"] for r in body["rules"]]
        self.assertEqual(types, ["pull_request", "required_status_checks", "non_fast_forward",
                                 "deletion", "required_linear_history"])
        # 4.0.0-beta.5 (B5E): R-verdicts requires a pull request; the approvals live in R-review.
        pr = body["rules"][0]["parameters"]
        self.assertEqual(pr["required_approving_review_count"], 0)
        self.assertTrue(pr["dismiss_stale_reviews_on_push"])
        self.assertFalse(pr["require_last_push_approval"] or pr["require_code_owner_review"])
        self.assertEqual(pr["allowed_merge_methods"], ["squash", "rebase"])
        review = P.review_ruleset_payload(base_cfg())
        self.assertEqual((review["bypass_actors"], [r["type"] for r in review["rules"]]), ([], ["pull_request"]))
        rp = review["rules"][0]["parameters"]
        self.assertEqual(rp["required_approving_review_count"], 1)
        self.assertTrue(rp["require_last_push_approval"] and rp["require_code_owner_review"])
        checks = body["rules"][1]["parameters"]["required_status_checks"]
        self.assertEqual(checks, [{"context": "Final verdict", "integration_id": 15368}])

    def test_branch_ruleset_options(self):
        cfg = base_cfg(branch_ruleset={"require_linear_history": False, "require_signed_commits": True,
                                       "required_status_checks": ["build", "Final verdict"]})
        body = P.branch_ruleset_payload(cfg)
        types = [r["type"] for r in body["rules"]]
        self.assertNotIn("required_linear_history", types)
        self.assertIn("required_signatures", types)
        self.assertIn("merge", body["rules"][0]["parameters"]["allowed_merge_methods"])
        self.assertEqual(len(body["rules"][1]["parameters"]["required_status_checks"]), 2)

    def test_required_check_is_bound_to_github_actions(self):
        """A "Final verdict" status from another app or the commit status API must not satisfy the rule."""
        rule = P.branch_ruleset_payload(base_cfg())["rules"][1]
        self.assertEqual(V.compare_rule(rule, copy.deepcopy(rule)), [])
        unbound = copy.deepcopy(rule)
        unbound["parameters"]["required_status_checks"] = [{"context": "Final verdict"}]
        self.assertTrue(any("any app" in d for d in V.compare_rule(rule, unbound)))
        other = copy.deepcopy(rule)
        other["parameters"]["required_status_checks"] = [{"context": "Final verdict", "integration_id": 1}]
        self.assertTrue(any("source 1" in d for d in V.compare_rule(rule, other)))
        # M10 (3.3.0): app id 0 (any source) is refused by the floor.
        with self.assertRaises(C.ConfigError):
            base_cfg(branch_ruleset={"status_checks_integration_id": 0})

    def test_code_scanning_rule(self):
        """Code scanning merge protection: CodeQL, security alerts high or higher, errors. Only when
        CodeQL runs on every pull request; a required tool that never reports blocks every merge."""
        cfg = base_cfg()
        rule = {"type": "code_scanning", "parameters": {"code_scanning_tools": [
            {"tool": "CodeQL", "security_alerts_threshold": "high_or_higher", "alerts_threshold": "errors"}]}}
        self.assertIn(rule, P.branch_ruleset_payload(cfg, ctx(visibility="public"))["rules"])
        self.assertIn(rule, P.branch_ruleset_payload(cfg, ctx(tier="ghas"))["rules"])
        for c, why in ((ctx(), "not available"), (None, "repo unknown")):
            self.assertNotIn(rule, P.branch_ruleset_payload(cfg, c)["rules"])
            self.assertIn(why, P.code_scanning_rule_wanted(cfg, c)[1])
        off = base_cfg(security={"code_scanning": "off"})
        self.assertFalse(P.code_scanning_rule_wanted(off, ctx(visibility="public"))[0])
        novar = base_cfg(harness_variables={"code_security": False})
        self.assertIn("HARNESS_CODE_SECURITY", P.code_scanning_rule_wanted(novar, ctx(visibility="public"))[1])
        forced = base_cfg(harness_variables={"code_security": False}, branch_ruleset={"require_code_scanning": True})
        self.assertTrue(P.code_scanning_rule_wanted(forced, ctx(visibility="public"))[0])
        self.assertFalse(P.code_scanning_rule_wanted(forced, ctx())[0])  # never without Code Security
        never = base_cfg(branch_ruleset={"require_code_scanning": False})
        self.assertFalse(P.code_scanning_rule_wanted(never, ctx(visibility="public"))[0])
        with self.assertRaises(C.ConfigError):
            base_cfg(branch_ruleset={"require_code_scanning": "yes"})

    def test_signed_commits_off_by_default(self):
        types = [r["type"] for r in P.branch_ruleset_payload(base_cfg())["rules"]]
        self.assertNotIn("required_signatures", types)

    def test_no_status_checks_refused(self):
        # 3.3.0 floor: an empty list used to drop the rule; now it is a config error.
        with self.assertRaises(C.ConfigError):
            base_cfg(branch_ruleset={"required_status_checks": []})

    def test_tag_ruleset(self):
        body = P.tag_ruleset_payload(base_cfg())
        self.assertEqual(body["target"], "tag")
        self.assertEqual(body["conditions"]["ref_name"]["include"], ["refs/tags/v*"])
        types = {r["type"] for r in body["rules"]}
        self.assertEqual(types, {"update", "deletion", "non_fast_forward"})
        cfg = base_cfg(tag_ruleset={"restrict_creation": True})
        self.assertNotIn("creation", {r["type"] for r in P.tag_ruleset_payload(cfg)["rules"]})
        self.assertEqual([r["type"] for r in P.tag_creation_ruleset_payload(cfg)["rules"]], ["creation"])

    def test_environment_team_plan_omits_reviewers(self):
        env = base_cfg()["environments"]["prod"]
        body = P.environment_payload(env, ctx(plan="team"))
        self.assertNotIn("reviewers", body)
        self.assertNotIn("wait_timer", body)
        self.assertEqual(body["deployment_branch_policy"],
                         {"protected_branches": False, "custom_branch_policies": True})

    def test_environment_enterprise_reviewers(self):
        env = base_cfg()["environments"]["prod"]
        body = P.environment_payload(env, ctx(plan="enterprise"), {"alice": 1, "bob": 2})
        self.assertEqual(body["reviewers"], [{"type": "User", "id": 1}, {"type": "User", "id": 2}])
        self.assertTrue(body["prevent_self_review"])
        self.assertEqual(body["wait_timer"], 0)

    def test_environment_unresolved_ids_are_placeholders(self):
        env = base_cfg()["environments"]["prod"]
        body = P.environment_payload(env, ctx(plan="enterprise"))
        self.assertEqual(body["reviewers"][0]["id"], "<id of user alice>")

    def test_environment_any_branch(self):
        cfg = base_cfg(environments={"dev": {"deploy_from": "any"}})
        body = P.environment_payload(cfg["environments"]["dev"], ctx())
        self.assertIsNone(body["deployment_branch_policy"])
        self.assertEqual(P.deployment_branch_policies(cfg["environments"]["dev"], "main"), [])

    def test_deployment_branch_policies(self):
        env = base_cfg()["environments"]["prod"]
        self.assertEqual(P.deployment_branch_policies(env, "trunk"),
                         [{"name": "trunk", "type": "branch"}, {"name": "v*", "type": "tag"}])

    def test_actions_payloads(self):
        cfg = base_cfg()
        self.assertEqual(P.workflow_permissions_payload(cfg),
                         {"default_workflow_permissions": "read", "can_approve_pull_request_reviews": False})
        sel = P.selected_actions_payload(cfg)
        self.assertEqual(sel, {"github_owned_allowed": True, "verified_allowed": True,
                               "patterns_allowed": ["azure/login@*"]})
        self.assertEqual(P.actions_permissions_payload(cfg), {"enabled": True, "allowed_actions": "selected"})
        self.assertIsNone(P.selected_actions_payload(base_cfg(actions={"allowed_actions": "local_only"})))
        with self.assertRaises(C.ConfigError):   # 3.3.0 floor
            base_cfg(actions={"allowed_actions": "all"})

    def test_fork_pr_private_vs_public(self):
        cfg = base_cfg()
        path, body = P.fork_pr_endpoint_and_payload(cfg, ctx())
        self.assertTrue(path.endswith("fork-pr-workflows-private-repos"))
        self.assertFalse(body["run_workflows_from_fork_pull_requests"])
        self.assertFalse(body["send_secrets_and_variables"])
        self.assertTrue(body["require_approval_for_fork_pr_workflows"])
        path, body = P.fork_pr_endpoint_and_payload(cfg, ctx(visibility="public"))
        self.assertTrue(path.endswith("fork-pr-contributor-approval"))
        self.assertEqual(body, {"approval_policy": "all_external_contributors"})

    def test_security_and_analysis(self):
        cfg = base_cfg()
        self.assertIsNone(P.security_and_analysis_payload(cfg, ctx()))
        body = P.security_and_analysis_payload(cfg, ctx(tier="ghas"))
        self.assertEqual(body["security_and_analysis"]["secret_scanning_push_protection"],
                         {"status": "enabled"})
        self.assertNotIn("advanced_security", body["security_and_analysis"])

    def test_fic_name_matches_setup_sh(self):
        """repo-baseline oidc prints the credential name setup.sh creates (harness/azure/lib, fic_name)."""
        import re as _re
        import subprocess
        azure = Path(__file__).resolve().parents[3] / "azure"   # 3.4.0: setup.sh helpers live in azure/lib/*.sh
        sh = "\n".join(p.read_text(encoding="utf-8") for p in [azure / "setup.sh", *sorted((azure / "lib").glob("*.sh"))])
        fn = _re.search(r"^fic_name\(\) \{.*?^\}", sh, _re.S | _re.M).group(0)
        for owner, repo, env in (("acme", "app", "harness-main"), ("My.Org", "a.b_c", "prod"), ("o", "r" * 130, "e")):
            got = subprocess.run(["bash", "-c", fn + '\nfic_name "$1" "$2"', "x", f"{owner}/{repo}", env],
                                 capture_output=True, text=True, check=True).stdout
            self.assertEqual(P.fic_name(owner, repo, env), got)
        self.assertEqual(P.fic_name("acme", "app", "harness-main"), "github-acme-app-harness-main-d526ad82")
        out = PL.render_oidc(base_cfg(), P.Context("acme", "app", "private", "team", "free", "main"))
        self.assertIn("az identity federated-credential create", out)
        self.assertIn("--name github-acme-app-prod-fb3d8b9a", out)

    def test_oidc_subjects(self):
        subs = P.oidc_subjects(base_cfg(), P.Context("acme", "app", "private", "team", "free", "main"))
        self.assertEqual([s.subject for s in subs],
                         ["repo:acme/app:environment:dev", "repo:acme/app:environment:prod"])
        self.assertEqual(subs[0].audiences, ["api://AzureADTokenExchange"])


class OidcSubjectTests(unittest.TestCase):
    IMMUTABLE = {"use_default": True, "use_immutable_subject": True,
                 "sub_claim_prefix": "repo:acme@111/app@222"}

    def test_prefix_from_sub_claim_prefix(self):
        prefix, note = P.oidc_subject_prefix("acme", "app", self.IMMUTABLE)
        self.assertEqual(prefix, "repo:acme@111/app@222")
        self.assertIn("read from GitHub", note)
        subs = P.oidc_subjects(base_cfg(), P.Context("acme", "app", "private", "team", "free", "main"), prefix)
        self.assertEqual(subs[1].subject, "repo:acme@111/app@222:environment:prod")

    def test_prefix_built_from_ids_when_no_sub_claim_prefix(self):
        prefix, _ = P.oidc_subject_prefix("acme", "app", {"use_default": True, "use_immutable_subject": True},
                                          {"id": 222, "owner": {"id": 111}})
        self.assertEqual(prefix, "repo:acme@111/app@222")

    def test_classic_fallbacks(self):
        self.assertEqual(P.oidc_subject_prefix("acme", "app", {"use_default": True})[0], "repo:acme/app")
        prefix, note = P.oidc_subject_prefix("acme", "app", None)
        self.assertEqual(prefix, "repo:acme/app")
        self.assertIn("classic form is assumed", note)
        prefix, note = P.oidc_subject_prefix("acme", "app", {"use_default": False, "include_claim_keys": ["repo"]})
        self.assertIn("custom subject template", note)

    def test_read_prefix_uses_the_api(self):
        r = FakeRunner({"repos/acme/app/actions/oidc/customization/sub": Response(200, self.IMMUTABLE)})
        self.assertEqual(P.read_oidc_subject_prefix(r, "acme", "app")[0], "repo:acme@111/app@222")
        r = FakeRunner({"repos/acme/app/actions/oidc/customization/sub": Response(
            200, {"use_default": True, "use_immutable_subject": True}),
            "repos/acme/app": Response(200, {"id": 222, "owner": {"id": 111}})})
        self.assertEqual(P.read_oidc_subject_prefix(r, "acme", "app")[0], "repo:acme@111/app@222")
        r = FakeRunner({})  # 404: not readable
        self.assertEqual(P.read_oidc_subject_prefix(r, "acme", "app")[0], "repo:acme/app")

    def test_render_prints_exact_subject(self):
        out = PL.render_oidc(base_cfg(), P.Context("acme", "app", "private", "team", "free", "main"),
                             "repo:acme@111/app@222", "read from GitHub (sub_claim_prefix)")
        self.assertIn("subject:  repo:acme@111/app@222:environment:dev", out)
        self.assertNotIn("subject:  repo:acme/app:", out)


DEPENDABOT = """version: 2
updates:
  - package-ecosystem: nuget
    directory: "/"
    labels: [dependencies, nuget]
  - package-ecosystem: npm
    directory: "/web"
    labels:
      - dependencies
      - "npm"   # quoted
  - package-ecosystem: docker
    directory: "/img"
    labels: ['dependencies', scanner-images]
"""


class LabelTests(unittest.TestCase):
    def test_labels_read_from_dependabot(self):
        self.assertEqual(C.dependabot_labels(DEPENDABOT), ["dependencies", "nuget", "npm", "scanner-images"])

    def test_required_labels_merge_config_and_dependabot(self):
        cfg = C.parse_config({"labels": {"self_improve": False,
                                         "label": [{"name": "nuget", "color": "#004880", "description": "NuGet"},
                                                   {"name": "security", "color": "b60205"}]}}, DEPENDABOT)
        req = {x["name"]: x for x in cfg["labels"]["required"]}
        self.assertEqual(set(req), {"nuget", "security", "dependencies", "npm", "scanner-images",
                                         "harness-pin-rollback"})   # FR12-3: the harness's own label
        self.assertEqual(req["nuget"]["color"], "004880")
        self.assertEqual(req["npm"]["color"], "ededed")

    def test_bad_label_colour_rejected(self):
        with self.assertRaises(C.ConfigError):
            C.parse_config({"labels": {"label": [{"name": "x", "color": "red"}]}})

    def test_repo_config_covers_every_dependabot_label(self):
        # The shipped config, read from the repo checkout: every Dependabot label is required, and
        # each has a colour and description in baseline.toml (none falls back to the default).
        cfg = C.load_config(REPO_CONFIG)
        self.assertTrue(cfg["labels"]["dependabot_found"])
        configured = {x["name"] for x in cfg["labels"]["label"]}
        dep = C.dependabot_labels(C.find_up(".github/dependabot.yml", REPO_CONFIG.parent).read_text())
        self.assertTrue(dep)
        self.assertLessEqual(set(dep), configured)

    def test_plan_creates_only_missing_labels(self):
        cfg = C.parse_config({"labels": {"self_improve": False}}, DEPENDABOT)
        ex = PL.Existing(labels={"dependencies", "nuget"})
        steps = PL.build_plan(cfg, ctx(), ex)
        posts = [s.body["name"] for s in steps if s.kind == "write" and s.path.endswith("/labels")]
        self.assertEqual(posts, ["harness-pin-rollback", "npm", "scanner-images"])
        offline = [s for s in PL.build_plan(cfg, ctx()) if s.kind == "write" and s.path.endswith("/labels")]
        self.assertEqual(len(offline), 5)

    def test_verify_fails_on_missing_label(self):
        cfg = base_cfg(tier="ghas", plan="enterprise")
        cfg["labels"]["required"] = C.required_labels(cfg, DEPENDABOT)
        routes = compliant_routes(cfg)
        routes["repos/o/r/labels?per_page=100"] = Response(200, [{"name": "dependencies"}, {"name": "NuGet"}])
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(routes))
        st = {r.id: r.status for r in rows}
        self.assertEqual(st["labels.nuget"], "PASS")  # GitHub label names are case-insensitive
        self.assertEqual(st["labels.npm"], "FAIL")


class PlannerTests(unittest.TestCase):
    def test_free_tier_skips_and_never_patches_security(self):
        steps = PL.build_plan(base_cfg(), ctx())
        writes = [s for s in steps if s.kind == "write"]
        skips = [s.why for s in steps if s.kind == "skip"]
        self.assertFalse(any(s.method == "PATCH" and s.path == "repos/o/r" and "security_and_analysis" in (s.body or {})
                             for s in writes))
        self.assertTrue(any("Secret scanning" in w for w in skips))
        self.assertTrue(any("Code scanning" in w for w in skips))
        self.assertTrue(any("required reviewers" in w for w in skips))

    def test_plan_never_deletes_or_gets(self):
        for c in (ctx(), ctx(tier="ghas", plan="enterprise"), ctx(visibility="public")):
            for s in PL.build_plan(base_cfg(), c):
                if s.kind == "write":
                    self.assertIn(s.method, ("PUT", "POST", "PATCH"))

    def test_ghas_tier_adds_calls(self):
        steps = PL.build_plan(base_cfg(), ctx(tier="ghas"))
        paths = [s.path for s in steps if s.kind == "write"]
        self.assertIn("repos/o/r", paths)
        self.assertIn("repos/o/r/code-scanning/default-setup", paths)

    def test_advanced_code_scanning_turns_default_off(self):
        cfg = base_cfg(security={"code_scanning": "advanced"})
        step = next(s for s in PL.build_plan(cfg, ctx(tier="ghas")) if "code-scanning" in s.path)
        self.assertEqual(step.body, {"state": "not-configured"})

    def test_idempotent_existing_ruleset_uses_put(self):
        ex = PL.Existing(rulesets={"baseline-default-branch": 42})
        steps = PL.build_plan(base_cfg(), ctx(), ex)
        rs = [s for s in steps if s.kind == "write" and "rulesets" in s.path]
        # R-review first (new: POST), then R-verdicts (exists: PUT), then the tag rulesets.
        self.assertEqual((rs[0].method, rs[0].path), ("POST", "repos/o/r/rulesets"))
        self.assertEqual((rs[1].method, rs[1].path), ("PUT", "repos/o/r/rulesets/42"))
        self.assertEqual((rs[2].method, rs[2].path), ("POST", "repos/o/r/rulesets"))

    def test_idempotent_existing_branch_policy_not_reposted(self):
        ex = PL.Existing(branch_policies={"prod": {("main", "branch"), ("v*", "tag")},
                                          "dev": {("main", "branch"), ("feature/*", "branch")},
                                          # planned even when the config does not list it (SETUP-3)
                                          "harness-self-improve": {("main", "branch")}})
        steps = PL.build_plan(base_cfg(), ctx(), ex)
        posts = [s for s in steps if s.kind == "write" and s.path.endswith("deployment-branch-policies")]
        self.assertEqual(posts, [])
        self.assertTrue(any("extra branch policy 'feature/*'" in s.why for s in steps))

    def test_same_input_same_plan(self):
        a = PL.build_plan(base_cfg(), ctx())
        b = PL.build_plan(base_cfg(), ctx())
        self.assertEqual([(s.method, s.path, s.body) for s in a], [(s.method, s.path, s.body) for s in b])

    def test_gh_command_rendering(self):
        step = PL.Step("write", "x", "PUT", "repos/o/r/actions/permissions/workflow", {"a": 1})
        cmd = step.gh_command()
        self.assertTrue(cmd.startswith("gh api --method PUT repos/o/r/actions/permissions/workflow --input -"))


class GhTests(unittest.TestCase):
    def test_read_only_runner_refuses_writes(self):
        runner = GhRunner(allow_writes=False)
        for method in ("PUT", "POST", "PATCH", "DELETE"):
            with self.assertRaises(WriteRefused):
                runner.send(method, "repos/o/r", {})

    def test_parse_include_output(self):
        status, body = parse_include_output('HTTP/2.0 404 Not Found\nA: b\n\n{"message":"x"}')
        self.assertEqual((status, body), (404, '{"message":"x"}'))
        self.assertEqual(parse_include_output("HTTP/2.0 204 No Content\r\nA: b\r\n\r\n"), (204, ""))
        self.assertEqual(parse_include_output("garbage")[0], 0)


# ------------------------------------------------------------------ verify

class FakeRunner:
    """Answers GETs from a dict. Any other call fails the test."""

    def __init__(self, routes: dict[str, Response]):
        self.routes = routes
        self.calls: list[str] = []

    def get(self, path):
        self.calls.append(path)
        r = self.routes.get(path, Response(404, {"message": "Not Found"}))
        return Response(r.status, r.data, r.error, path)

    def send(self, *a, **k):  # pragma: no cover
        raise AssertionError("verify must not write")


class GraphqlFakeRunner(FakeRunner):
    """FakeRunner that also answers read-only GraphQL queries."""

    def __init__(self, routes, graphql_response):
        super().__init__(routes)
        self.graphql_response = graphql_response
        self.queries: list[str] = []

    def graphql(self, query):
        self.queries.append(query)
        return self.graphql_response


def compliant_routes(cfg: dict, admin=True, visibility="private") -> dict[str, Response]:
    b = "repos/o/r"
    c = ctx(visibility=visibility, plan=cfg["plan"], tier=cfg["tier"])
    # 4.0.0-beta.5 (B5E): the integrity callers are on the default branch, so their checks are required.
    c.integrity_ready = {check: True for check, _wf, _n in C.integrity_checks(cfg)}
    owner = C.review_bypass_owner(cfg)
    if owner:
        c.user_ids[owner] = 4242
    branch = P.branch_ruleset_payload(cfg, c)
    review = P.review_ruleset_payload(cfg, c)
    tag = P.tag_ruleset_payload(cfg)
    creation = P.tag_creation_ruleset_payload(cfg)
    prod = cfg["environments"].get("prod") or {"required_reviewers": []}
    r = {
        b: Response(200, {"permissions": {"admin": admin}, "visibility": visibility, "default_branch": "main",
                          "owner": {"type": "Organization"}, "allow_auto_merge": cfg["repo"]["allow_auto_merge"],
                          "delete_branch_on_merge": cfg["repo"]["delete_branch_on_merge"],
                          "security_and_analysis": {"secret_scanning": {"status": "enabled"},
                                                    "secret_scanning_push_protection": {"status": "enabled"},
                                                    "code_security": {"status": "enabled"}}}),
        f"{b}/vulnerability-alerts": Response(204),
        "orgs/o": Response(200, {"login": "o", "two_factor_requirement_enabled": True}),
        f"{b}/automated-security-fixes": Response(200, {"enabled": True, "paused": False}),
        f"{b}/code-scanning/default-setup": Response(200, {"state": "configured",
                                                           "languages": ["csharp", "actions"]}),
        f"{b}/rulesets?includes_parents=false&per_page=100": Response(200, [
            {"id": 1, "name": branch["name"], "source_type": "Repository"},
            {"id": 2, "name": tag["name"], "source_type": "Repository"}]
            + ([{"id": 3, "name": creation["name"], "source_type": "Repository"}] if creation else [])
            + [{"id": 4, "name": review["name"], "source_type": "Repository"}]),
        f"{b}/rulesets/4": Response(200, copy.deepcopy(review)),
        f"{b}/rulesets/1": Response(200, copy.deepcopy(branch)),
        f"{b}/rulesets/2": Response(200, copy.deepcopy(tag)),
        f"{b}/rulesets/3": Response(200, copy.deepcopy(creation)) if creation else Response(404, {}),
        f"{b}/environments?per_page=100": Response(200, {"environments": [
            {"name": "dev", "deployment_branch_policy": {"protected_branches": False,
                                                         "custom_branch_policies": True},
             "can_admins_bypass": True,   # GitHub's default; dev has no reviewers, so not checked
             "protection_rules": []},
            {"name": "prod", "deployment_branch_policy": {"protected_branches": False,
                                                          "custom_branch_policies": True},
             "can_admins_bypass": False,
             "protection_rules": [
                 {"type": "required_reviewers", "prevent_self_review": True,
                  "reviewers": [{"type": "User", "reviewer": {"login": u}} for u in prod["required_reviewers"]]},
                 {"type": "branch_policy"}]}]}),
        f"{b}/environments/dev/deployment-branch-policies?per_page=100": Response(200, {
            "branch_policies": [{"name": "main", "type": "branch"}]}),
        f"{b}/environments/prod/deployment-branch-policies?per_page=100": Response(200, {
            "branch_policies": [{"name": "main", "type": "branch"}, {"name": "v*", "type": "tag"}]}),
        f"{b}/actions/permissions": Response(200, {"enabled": True, "allowed_actions": "selected",
                                                   "sha_pinning_required": True}),
        f"{b}/actions/permissions/selected-actions": Response(200, P.selected_actions_payload(cfg)),
        f"{b}/actions/permissions/workflow": Response(200, P.workflow_permissions_payload(cfg)),
        f"{b}/actions/oidc/customization/sub": Response(200, {"use_default": True}),
        f"{b}/code-scanning/analyses?tool_name=CodeQL&ref=refs/heads/main&per_page=1": Response(200, [
            {"created_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat()}]),
        f"{b}/actions/workflows?per_page=100": Response(200, {"workflows": [
            {"path": ".github/workflows/codeql.yml", "state": "active"}]}),
        f"{b}/labels?per_page=100": Response(200, [{"name": x["name"]} for x in cfg["labels"]["required"]]),
    }
    path, body = P.fork_pr_endpoint_and_payload(cfg, c)
    r[f"{b}/{path}"] = Response(200, body)
    for name, value in P.harness_variables(cfg, c).items():
        r[f"{b}/actions/variables/{name}"] = Response(200, {"name": name, "value": value})
    # The default branch's CODEOWNERS (3.3.0 fix A2: codeowners.floor).
    r[f"{b}/contents/.github/CODEOWNERS?ref=main"] = codeowners_response(O.merge(G.codeowners(cfg), O.integrity_block(cfg)))
    for check, wf, needle in C.integrity_checks(cfg):
        r[f"{b}/contents/{wf}?ref=main"] = codeowners_response(f"jobs:\n  {needle}\n    name: {check}\n")
    frag = C.addon_fragment_on_branch(cfg)
    if frag:
        r[f"{b}/contents/{frag}?ref=main"] = codeowners_response("reserved: []\n")
    if owner:
        r[f"users/{owner}"] = Response(200, {"login": owner, "id": 4242, "type": "User"})
        r[f"{b}/rulesets/rule-suites?ref=refs/heads/main&time_period=month&rule_suite_result=bypass&per_page=100"] = \
            Response(200, [])
    r[f"{b}/contents/?ref=main"] = Response(200, [{"name": "README.md", "type": "file"}])
    r[f"{b}/contents/.githooks/pre-commit?ref=main"] = Response(200, {"name": "pre-commit", "type": "file"})
    # GitHub's own reading of it (3.3.0 final round, R2-I5) and who can write (R2-I7).
    r[f"{b}/codeowners/errors?ref=main"] = Response(200, {"errors": []})
    r[f"{b}/collaborators?permission=push&per_page=100"] = Response(200, [{"login": "lead", "type": "User"}])
    return r


def codeowners_response(text: str) -> Response:
    import base64
    return Response(200, {"type": "file", "content": base64.b64encode(text.encode()).decode()})


class VerifyTests(unittest.TestCase):
    def cfg(self, **over):
        return base_cfg(tier="ghas", plan="enterprise", **over)

    def test_compliant_repo_passes(self):
        cfg = self.cfg()
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(compliant_routes(cfg)))
        bad = [r for r in rows if r.status not in (V.PASS, V.SKIPPED)]
        self.assertEqual(bad, [], bad)
        skipped = [r.id for r in rows if r.status == V.SKIPPED]
        self.assertEqual(skipped, ["security.private_vulnerability_reporting"])  # private repo
        s = V.summarise(rows)
        self.assertEqual((s["status"], s["exit"]), ("PASS", 0))
        self.assertEqual(s["passed"], s["total"])

    def test_code_scanning_rule_checked_when_codeql_runs(self):
        """tier ghas: the ruleset must carry the code_scanning rule; a ruleset without it fails."""
        cfg = self.cfg()
        types = [r["type"] for r in P.branch_ruleset_payload(cfg, ctx(tier="ghas", plan="enterprise"))["rules"]]
        self.assertIn("code_scanning", types)
        routes = compliant_routes(cfg)
        ruleset = routes["repos/o/r/rulesets/1"].data
        ruleset["rules"] = [r for r in ruleset["rules"] if r["type"] != "code_scanning"]
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(routes))
        row = next(r for r in rows if r.id == "ruleset.branch.code_scanning")
        self.assertEqual((row.status, row.detail), (V.FAIL, "rule missing"))

    def test_code_scanning_rule_skipped_without_code_security(self):
        cfg = base_cfg(tier="free", plan="enterprise")
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(compliant_routes(cfg)))
        row = next(r for r in rows if r.id == "ruleset.branch.code_scanning")
        self.assertEqual(row.status, V.SKIPPED)
        self.assertIn("Code Security is not available", row.detail)

    def test_verify_only_gets(self):
        cfg = self.cfg()
        runner = FakeRunner(compliant_routes(cfg))
        V.run_verify(cfg, "o", "r", runner)
        self.assertTrue(runner.calls)  # send() would have raised

    def test_drift_fails(self):
        cfg = self.cfg()
        routes = compliant_routes(cfg)
        rs = routes["repos/o/r/rulesets/1"].data
        rs["rules"] = [r for r in rs["rules"] if r["type"] != "non_fast_forward"]
        rs["bypass_actors"] = [{"actor_id": 5, "actor_type": "RepositoryRole"}]
        routes["repos/o/r/actions/permissions/workflow"] = Response(
            200, {"default_workflow_permissions": "write", "can_approve_pull_request_reviews": True})
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(routes))
        status = {r.id: r.status for r in rows}
        self.assertEqual(status["ruleset.branch.non_fast_forward"], "FAIL")
        self.assertEqual(status["ruleset.branch.bypass"], "FAIL")
        self.assertEqual(status["actions.default_token_permissions"], "FAIL")
        self.assertEqual(status["actions.can_approve_pull_requests"], "FAIL")
        self.assertEqual(V.summarise(rows)["exit"], 1)

    def test_allow_auto_merge_falls_back_to_graphql(self):
        cfg = self.cfg()
        routes = compliant_routes(cfg)
        routes["repos/o/r"].data.pop("allow_auto_merge")
        want = cfg["repo"]["allow_auto_merge"]
        ok = GraphqlFakeRunner(routes, Response(200, {"data": {"repository": {"autoMergeAllowed": want}}}))
        rows, _ = V.run_verify(cfg, "o", "r", ok)
        self.assertEqual(next(r for r in rows if r.id == "repo.allow_auto_merge").status, V.PASS)
        self.assertIn("autoMergeAllowed", ok.queries[0])
        wrong = GraphqlFakeRunner(routes, Response(200, {"data": {"repository": {"autoMergeAllowed": not want}}}))
        rows, _ = V.run_verify(cfg, "o", "r", wrong)
        self.assertEqual(next(r for r in rows if r.id == "repo.allow_auto_merge").status, V.FAIL)
        denied = GraphqlFakeRunner(routes, Response(403, {"message": "Resource not accessible"}))
        rows, _ = V.run_verify(cfg, "o", "r", denied)
        self.assertEqual(next(r for r in rows if r.id == "repo.allow_auto_merge").status, V.ERROR)

    def test_graphql_refuses_mutations(self):
        from repobaseline.gh import GhRunner, WriteRefused
        with self.assertRaises(WriteRefused):
            GhRunner(allow_writes=True).graphql("mutation { x }")

    def test_allow_auto_merge(self):
        cfg = self.cfg()
        routes = compliant_routes(cfg)
        routes["repos/o/r"].data["allow_auto_merge"] = True
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(routes))
        self.assertEqual(next(r for r in rows if r.id == "repo.allow_auto_merge").status, V.FAIL)
        routes["repos/o/r"].data.pop("allow_auto_merge")
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(routes))
        self.assertEqual(next(r for r in rows if r.id == "repo.allow_auto_merge").status, V.ERROR)
        step = next(s for s in PL.build_plan(cfg, ctx()) if (s.body or {}).get("allow_auto_merge") is False)
        self.assertEqual((step.method, step.path), ("PATCH", "repos/o/r"))
        bad = copy.deepcopy(cfg)
        bad["repo"]["allow_auto_merge"] = "yes"
        with self.assertRaises(C.ConfigError):
            C.validate(bad)

    def test_harness_variables_follow_tier_and_visibility(self):
        both = ("HARNESS_SECRET_PROTECTION", "HARNESS_CODE_SECURITY")
        gate = {"HARNESS_GATE_BRANCHES": "main"}
        self.assertEqual(P.harness_variables(base_cfg(), ctx()), dict.fromkeys(both, "false") | gate)            # free, private
        self.assertEqual(P.harness_variables(base_cfg(), ctx(tier="ghas")), dict.fromkeys(both, "true") | gate)  # bought
        self.assertEqual(P.harness_variables(base_cfg(), ctx(visibility="public")), dict.fromkeys(both, "true") | gate)  # free on public
        cfg = base_cfg(harness_variables={"code_security": False})
        self.assertEqual(P.harness_variables(cfg, ctx(tier="ghas"))["HARNESS_CODE_SECURITY"], "false")    # explicit wins
        bad = copy.deepcopy(base_cfg())
        bad["harness_variables"]["code_security"] = "yes"
        with self.assertRaises(C.ConfigError):
            C.validate(bad)

    def test_harness_variable_drift(self):
        cfg = self.cfg()  # ghas: both want true
        routes = compliant_routes(cfg)
        routes["repos/o/r/actions/variables/HARNESS_CODE_SECURITY"] = Response(200, {"value": "false"})
        routes["repos/o/r/actions/variables/HARNESS_SECRET_PROTECTION"] = Response(404)
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(routes))
        by = {r.id: r.status for r in rows}
        self.assertEqual(by["variables.HARNESS_CODE_SECURITY"], V.FAIL)
        self.assertEqual(by["variables.HARNESS_SECRET_PROTECTION"], V.FAIL)   # not set reads as false
        routes["repos/o/r/actions/variables/HARNESS_CODE_SECURITY"] = Response(403)
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(routes))
        self.assertEqual(next(r for r in rows if r.id == "variables.HARNESS_CODE_SECURITY").status, V.ERROR)

    def test_harness_variable_plan_steps(self):
        steps = PL.build_plan(base_cfg(), ctx(tier="ghas"))
        var = [s for s in steps if "actions/variables" in s.path]
        self.assertEqual({s.body["name"]: s.body["value"] for s in var},
                         {"HARNESS_SECRET_PROTECTION": "true", "HARNESS_CODE_SECURITY": "true", "HARNESS_GATE_BRANCHES": "main"})
        ex = PL.Existing(variables={"HARNESS_SECRET_PROTECTION": None, "HARNESS_CODE_SECURITY": "true"})
        steps = PL.build_plan(base_cfg(), ctx(tier="ghas"), ex)
        sp = next(s for s in steps if "HARNESS_SECRET_PROTECTION" in s.why)
        cs = next(s for s in steps if "HARNESS_CODE_SECURITY" in s.why)
        self.assertEqual((sp.kind, sp.method, sp.path), ("write", "POST", "repos/o/r/actions/variables"))
        self.assertEqual(cs.kind, "note")

    def test_status_check_drift(self):
        cfg = self.cfg()
        routes = compliant_routes(cfg)
        routes["repos/o/r/rulesets/1"].data["rules"][1]["parameters"]["required_status_checks"] = [
            {"context": "something-else"}]
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(routes))
        self.assertEqual({r.id: r.status for r in rows}["ruleset.branch.required_status_checks"], "FAIL")

    def test_old_verdict_context_is_drift(self):
        """3.3: a ruleset that still requires the old `verdict` (bound to GitHub Actions) is drift from
        "Final verdict"; verify fails it and apply would change it."""
        cfg = self.cfg()
        routes = compliant_routes(cfg)
        routes["repos/o/r/rulesets/1"].data["rules"][1]["parameters"]["required_status_checks"] = [
            {"context": "verdict", "integration_id": 15368}]
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(routes))
        self.assertEqual({r.id: r.status for r in rows}["ruleset.branch.required_status_checks"], "FAIL")

    def test_no_permission_is_error_not_pass(self):
        cfg = self.cfg()
        routes = compliant_routes(cfg, admin=False)
        del routes["repos/o/r/vulnerability-alerts"]          # 404 without admin
        routes["repos/o/r/actions/permissions"] = Response(403, {"message": "nope"})
        routes["repos/o/r"].data.pop("security_and_analysis")
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(routes))
        status = {r.id: r.status for r in rows}
        self.assertEqual(status["security.dependabot_alerts"], "ERROR")
        self.assertEqual(status["actions.allowed_actions"], "ERROR")
        self.assertEqual(status["security.secret_scanning"], "ERROR")
        s = V.summarise(rows)
        self.assertEqual((s["status"], s["exit"]), ("ERROR", 2))

    def test_plan_upgrade_403_is_fail(self):
        cfg = self.cfg()
        routes = compliant_routes(cfg)
        routes["repos/o/r/rulesets?includes_parents=false&per_page=100"] = Response(
            403, {"message": "Upgrade to GitHub Pro or make this repository public to enable this feature."})
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(routes))
        status = {r.id: r.status for r in rows}
        self.assertEqual(status["ruleset.branch"], "FAIL")
        self.assertEqual(status["ruleset.tag"], "FAIL")

    def test_404_with_admin_is_fail(self):
        cfg = self.cfg()
        routes = compliant_routes(cfg)
        del routes["repos/o/r/vulnerability-alerts"]
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(routes))
        self.assertEqual({r.id: r.status for r in rows}["security.dependabot_alerts"], "FAIL")

    def test_unreadable_repo_is_error(self):
        rows, ctx_ = V.run_verify(self.cfg(), "o", "r", FakeRunner({}))
        self.assertIsNone(ctx_)
        self.assertEqual([r.status for r in rows], ["ERROR"])
        self.assertEqual(V.summarise(rows)["exit"], 2)

    def test_free_tier_skips_are_not_counted(self):
        cfg = base_cfg(plan="enterprise")   # tier free, private
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(compliant_routes(cfg)))
        skipped = [r.id for r in rows if r.status == "SKIPPED"]
        self.assertIn("security.secret_scanning", skipped)
        self.assertIn("security.code_scanning", skipped)
        s = V.summarise(rows)
        self.assertEqual(s["status"], "PASS")
        self.assertEqual(s["total"], len(rows) - len(skipped))

    def test_team_plan_skips_env_reviewers(self):
        cfg = base_cfg(tier="ghas", plan="team")
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(compliant_routes(cfg)))
        status = {r.id: r.status for r in rows}
        self.assertEqual(status["env.prod.reviewers"], "NOT_CONFIGURED")  # 3.3.0: never a quiet skip
        self.assertEqual(status["env.prod.deployment_branches"], "PASS")

    def test_extra_deploy_branch_fails(self):
        cfg = self.cfg()
        routes = compliant_routes(cfg)
        routes["repos/o/r/environments/prod/deployment-branch-policies?per_page=100"].data[
            "branch_policies"].append({"name": "*", "type": "branch"})
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(routes))
        self.assertEqual({r.id: r.status for r in rows}["env.prod.deployment_branches"], "FAIL")

    def test_custom_oidc_template_fails(self):
        cfg = self.cfg()
        routes = compliant_routes(cfg)
        routes["repos/o/r/actions/oidc/customization/sub"] = Response(
            200, {"use_default": False, "include_claim_keys": ["repo", "context"]})
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(routes))
        self.assertEqual({r.id: r.status for r in rows}["oidc.subject_template"], "FAIL")

    def test_code_scanning_403_from_token_is_error_naming_permission(self):
        cfg = self.cfg()
        routes = compliant_routes(cfg)
        routes["repos/o/r/code-scanning/default-setup"] = Response(
            403, {"message": "Resource not accessible by personal access token"})
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(routes))
        row = {r.id: r for r in rows}["security.code_scanning"]
        self.assertEqual(row.status, "ERROR")
        self.assertIn("Code scanning alerts: read", row.detail)

    def test_code_scanning_403_feature_off_is_fail(self):
        cfg = self.cfg()
        routes = compliant_routes(cfg)
        routes["repos/o/r/code-scanning/default-setup"] = Response(
            403, {"message": "Code scanning is not enabled for this repository. Please enable code scanning in the repository settings."})
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(routes))
        self.assertEqual({r.id: r.status for r in rows}["security.code_scanning"], "FAIL")

    def test_every_token_403_names_a_permission(self):
        cfg = self.cfg()
        routes = compliant_routes(cfg)
        denied = Response(403, {"message": "Resource not accessible by personal access token"})
        for path in list(routes):
            if path != "repos/o/r":
                routes[path] = denied
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(routes))
        infra = [r for r in rows if r.status == "ERROR"]
        self.assertTrue(infra)
        for r in infra:
            self.assertRegex(r.detail, r"'[A-Z][A-Za-z ]+: read'", r.id)
        self.assertFalse([r for r in rows if r.status == "FAIL" and "403" in r.detail])
        d = {r.id: r.detail for r in rows}
        self.assertIn("Variables: read", next(v for k, v in d.items() if k.startswith("variables.")))
        self.assertIn("Administration: read", d["security.dependabot_alerts"])

    def test_permission_for(self):
        self.assertEqual(V.permission_for("repos/o/r/actions/variables/X"), "Variables: read")
        self.assertEqual(V.permission_for("repos/o/r/secret-scanning/alerts"), "Secret scanning alerts: read")
        self.assertEqual(V.permission_for("repos/o/r/dependabot/alerts"), "Dependabot alerts: read")
        self.assertEqual(V.permission_for("repos/o/r/rulesets/7"), "Administration: read")
        self.assertEqual(V.permission_for("repos/o/r"), "Metadata: read")

    def test_summarise_rules(self):
        R = V.Row
        self.assertEqual(V.summarise([])["status"], "ERROR")
        self.assertEqual(V.summarise([R("a", "SKIPPED", "")])["reason"], "no_checks")
        self.assertEqual(V.summarise([R("a", "PASS", ""), R("b", "ERROR", "")])["exit"], 2)
        self.assertEqual(V.summarise([R("a", "FAIL", ""), R("b", "ERROR", "")])["exit"], 1)

    def test_result_file_contract(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "r" / "GH-BASELINE.result"
            V.write_result(p, "GH-BASELINE", "ERROR", "check_started")
            text = p.read_text()
            self.assertIn("STATUS=ERROR", text)
            self.assertIn("REASON=check_started", text)
            V.write_result(p, "GH-BASELINE", "PASS", "ok", passed=3, total=4)
            self.assertIn("STATUS=ERROR", p.read_text())   # PASS refused
            V.write_result(p, "GH-BASELINE", "PASS", "ok", passed=0, total=0)
            self.assertIn("STATUS=ERROR", p.read_text())
            V.write_result(p, "GH-BASELINE", "PASS", "ok", passed=4, total=4)
            self.assertIn("STATUS=PASS", p.read_text())
            for key in ("CHECK_ID", "PASSED", "TOTAL", "NEW_FINDINGS", "BACKLOG_FINDINGS", "RUN_ID", "COMMIT"):
                self.assertIn(f"{key}=", p.read_text())


class TwoFactorTests(unittest.TestCase):
    """access.two_factor_required (3.3.0): org PASS/FAIL/ERROR; personal account NOT_CONFIGURED, never PASS."""

    def cfg(self, **over):
        return base_cfg(tier="ghas", plan="enterprise", **over)

    def row(self, rows):
        return next(r for r in rows if r.id == "access.two_factor_required")

    def test_org_requires_two_factor_passes(self):
        cfg = self.cfg()
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(compliant_routes(cfg)))
        self.assertEqual(self.row(rows).status, V.PASS)

    def test_org_without_two_factor_fails(self):
        cfg = self.cfg()
        routes = compliant_routes(cfg)
        routes["orgs/o"] = Response(200, {"login": "o", "two_factor_requirement_enabled": False})
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(routes))
        self.assertEqual(self.row(rows).status, V.FAIL)
        self.assertEqual(V.summarise(rows)["status"], "FAIL")

    def test_org_field_hidden_or_unreadable_is_error(self):
        """Non-owners get the org object without the field; 403 and 404 cannot be read either."""
        cfg = self.cfg()
        for resp in (Response(200, {"login": "o"}), Response(403, {"message": "Resource not accessible by integration"}),
                     Response(404, {"message": "Not Found"}), Response(0, None, "gh api failed")):
            routes = compliant_routes(cfg)
            routes["orgs/o"] = resp
            rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(routes))
            row = self.row(rows)
            self.assertEqual(row.status, V.ERROR, resp)
            self.assertIn("Administration: read", row.detail)
            self.assertNotEqual(V.summarise(rows)["status"], "PASS")

    def test_personal_account_is_not_configured_never_pass(self):
        cfg = self.cfg()
        routes = compliant_routes(cfg)
        routes["repos/o/r"].data["owner"] = {"type": "User"}
        runner = FakeRunner(routes)
        rows, _ = V.run_verify(cfg, "o", "r", runner)
        row = self.row(rows)
        self.assertEqual(row.status, V.NOT_CONFIGURED)
        self.assertIn("personal account", row.detail)
        self.assertNotIn("orgs/o", runner.calls)
        s = V.summarise(rows)
        # The rest of the repo is compliant: the run may be green, but the row is not counted as a
        # pass and the reason says what was not checked.
        self.assertEqual(s["not_configured"], 1)  # self.cfg() is enterprise: env reviewers are checked
        self.assertEqual(s["passed"], s["total"])
        self.assertEqual(s["passed"], sum(1 for r in rows if r.status == V.PASS))
        self.assertIn("not_configured=1", s["reason"])
        report = V.render_report(rows, s, "o/r", None, "")
        self.assertIn("| `access.two_factor_required` | NOT_CONFIGURED |", report)

    def test_result_file_detail_names_the_not_configured_reason(self):
        import sys as _s
        cfg = self.cfg()
        routes = compliant_routes(cfg)
        routes["repos/o/r"].data["owner"] = {"type": "User"}
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(routes))
        rows.append(V.Row("labels", V.ERROR, "x"))
        d = V.result_detail(rows)
        self.assertIn("access.two_factor_required NOT_CONFIGURED: personal account: GitHub has no setting", d)
        self.assertIn("ERROR: labels", d)
        self.assertLessEqual(len(d), 400)
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "GH-BASELINE.result"
            s = V.summarise(rows)
            V.write_result(p, "GH-BASELINE", s["status"], s["reason"], s["passed"], s["total"], s["fails"], detail=d)
            _s.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))
            from harnesslib import result as R
            r = R.read(p)
            self.assertEqual(r.detail, d)

    def test_not_configured_alone_is_never_pass(self):
        s = V.summarise([V.Row("access.two_factor_required", V.NOT_CONFIGURED, "personal account")])
        self.assertEqual((s["status"], s["reason"]), ("ERROR", "no_checks"))

    def test_off_in_config_is_skipped(self):
        cfg = self.cfg(access={"require_two_factor": False})
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(compliant_routes(cfg)))
        self.assertEqual(self.row(rows).status, V.SKIPPED)

    def test_config_rejects_non_bool(self):
        with self.assertRaises(C.ConfigError):
            self.cfg(access={"require_two_factor": "yes"})


class GenerateTests(unittest.TestCase):
    def test_dependabot(self):
        text = G.dependabot_yml(base_cfg())
        # The harness's product template, not the 3.1.x shape built from [dependabot].
        self.assertIn(G.TEMPLATE.read_text(), text)
        self.assertIn("package-ecosystem: nuget", text)
        self.assertIn("npm-security-prod", text)
        self.assertIn('patterns: ["Abp*"]', text)

    def test_old_dependabot_section_is_ignored(self):
        cfg = base_cfg(dependabot={"open_pull_requests_limit": 10, "schedule_interval": "weekly"})
        self.assertEqual(G.dependabot_yml(cfg), G.dependabot_yml(base_cfg()))

    def test_shipped_baseline_has_no_dependabot_section_and_the_harness_labels(self):
        import tomllib
        raw = tomllib.loads(REPO_CONFIG.read_text())
        self.assertNotIn("dependabot", raw)
        names = {lab["name"] for lab in raw["labels"]["label"]}
        self.assertLessEqual({"security-update", "routine-update", "harness-release", "harness: warnings",
                              "harness-finding", "severity:critical", "severity:high", "kev"}, names)

    def test_codeowners_includes_config_path(self):
        text = G.codeowners(base_cfg())
        for p in ("/.github/", "/infra/", "/harness/", "/tools/repo-baseline/baseline.toml"):
            self.assertIn(p, text)
        self.assertIn("@org/sec", text)

    def test_codeowners_no_duplicate_when_folder_covered(self):
        cfg = base_cfg(codeowners={"owners": ["@o/s"], "paths": ["/tools/repo-baseline/"]})
        rules = [ln for ln in G.codeowners(cfg).splitlines() if ln and not ln.startswith("#")]
        self.assertEqual(rules, ["/.github/".ljust(40) + " @o/s", "/tools/repo-baseline/".ljust(40) + " @o/s"]
                         + [p.ljust(40) + " @o/s" for p, _ in SI.AGENT_LOCKED_PATTERNS])


if __name__ == "__main__":
    unittest.main()


# ------------------------------------------------------------------ apply path (fake gh, no network)

import io  # noqa: E402
from contextlib import redirect_stderr, redirect_stdout  # noqa: E402
from unittest import mock  # noqa: E402

from repobaseline import cli  # noqa: E402

CLEAN_TOML = """
tier = "ghas"
plan = "enterprise"
[environments.dev]
[environments.prod]
deploy_tag_patterns = ["v*"]
required_reviewers = ["alice", "bob"]
prevent_self_review = true
[codeowners]
owners = ["@org/sec"]
"""


class RecordingGh:
    """Stands in for GhRunner. Records writes; answers GETs like a fresh repo."""

    writes: list = []
    fail_on: str | None = None

    @staticmethod
    def live_branch_ruleset() -> dict:
        """The live ruleset id 7: what the clean config wants, so the diff has nothing weaker."""
        cfg = C.parse_config(__import__("tomllib").loads(CLEAN_TOML))
        return {"id": 7, **P.branch_ruleset_payload(cfg, P.Context("o", "r", "private", "enterprise", "ghas", "main"))}

    def __init__(self, allow_writes=False, timeout=60):
        self.allow_writes = allow_writes

    def get(self, path):
        if path == "repos/o/r":
            return Response(200, {"permissions": {"admin": True}, "visibility": "private",
                                  "default_branch": "main", "owner": {"type": "Organization"}})
        if path.startswith("users/"):
            return Response(200, {"id": {"users/alice": 11, "users/bob": 12}[path]})
        if path == "repos/o/r/rulesets/7":
            return Response(200, RecordingGh.live_branch_ruleset())
        if "rulesets" in path:
            return Response(200, [{"id": 7, "name": "baseline-default-branch", "source_type": "Repository"}])
        if path.startswith("repos/o/r/labels"):
            return Response(200, [{"name": "dependencies"}])  # a fresh repo has GitHub's defaults plus this
        return Response(404, {"message": "Not Found"})

    def send(self, method, path, body=None):
        if not self.allow_writes:
            raise WriteRefused(path)
        RecordingGh.writes.append((method, path, body))
        if RecordingGh.fail_on and RecordingGh.fail_on in path:
            return Response(422, {"message": "boom"})
        return Response(204)


class ApplyTests(unittest.TestCase):
    def setUp(self):
        RecordingGh.writes = []
        RecordingGh.fail_on = None
        self.tmp = tempfile.TemporaryDirectory()
        self.clean = Path(self.tmp.name) / "clean.toml"
        self.clean.write_text(CLEAN_TOML)

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, argv, tty=False, typed=""):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(cli, "GhRunner", RecordingGh), \
                mock.patch("sys.stdin.isatty", return_value=tty), \
                mock.patch("builtins.input", return_value=typed), \
                redirect_stdout(out), redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_dry_run_makes_no_calls(self):
        code, out, _ = self.run_cli(["--config", str(self.clean), "plan", "--repo", "o/r"])
        self.assertEqual(code, 0)
        self.assertEqual(RecordingGh.writes, [])
        self.assertIn("DRY RUN", out)

    def test_repo_is_required(self):
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
            cli.main(["--config", str(self.clean), "plan", "--apply"])

    def test_placeholders_block_apply(self):
        held = Path(self.tmp.name) / "held.toml"
        held.write_text(CLEAN_TOML.replace('"alice", "bob"', '"%s"' % C.PLACEHOLDER, 1))
        self.assertNotEqual(held.read_text(), CLEAN_TOML)
        code, _, err = self.run_cli(["--config", str(held), "plan", "--repo", "o/r", "--apply", "--yes"])
        self.assertEqual(code, 3)
        self.assertIn("placeholders", err)
        self.assertEqual(RecordingGh.writes, [])

    def test_no_tty_without_yes_refuses(self):
        code, _, _ = self.run_cli(["--config", str(self.clean), "plan", "--repo", "o/r", "--apply"])
        self.assertEqual(code, 3)
        self.assertEqual(RecordingGh.writes, [])

    def test_wrong_confirmation_refuses(self):
        code, _, _ = self.run_cli(["--config", str(self.clean), "plan", "--repo", "o/r", "--apply"],
                                  tty=True, typed="o/other")
        self.assertEqual(code, 3)
        self.assertEqual(RecordingGh.writes, [])

    def test_apply_order_and_idempotent_ruleset(self):
        code, _, err = self.run_cli(["--config", str(self.clean), "plan", "--repo", "o/r", "--apply"],
                                    tty=True, typed="o/r")
        self.assertEqual(code, 0, err)
        paths = [p for _, p, _ in RecordingGh.writes]
        idx = paths.index

        self.assertLess(idx("repos/o/r/vulnerability-alerts"), idx("repos/o/r/automated-security-fixes"))
        self.assertLess(idx("repos/o/r"), idx("repos/o/r/code-scanning/default-setup"))
        self.assertLess(idx("repos/o/r/environments/prod"),
                        idx("repos/o/r/environments/prod/deployment-branch-policies"))
        self.assertLess(idx("repos/o/r/actions/permissions"),
                        idx("repos/o/r/actions/permissions/selected-actions"))
        self.assertIn(("PUT", "repos/o/r/rulesets/7"), [(m, p) for m, p, _ in RecordingGh.writes])
        prod = next(b for m, p, b in RecordingGh.writes if p == "repos/o/r/environments/prod")
        self.assertEqual([r["id"] for r in prod["reviewers"]], [11, 12])
        self.assertFalse(any(m in ("GET", "DELETE") for m, _, _ in RecordingGh.writes))
        labels = [b["name"] for m, p, b in RecordingGh.writes if p == "repos/o/r/labels"]
        self.assertTrue(labels)
        self.assertNotIn("dependencies", labels)  # exists already: not created again

    def test_failed_write_stops(self):
        RecordingGh.fail_on = "automated-security-fixes"
        code, _, err = self.run_cli(["--config", str(self.clean), "plan", "--repo", "o/r", "--apply", "--yes"])
        self.assertEqual(code, 1)
        self.assertIn("Stopped", err)
        self.assertEqual(RecordingGh.writes[-1][1], "repos/o/r/automated-security-fixes")
        self.assertEqual(len(RecordingGh.writes), 6)  # allow_auto_merge, two tier variables, gate branches, alerts, security fixes

    def test_code_security_switch(self):
        cfg = base_cfg()
        sa = P.security_and_analysis_payload(cfg, ctx(tier="ghas"))["security_and_analysis"]
        self.assertEqual(sa["code_security"], {"status": "enabled"})
        pub = P.security_and_analysis_payload(cfg, ctx(tier="ghas", visibility="public"))
        self.assertNotIn("code_security", pub["security_and_analysis"])
        off = base_cfg(security={"code_scanning": "off"})
        self.assertNotIn("code_security",
                         P.security_and_analysis_payload(off, ctx(tier="ghas"))["security_and_analysis"])
