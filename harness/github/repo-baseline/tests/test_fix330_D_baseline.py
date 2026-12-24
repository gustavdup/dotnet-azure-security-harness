"""3.3.0 bucket D: the baseline floor (I8), full ruleset conditions (I7), the check source (M10),
delete_branch_on_merge, the v* tag ruleset with the admin bypass, the plan diff and apply refusals.

No network: gh is never called.
"""

from __future__ import annotations

import copy
import io
import sys
import tempfile
import tomllib
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from repobaseline import cli  # noqa: E402
from repobaseline import config as C  # noqa: E402
from repobaseline import init as I  # noqa: E402
from repobaseline import payloads as P  # noqa: E402
from repobaseline import planner as PL  # noqa: E402
from repobaseline import verify as V  # noqa: E402
from repobaseline.gh import Response, WriteRefused  # noqa: E402
from test_repo_baseline import FakeRunner, GraphqlFakeRunner, base_cfg, compliant_routes, ctx  # noqa: E402

TOOL = Path(__file__).resolve().parent.parent
SHIPPED = TOOL / "baseline.toml"
HARNESS_OWN = TOOL.parents[2] / ".harness" / "baseline.toml"
SINGLE = {"single_maintainer": True, "single_maintainer_reason": "one maintainer"}


def vcfg(**over):
    return base_cfg(tier="ghas", plan="enterprise", **over)


def status(rows, rid):
    return next(r for r in rows if r.id == rid).status


def detail(rows, rid):
    return next(r for r in rows if r.id == rid).detail


class FloorConfigTests(unittest.TestCase):
    """I8: validate refuses every weakened floor value."""

    def test_each_weakened_value_is_refused(self):
        for over in ({"branch_ruleset": {"required_status_checks": []}},
                     {"branch_ruleset": {"required_status_checks": ["verdict"]}},
                     {"branch_ruleset": {"status_checks_integration_id": 0}},     # M10
                     {"branch_ruleset": {"status_checks_integration_id": 1}},
                     {"branch_ruleset": {"required_approvals": 0}},
                     {"branch_ruleset": {"require_code_owner_review": False}},
                     {"branch_ruleset": {"dismiss_stale_reviews": False}},
                     {"branch_ruleset": {"block_force_push": False}},
                     {"branch_ruleset": {"block_deletion": False}},
                     {"tag_ruleset": {"block_update": False}},
                     {"tag_ruleset": {"block_deletion": False}}):
            with self.subTest(over=over), self.assertRaises(C.ConfigError) as cm:
                base_cfg(**over)
            self.assertIn("floor", str(cm.exception))

    def test_single_maintainer_needs_a_reason(self):
        with self.assertRaises(C.ConfigError) as cm:
            base_cfg(branch_ruleset={"required_approvals": 0, "single_maintainer": True})
        self.assertIn("single_maintainer_reason", str(cm.exception))
        with self.assertRaises(C.ConfigError):
            base_cfg(branch_ruleset={"required_approvals": 0, "single_maintainer": True,
                                     "single_maintainer_reason": "   "})

    def test_single_maintainer_lowers_only_approvals_and_code_owner_review(self):
        cfg = base_cfg(branch_ruleset={"required_approvals": 0, "require_code_owner_review": False, **SINGLE})
        self.assertIn("one maintainer", C.single_maintainer_gap(cfg))
        for over in ({"required_status_checks": []}, {"status_checks_integration_id": 0},
                     {"block_force_push": False}, {"dismiss_stale_reviews": False}):
            with self.subTest(over=over), self.assertRaises(C.ConfigError):
                base_cfg(branch_ruleset={"required_approvals": 0, **SINGLE, **over})

    def test_no_gap_when_the_floor_is_met(self):
        self.assertEqual(C.single_maintainer_gap(base_cfg(branch_ruleset=SINGLE)), "")

    def test_both_shipped_configs_load(self):
        shipped = C.load_config(SHIPPED)
        self.assertNotIn("single_maintainer", tomllib.loads(SHIPPED.read_text())["branch_ruleset"])
        self.assertTrue(shipped["repo"]["delete_branch_on_merge"])
        # 3.3.1 item 15: product repos restrict release-tag creation to a repo admin by default.
        self.assertTrue(shipped["tag_ruleset"]["restrict_creation"] and shipped["tag_ruleset"]["admin_bypass"])
        own = C.load_config(HARNESS_OWN)
        # 4.0.0-beta.5 (B5E): one recorded code owner with the review-ruleset bypass replaces single_maintainer.
        self.assertFalse(own["branch_ruleset"]["single_maintainer"])
        self.assertEqual(C.review_bypass_owner(own), C.code_owner_logins(own)[0])
        self.assertTrue(own["tag_ruleset"]["restrict_creation"] and own["tag_ruleset"]["admin_bypass"])
        self.assertEqual(own["branch_ruleset"]["status_checks_integration_id"], C.GITHUB_ACTIONS_APP_ID)
        rel = own["environments"]["harness-release"]
        self.assertEqual((rel["deploy_from"], rel["deploy_tag_patterns"]), ("default_branch", []))
        self.assertTrue(rel["required_reviewers"])


class TagRulesetTests(unittest.TestCase):
    def test_admin_bypass_only_on_the_creation_ruleset(self):
        # 3.3.0 final round (R2-I4): the bypass covers creation only; update and deletion have none.
        cfg = base_cfg(tag_ruleset={"restrict_creation": True, "admin_bypass": True})
        tag, creation = P.tag_ruleset_payload(cfg), P.tag_creation_ruleset_payload(cfg)
        self.assertEqual(tag["bypass_actors"], [])
        self.assertEqual([r["type"] for r in tag["rules"]], ["update", "deletion", "non_fast_forward"])
        self.assertEqual(creation["bypass_actors"], [{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}])
        self.assertEqual([r["type"] for r in creation["rules"]], ["creation"])
        self.assertEqual(P.branch_ruleset_payload(cfg)["bypass_actors"], [])
        self.assertIsNone(P.tag_creation_ruleset_payload(base_cfg(tag_ruleset={"restrict_creation": False})))


class VerifyFloorTests(unittest.TestCase):
    """I7, I8 and M10 in verify."""

    def run_rows(self, cfg, mutate=None):
        routes = compliant_routes(cfg)
        if mutate:
            mutate(routes)
        return V.run_verify(cfg, "o", "r", FakeRunner(routes))[0]

    def test_compliant_has_floor_pass(self):
        rows = self.run_rows(vcfg())
        self.assertEqual(status(rows, "ruleset.branch.floor"), V.PASS)
        self.assertEqual(status(rows, "ruleset.branch.floor.approvals"), V.PASS)
        self.assertEqual(status(rows, "repo.delete_branch_on_merge"), V.PASS)
        self.assertEqual(V.summarise(rows)["status"], V.PASS)

    def test_default_branch_excluded_fails(self):
        """I7: include unchanged, the default branch excluded: the ruleset applies to nothing."""
        def m(r):
            r["repos/o/r/rulesets/1"].data["conditions"]["ref_name"]["exclude"] = ["refs/heads/main"]
        rows = self.run_rows(vcfg(), m)
        self.assertEqual(status(rows, "ruleset.branch.conditions"), V.FAIL)
        self.assertIn("exclude=['refs/heads/main']", detail(rows, "ruleset.branch.conditions"))
        self.assertEqual(status(rows, "ruleset.branch.floor"), V.FAIL)
        self.assertEqual(V.summarise(rows)["status"], V.FAIL)

    def test_wildcard_exclude_and_extra_condition_fail(self):
        def m(r):
            r["repos/o/r/rulesets/1"].data["conditions"]["ref_name"]["exclude"] = ["refs/heads/*"]
            r["repos/o/r/rulesets/2"].data["conditions"]["repository_name"] = {"include": ["other"], "exclude": []}
        rows = self.run_rows(vcfg(), m)
        self.assertEqual(status(rows, "ruleset.branch.conditions"), V.FAIL)
        self.assertEqual(status(rows, "ruleset.tag.conditions"), V.FAIL)
        self.assertIn("other conditions", detail(rows, "ruleset.tag.conditions"))

    def test_tag_exclude_fails(self):
        def m(r):
            r["repos/o/r/rulesets/2"].data["conditions"]["ref_name"]["exclude"] = ["refs/tags/v1*"]
        self.assertEqual(status(self.run_rows(vcfg(), m), "ruleset.tag.conditions"), V.FAIL)

    def test_floor_ignores_a_weakened_config(self):
        """I8: a config that lost "Final verdict" (bypassing validate) and a live ruleset that matches
        it: the config rows pass, the floor row fails."""
        cfg = vcfg()
        weak = copy.deepcopy(cfg)
        weak["branch_ruleset"]["required_status_checks"] = []
        weak["branch_ruleset"]["required_approvals"] = 0
        routes = compliant_routes(cfg)
        live = P.branch_ruleset_payload(cfg, ctx(tier="ghas", plan="enterprise"))
        live["rules"] = [r for r in live["rules"] if r["type"] != "required_status_checks"]
        live["rules"][0]["parameters"]["required_approving_review_count"] = 0
        routes["repos/o/r/rulesets/1"] = Response(200, live)
        # 4.0.0-beta.5 (B5E): the approvals are in the review ruleset; weaken it too.
        routes["repos/o/r/rulesets/4"].data["rules"][0]["parameters"]["required_approving_review_count"] = 0
        rows = V.run_verify(weak, "o", "r", FakeRunner(routes))[0]
        self.assertEqual(status(rows, "ruleset.branch.floor"), V.FAIL)
        self.assertIn("Final verdict", detail(rows, "ruleset.branch.floor"))
        self.assertEqual(status(rows, "ruleset.branch.floor.approvals"), V.FAIL)
        self.assertEqual(V.summarise(rows)["status"], V.FAIL)

    def test_unbound_check_fails_m10(self):
        def m(r):
            for rule in r["repos/o/r/rulesets/1"].data["rules"]:
                if rule["type"] == "required_status_checks":
                    rule["parameters"]["required_status_checks"] = [{"context": "Final verdict"}]
        rows = self.run_rows(vcfg(), m)
        self.assertEqual(status(rows, "ruleset.branch.required_status_checks"), V.FAIL)
        self.assertEqual(status(rows, "ruleset.branch.floor"), V.FAIL)

    def test_branch_bypass_fails_floor(self):
        def m(r):
            r["repos/o/r/rulesets/1"].data["bypass_actors"] = [dict(P.ADMIN_BYPASS)]
        rows = self.run_rows(vcfg(), m)
        self.assertEqual(status(rows, "ruleset.branch.bypass"), V.FAIL)
        self.assertEqual(status(rows, "ruleset.branch.floor"), V.FAIL)

    def test_evaluate_mode_and_missing_force_push_fail_floor(self):
        def m(r):
            d = r["repos/o/r/rulesets/1"].data
            d["enforcement"] = "evaluate"
            d["rules"] = [x for x in d["rules"] if x["type"] != "non_fast_forward"]
        rows = self.run_rows(vcfg(), m)
        self.assertIn("enforcement=evaluate", detail(rows, "ruleset.branch.floor"))
        self.assertIn("force pushes not blocked", detail(rows, "ruleset.branch.floor"))

    def test_missing_ruleset_fails_floor(self):
        def m(r):
            r["repos/o/r/rulesets?includes_parents=false&per_page=100"].data.pop(0)
        rows = self.run_rows(vcfg(), m)
        self.assertEqual(status(rows, "ruleset.branch.floor"), V.FAIL)

    def test_single_maintainer_is_not_configured_never_pass(self):
        cfg = vcfg(branch_ruleset={"required_approvals": 0, "require_code_owner_review": False, **SINGLE})
        rows = self.run_rows(cfg)
        self.assertEqual(status(rows, "ruleset.branch.floor.approvals"), V.NOT_CONFIGURED)
        self.assertIn("one maintainer", detail(rows, "ruleset.branch.floor.approvals"))
        s = V.summarise(rows)
        self.assertEqual(s["status"], V.PASS)
        self.assertIn("not_configured=1", s["reason"])
        self.assertIn("ruleset.branch.floor.approvals NOT_CONFIGURED", V.result_detail(rows))

    def test_tag_admin_bypass_matches_exactly(self):
        cfg = vcfg(tag_ruleset={"restrict_creation": True, "admin_bypass": True})
        self.assertEqual(status(self.run_rows(cfg), "ruleset.tag_creation.bypass"), V.PASS)
        self.assertEqual(status(self.run_rows(cfg), "ruleset.tag.bypass"), V.PASS)

        def extra(r):
            r["repos/o/r/rulesets/3"].data["bypass_actors"].append(
                {"actor_id": 1, "actor_type": "Integration", "bypass_mode": "always"})
        self.assertEqual(status(self.run_rows(cfg, extra), "ruleset.tag_creation.bypass"), V.FAIL)

        def none(r):
            r["repos/o/r/rulesets/3"].data["bypass_actors"] = []
        self.assertEqual(status(self.run_rows(cfg, none), "ruleset.tag_creation.bypass"), V.FAIL)

        def pull_request_mode(r):
            r["repos/o/r/rulesets/3"].data["bypass_actors"][0]["bypass_mode"] = "pull_request"
        self.assertEqual(status(self.run_rows(cfg, pull_request_mode), "ruleset.tag_creation.bypass"), V.FAIL)

    def test_delete_branch_on_merge(self):
        def off(r):
            r["repos/o/r"].data["delete_branch_on_merge"] = False
        self.assertEqual(status(self.run_rows(vcfg(), off), "repo.delete_branch_on_merge"), V.FAIL)

        def hidden(r):
            r["repos/o/r"].data.pop("delete_branch_on_merge")
        self.assertEqual(status(self.run_rows(vcfg(), hidden), "repo.delete_branch_on_merge"), V.ERROR)
        cfg = vcfg()
        routes = compliant_routes(cfg)
        routes["repos/o/r"].data.pop("delete_branch_on_merge")
        rows = V.run_verify(cfg, "o", "r", GraphqlFakeRunner(
            routes, Response(200, {"data": {"repository": {"deleteBranchOnMerge": True}}})))[0]
        self.assertEqual(status(rows, "repo.delete_branch_on_merge"), V.PASS)

    def test_env_reviewers_without_the_plan_are_not_configured(self):
        cfg = base_cfg(tier="ghas", plan="team")
        rows = self.run_rows(cfg)
        for s in ("reviewers", "prevent_self_review", "wait_timer"):
            self.assertEqual(status(rows, f"env.prod.{s}"), V.NOT_CONFIGURED)
        self.assertIn("Enterprise", detail(rows, "env.prod.reviewers"))


class PlanDiffTests(unittest.TestCase):
    def desired(self, cfg=None):
        return P.branch_ruleset_payload(cfg or base_cfg(), ctx())

    def test_no_live_ruleset_creates(self):
        diff, weaker, unknown, body = PL.ruleset_diff(self.desired(), None)
        self.assertEqual((weaker, unknown), ([], []))
        self.assertIn("creates ruleset", diff[0])

    def test_identical_has_no_diff(self):
        d = self.desired()
        self.assertEqual(PL.ruleset_diff(d, copy.deepcopy(d))[:3], ([], [], []))

    def test_unknown_rule_reported(self):
        live = self.desired()
        live["rules"].append({"type": "merge_queue", "parameters": {}})
        diff, weaker, unknown, body = PL.ruleset_diff(self.desired(), live)
        self.assertEqual(unknown, ["merge_queue"])
        self.assertTrue(any("removes rule merge_queue" in d for d in diff))
        self.assertNotIn("merge_queue", [r["type"] for r in body["rules"]])

    def test_weaker_changes_flagged(self):
        # 4.0.0-beta.5 (B5E): the approvals live in the review ruleset.
        desired = P.review_ruleset_payload(base_cfg(), ctx())
        live = copy.deepcopy(desired)
        live["rules"][0]["parameters"]["required_approving_review_count"] = 2
        live["rules"].append({"type": "required_signatures"})
        live["bypass_actors"] = []
        diff, weaker, unknown, _ = PL.ruleset_diff(desired, live)
        self.assertTrue(any("required_approving_review_count 2 -> 1" in w for w in weaker))
        self.assertTrue(any("removes rule required_signatures" in w for w in weaker))
        self.assertEqual(unknown, [])

    def test_adding_a_bypass_is_weaker(self):
        cfg = base_cfg(tag_ruleset={"restrict_creation": True, "admin_bypass": True})
        live = P.tag_creation_ruleset_payload(base_cfg(tag_ruleset={"restrict_creation": True, "admin_bypass": False}))
        diff, weaker, _, _ = PL.ruleset_diff(P.tag_creation_ruleset_payload(cfg), live)
        self.assertTrue(any("adds bypass actor" in w for w in weaker))

    def test_unmanaged_live_parameters_are_kept(self):
        live = self.desired()
        live["rules"][0]["parameters"]["require_extra_approval_for_unattributed_changes"] = True
        live["rules"][0]["parameters"]["required_reviewers"] = []
        _, weaker, _, body = PL.ruleset_diff(self.desired(), live)
        self.assertEqual(weaker, [])
        params = body["rules"][0]["parameters"]
        self.assertIs(params["require_extra_approval_for_unattributed_changes"], True)
        self.assertEqual(params["required_reviewers"], [])

    def test_plan_renders_diff_and_repo_patch(self):
        cfg = base_cfg()
        live = self.desired(cfg)
        live["rules"].append({"type": "merge_queue", "parameters": {}})
        ex = PL.Existing(rulesets={"baseline-default-branch": 9}, ruleset_detail={"baseline-default-branch": live})
        steps = PL.build_plan(cfg, ctx(), ex)
        text = PL.render_plan(steps, ctx(), cfg)
        self.assertIn("UNKNOWN RULE: live rule 'merge_queue'", text)
        repo = next(s for s in steps if s.path == "repos/o/r" and s.method == "PATCH")
        self.assertIs(repo.body["delete_branch_on_merge"], True)


CLEAN = """
tier = "ghas"
plan = "enterprise"
[environments.dev]
[codeowners]
owners = ["@org/sec"]
"""


class LiveGh:
    """GhRunner stand-in: a repo whose default-branch ruleset is `live`. Records writes."""

    live: dict = {}
    writes: list = []

    def __init__(self, allow_writes=False, timeout=60):
        self.allow_writes = allow_writes

    def get(self, path):
        if path == "repos/o/r":
            return Response(200, {"permissions": {"admin": True}, "visibility": "private",
                                  "default_branch": "main", "owner": {"type": "Organization"}})
        if path == "repos/o/r/rulesets/7":
            return Response(200, copy.deepcopy(LiveGh.live))
        if path.startswith("repos/o/r/rulesets"):
            return Response(200, [{"id": 7, "name": "baseline-default-branch", "source_type": "Repository"}])
        if path.startswith("repos/o/r/labels"):
            return Response(200, [])
        return Response(404, {"message": "Not Found"})

    def send(self, method, path, body=None):
        if not self.allow_writes:
            raise WriteRefused(path)
        LiveGh.writes.append((method, path, body))
        return Response(200)


class ApplyRefusalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conf = Path(self.tmp.name) / "b.toml"
        self.conf.write_text(CLEAN)
        cfg = C.load_config(self.conf)
        LiveGh.live = {"id": 7, **P.branch_ruleset_payload(cfg, P.Context("o", "r", "private", "enterprise", "ghas", "main"))}
        LiveGh.writes = []

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *extra):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(cli, "GhRunner", LiveGh), redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["--config", str(self.conf), "plan", "--repo", "o/r", "--apply", "--yes", *extra])
        return code, out.getvalue(), err.getvalue()

    def test_unchanged_applies(self):
        code, _, err = self.run_cli()
        self.assertEqual(code, 0, err)
        self.assertIn(("PUT", "repos/o/r/rulesets/7"), [(m, p) for m, p, _ in LiveGh.writes])

    def test_unknown_rule_refused_then_opt_in(self):
        LiveGh.live["rules"].append({"type": "merge_queue", "parameters": {}})
        code, _, err = self.run_cli()
        self.assertEqual(code, 3)
        self.assertIn("merge_queue", err)
        self.assertEqual(LiveGh.writes, [])
        code, _, err = self.run_cli("--drop-unknown-rules")
        self.assertEqual(code, 0, err)

    def test_weaker_refused_then_opt_in(self):
        LiveGh.live["rules"][0]["parameters"]["required_approving_review_count"] = 3
        code, out, err = self.run_cli()
        self.assertEqual(code, 3)
        self.assertIn("weaker", err)
        # 4.0.0-beta.5 (B5E): the approvals move to the review ruleset (1): weaker than the live 3.
        self.assertIn("diff: pull_request.required_approving_review_count 3 -> 0", out)
        self.assertIn("required_approving_review_count 3 -> 1 (now in R-review)", err)
        self.assertEqual(LiveGh.writes, [])
        code, _, err = self.run_cli("--allow-weaker")
        self.assertEqual(code, 0, err)

    def test_floor_cannot_be_configured_away(self):
        self.conf.write_text(CLEAN + '\n[branch_ruleset]\nrequired_status_checks = []\n')
        code, _, err = self.run_cli("--allow-weaker", "--drop-unknown-rules")
        self.assertEqual(code, 3)
        self.assertIn("Final verdict", err)
        self.assertEqual(LiveGh.writes, [])


class VerifyConfigBelowFloorTests(unittest.TestCase):
    """A committed baseline below the floor makes GH-BASELINE FAIL, not ERROR check_started."""

    def run_verify_cli(self, text):
        with tempfile.TemporaryDirectory() as t:
            conf, res = Path(t) / "b.toml", Path(t) / "GH-BASELINE.result"
            conf.write_text(text)
            res.write_text("CHECK_ID=GH-BASELINE\nSTATUS=ERROR\nREASON=check_started\n")
            with mock.patch.object(cli, "GhRunner", LiveGh), redirect_stdout(io.StringIO()), \
                    redirect_stderr(io.StringIO()):
                code = cli.main(["--config", str(conf), "verify", "--repo", "o/r", "--result-file", str(res)])
            return code, res.read_text()

    def test_floor_config_writes_fail(self):
        code, body = self.run_verify_cli(CLEAN + '\n[branch_ruleset]\nstatus_checks_integration_id = 0\n')
        self.assertEqual(code, 3)
        self.assertIn("STATUS=FAIL", body)
        self.assertIn("REASON=config_below_floor", body)
        self.assertIn("15368", body)

    def test_other_config_errors_stay_error(self):
        code, body = self.run_verify_cli(CLEAN.replace('tier = "ghas"', 'tier = "gold"'))
        self.assertEqual(code, 3)
        self.assertIn("STATUS=ERROR", body)


class InitFloorTests(unittest.TestCase):
    def test_code_owner_review_off_needs_test_repo(self):
        base = {"dev_lead": "lead", "code_owners": ["lead"], "security_owner": "@acme/sec", "prod_reviewers": ["a", "b"], "plan": "enterprise"}
        with self.assertRaises(I.InitError) as cm:
            I.from_mapping({**base, "require_code_owner_review": False})
        self.assertIn("floor", str(cm.exception))
        I.from_mapping({**base, "require_code_owner_review": False, "test_repo": True})

    def test_test_repo_writes_the_escape(self):
        a = I.validate(I.Answers(dev_lead="@lead", code_owners=["lead"], security_owner="@lead", required_approvals=0,
                      require_code_owner_review=False, require_last_push_approval=False,
                      prod_reviewers=["@lead"], prevent_self_review=False, test_repo=True))
        text = I.baseline_text(SHIPPED.read_text(), a, "public", ".harness")
        cfg = C.parse_config(tomllib.loads(text))
        self.assertTrue(cfg["branch_ruleset"]["single_maintainer"])
        self.assertTrue(cfg["branch_ruleset"]["single_maintainer_reason"])


if __name__ == "__main__":
    unittest.main()


class DependabotSectionRefusedTests(unittest.TestCase):
    """3.3.0 fix G (L2): a [dependabot] section (removed in 3.2.0) is refused, never silently ignored."""

    def test_dependabot_section_is_refused(self):
        import tempfile
        from repobaseline import config as C
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "baseline.toml"
            p.write_text("[dependabot]\nschedule_interval = \"weekly\"\n")
            with self.assertRaises(C.ConfigError) as cm:
                C.load_config(p)
            self.assertIn("[dependabot] section was removed", str(cm.exception))
