"""3.3.1 group B: ruleset target (R2-331-1), environment admin bypass (R2-331-4), the codeowners
floor over the whole settings folder and the init block for the solution and the security test
projects (G4), plain words for the Team-plan reason (item 11), restrict_creation on by default
(item 15).

No network: gh is never called.
"""

from __future__ import annotations

import base64
import copy
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from repobaseline import config as C  # noqa: E402
from repobaseline import init as I  # noqa: E402
from repobaseline import payloads as P  # noqa: E402
from repobaseline import planner as PL  # noqa: E402
from repobaseline import selfimprove as SI  # noqa: E402
from repobaseline import verify as V  # noqa: E402
from repobaseline.gh import Response  # noqa: E402
from test_repo_baseline import FakeRunner, base_cfg, compliant_routes, ctx  # noqa: E402

TOOL = Path(__file__).resolve().parent.parent
SHIPPED = TOOL / "baseline.toml"
B = "repos/o/r"


def vcfg(**over):
    return base_cfg(tier="ghas", plan="enterprise", **over)


def rows_for(cfg, mutate=None):
    routes = compliant_routes(cfg)
    if mutate:
        mutate(routes)
    return V.run_verify(cfg, "o", "r", FakeRunner(routes))[0]


def row(rows, rid):
    return next(r for r in rows if r.id == rid)


class RulesetTargetTests(unittest.TestCase):
    """R2-331-1: a ruleset is found by name; its target must match too."""

    def test_compliant_targets_pass(self):
        rows = rows_for(vcfg())
        for rid in ("ruleset.branch.target", "ruleset.tag.target", "ruleset.tag_creation.target",
                    "ruleset.branch.floor", "ruleset.tag.floor"):
            self.assertEqual(row(rows, rid).status, V.PASS, rid)

    def test_tag_ruleset_with_branch_target_fails(self):
        rows = rows_for(vcfg(), lambda r: r[f"{B}/rulesets/2"].data.__setitem__("target", "branch"))
        self.assertEqual(row(rows, "ruleset.tag.target").status, V.FAIL)
        self.assertIn("want tag", row(rows, "ruleset.tag.target").detail)
        self.assertEqual(row(rows, "ruleset.tag.floor").status, V.FAIL)
        self.assertIn("target=branch", row(rows, "ruleset.tag.floor").detail)
        self.assertEqual(V.summarise(rows)["status"], V.FAIL)

    def test_creation_ruleset_with_branch_target_fails(self):
        rows = rows_for(vcfg(), lambda r: r[f"{B}/rulesets/3"].data.__setitem__("target", "branch"))
        self.assertEqual(row(rows, "ruleset.tag_creation.target").status, V.FAIL)

    def test_branch_ruleset_with_push_target_fails_the_floor(self):
        rows = rows_for(vcfg(), lambda r: r[f"{B}/rulesets/1"].data.__setitem__("target", "push"))
        self.assertEqual(row(rows, "ruleset.branch.target").status, V.FAIL)
        self.assertEqual(row(rows, "ruleset.branch.floor").status, V.FAIL)
        self.assertIn("target=push", row(rows, "ruleset.branch.floor").detail)

    def test_missing_target_is_not_a_pass(self):
        rows = rows_for(vcfg(), lambda r: r[f"{B}/rulesets/2"].data.pop("target"))
        self.assertEqual(row(rows, "ruleset.tag.target").status, V.FAIL)
        self.assertEqual(row(rows, "ruleset.tag.floor").status, V.FAIL)

    def test_ruleset_detail_unreadable_errors_the_target_row(self):
        rows = rows_for(vcfg(), lambda r: r.__setitem__(f"{B}/rulesets/2", Response(500, {"message": "x"})))
        self.assertEqual(row(rows, "ruleset.tag.target").status, V.ERROR)

    def test_plan_diff_marks_a_target_change_weaker(self):
        desired = P.tag_ruleset_payload(base_cfg())
        live = {**copy.deepcopy(desired), "target": "branch"}
        diff, weaker, _, _ = PL.ruleset_diff(desired, live)
        self.assertTrue(any("target branch -> tag" in d for d in diff), diff)
        self.assertTrue(any(w.startswith("target branch -> tag") for w in weaker), weaker)

    def test_plan_diff_same_target_is_quiet(self):
        desired = P.tag_ruleset_payload(base_cfg())
        diff, weaker, _, _ = PL.ruleset_diff(desired, copy.deepcopy(desired))
        self.assertEqual((diff, weaker), ([], []))


class EnvironmentAdminBypassTests(unittest.TestCase):
    """R2-331-4 (decision 7): environments with reviewers send can_admins_bypass false; verify FAILs
    a live true."""

    def test_payload_with_reviewers_turns_admin_bypass_off(self):
        env = base_cfg()["environments"]["prod"]
        body = P.environment_payload(env, ctx(plan="enterprise"), {"alice": 1, "bob": 2})
        self.assertIs(body["can_admins_bypass"], False)

    def test_payload_without_reviewers_leaves_it_alone(self):
        env = base_cfg()["environments"]["dev"]
        self.assertNotIn("can_admins_bypass", P.environment_payload(env, ctx(plan="enterprise")))

    def test_payload_on_a_plan_without_reviewers_leaves_it_alone(self):
        env = base_cfg()["environments"]["prod"]
        self.assertNotIn("can_admins_bypass", P.environment_payload(env, ctx(plan="team")))

    def test_harness_own_release_environment_sends_false(self):
        own = C.load_config(TOOL.parents[2] / ".harness" / "baseline.toml")
        c = ctx(visibility="public", plan=own["plan"], tier=own["tier"])
        rel = own["environments"]["harness-release"]
        body = P.environment_payload(rel, c, {u: 1 for u in rel["required_reviewers"]})
        self.assertIs(body["can_admins_bypass"], False)

    def _prod(self, routes):
        return next(e for e in routes[f"{B}/environments?per_page=100"].data["environments"] if e["name"] == "prod")

    def test_live_true_fails(self):
        rows = rows_for(vcfg(), lambda r: self._prod(r).__setitem__("can_admins_bypass", True))
        self.assertEqual(row(rows, "env.prod.admin_bypass").status, V.FAIL)
        self.assertIn("can_admins_bypass=True", row(rows, "env.prod.admin_bypass").detail)
        self.assertEqual(V.summarise(rows)["status"], V.FAIL)

    def test_live_false_passes(self):
        self.assertEqual(row(rows_for(vcfg()), "env.prod.admin_bypass").status, V.PASS)

    def test_field_not_returned_is_error(self):
        rows = rows_for(vcfg(), lambda r: self._prod(r).pop("can_admins_bypass"))
        self.assertEqual(row(rows, "env.prod.admin_bypass").status, V.ERROR)

    def test_environment_without_reviewers_has_no_row(self):
        rows = rows_for(vcfg())
        self.assertFalse([r for r in rows if r.id == "env.dev.admin_bypass"])

    def test_plan_without_reviewers_is_not_configured(self):
        cfg = base_cfg(tier="ghas", plan="team")
        rows = rows_for(cfg)
        self.assertEqual(row(rows, "env.prod.admin_bypass").status, V.NOT_CONFIGURED)


class CodeownersFloorScopeTests(unittest.TestCase):
    """G4: codeowners.floor probes every file in the settings folder, not only the five exception
    and routing files."""

    def _with_codeowners(self, text):
        def m(r):
            r[f"{B}/contents/.github/CODEOWNERS?ref=main"] = Response(
                200, {"type": "file", "content": base64.b64encode(text.encode()).decode()})
        return m

    def test_only_the_five_file_lines_fails_naming_app_yml(self):
        cfg = vcfg()
        sdir = C.settings_dir_in_repo(cfg)
        text = "\n".join(["/.github/ @org/sec", f"/{cfg['config_path_in_repo']} @org/sec"]
                         + [f"/{sdir}/{n} @org/sec" for n in C.SETTINGS_FILES]) + "\n"
        r = row(rows_for(cfg, self._with_codeowners(text)), "codeowners.floor")
        self.assertEqual(r.status, V.FAIL)
        self.assertIn(f"{sdir}/app.yml", r.detail)
        self.assertIn(f"{sdir}/guard.yml", r.detail)
        self.assertIn(f"{sdir}/owners.yml", r.detail)
        self.assertIn(f"{sdir}/baselines/checkov.baseline.json", r.detail)

    def test_folder_line_passes(self):
        cfg = vcfg()
        sdir = C.settings_dir_in_repo(cfg)
        text = f"/.github/ @org/sec\n/{sdir}/ @org/sec\n" + SI.codeowners_lines("@org/sec")
        self.assertEqual(row(rows_for(cfg, self._with_codeowners(text)), "codeowners.floor").status, V.PASS)

    def test_init_block_satisfies_the_floor(self):
        cfg = vcfg(config_path_in_repo=".harness/baseline.toml")
        block = I.codeowners_block(I.from_mapping({"dev_lead": "lead", "code_owners": ["lead"], "security_owner": "@acme/sec",
                                                   "required_approvals": 1, "prod_reviewers": ["a", "b"],
                                                   "plan": "enterprise"}), ".harness")
        self.assertEqual(row(rows_for(cfg, self._with_codeowners(block)), "codeowners.floor").status, V.PASS)


def _answers(**over):
    d = {"dev_lead": "lead", "code_owners": ["lead"], "security_owner": "@acme/sec", "required_approvals": 1,
         "prod_reviewers": ["rel1", "@rel2"], "plan": "enterprise"}
    d.update(over)
    return I.from_mapping(d)


def _owner(block: str, path: str) -> list[str]:
    return V.codeowners_owner(block, path)


class InitBlockScopeTests(unittest.TestCase):
    """G4 and decision 3: the init block owns the solution and the security test projects."""

    def test_solution_files_are_owned(self):
        block = I.codeowners_block(_answers(), ".harness")
        for path in ("App.sln", "src/App.sln", "App.slnx"):
            self.assertEqual(sorted(_owner(block, path)), ["@acme/sec", "@lead"], path)

    def test_security_test_projects_owned_by_the_security_owner(self):
        block = I.codeowners_block(_answers(), ".harness")
        for path in ("test/App.SecurityTests/AuthTests.cs", "test/App.SecurityTests/App.SecurityTests.csproj",
                     "App.ProductionExposureTests/X.cs", "tests/deep/App.SecurityTests.csproj"):
            self.assertEqual(_owner(block, path), ["@acme/sec"], path)
        # An ordinary unit test project is not.
        self.assertEqual(_owner(block, "test/App.Tests/UnitTests.cs"), [])

    def test_settings_rows_still_last(self):
        block = I.codeowners_block(_answers(), ".harness")
        self.assertEqual(_owner(block, ".harness/suppressions.yml"), ["@acme/sec"])
        self.assertEqual(_owner(block, ".harness/app.yml"), ["@lead"])

    def _repo(self, app_yml: str | None) -> Path:
        d = Path(tempfile.mkdtemp())
        (d / ".harness").mkdir()
        if app_yml is not None:
            (d / ".harness" / "app.yml").write_text(app_yml, encoding="utf-8")
        return d

    def test_patterns_read_from_app_yml_block_list(self):
        root = self._repo('version: 1\nsecurity_test_projects:\n  - "*.SecTests"   # ours\n  - Api.Pentest\n'
                          'require_unit_tests: true\n')
        self.assertEqual(I.security_test_projects(root, ".harness"), ["*.SecTests", "Api.Pentest"])

    def test_patterns_read_from_app_yml_flow_list(self):
        root = self._repo('security_test_projects: ["*.SecTests", \'*.Exposure\']\n')
        self.assertEqual(I.security_test_projects(root, ".harness"), ["*.SecTests", "*.Exposure"])

    def test_defaults_without_app_yml_or_key(self):
        self.assertEqual(I.security_test_projects(self._repo(None), ".harness"), list(I.DEFAULT_SECURITY_TEST_PROJECTS))
        self.assertEqual(I.security_test_projects(self._repo("version: 1\n"), ".harness"),
                         list(I.DEFAULT_SECURITY_TEST_PROJECTS))

    def test_unsafe_pattern_refused(self):
        root = self._repo('security_test_projects:\n  - "a b @x"\n')
        with self.assertRaises(I.InitError):
            I.security_test_projects(root, ".harness")

    def test_custom_patterns_reach_the_block(self):
        block = I.codeowners_block(_answers(), ".harness", sec_tests=["*.SecTests"])
        self.assertEqual(_owner(block, "t/App.SecTests/A.cs"), ["@acme/sec"])
        self.assertEqual(_owner(block, "t/App.SecurityTests/A.cs"), [])


class RestrictCreationDefaultTests(unittest.TestCase):
    """Item 15 (decision 12c): restrict_creation is on by default for product repos."""

    def test_default_is_on_with_the_admin_bypass(self):
        cfg = base_cfg()
        self.assertTrue(cfg["tag_ruleset"]["restrict_creation"])
        self.assertTrue(cfg["tag_ruleset"]["admin_bypass"])
        self.assertEqual(P.tag_creation_ruleset_payload(cfg)["bypass_actors"], [P.ADMIN_BYPASS])

    def test_switching_creation_off_alone_still_loads(self):
        cfg = base_cfg(tag_ruleset={"restrict_creation": False})
        self.assertFalse(cfg["tag_ruleset"]["admin_bypass"])
        self.assertIsNone(P.tag_creation_ruleset_payload(cfg))

    def test_shipped_template_has_it_on(self):
        tr = tomllib.loads(SHIPPED.read_text(encoding="utf-8"))["tag_ruleset"]
        self.assertIs(tr["restrict_creation"], True)
        self.assertIs(tr["admin_bypass"], True)


class PlainWordsTests(unittest.TestCase):
    """Item 11: no internal planning labels in what the tool prints."""

    def test_no_plan_label(self):
        for f in [*(TOOL / "repobaseline").glob("*.py"), TOOL / "DRY-RUN-SAMPLE.md", TOOL / "VERIFY-SAMPLE.md"]:
            self.assertNotIn("PLAN D-2", f.read_text(encoding="utf-8"), f.name)


if __name__ == "__main__":
    unittest.main()
