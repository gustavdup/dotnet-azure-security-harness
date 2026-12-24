"""3.3.0 final round, bucket C, repo-baseline: R2-I1, I4, I5, I7, M1, M2, M3, M4, M10, D1, D4 and the
verify half of the no-Enterprise decision (C-19). No network: gh is never called."""

from __future__ import annotations

import copy
import datetime as dt
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from repobaseline import config as C  # noqa: E402
from repobaseline import init as I  # noqa: E402
from repobaseline import payloads as P  # noqa: E402
from repobaseline import planner as PL  # noqa: E402
from repobaseline import selfimprove as SI  # noqa: E402
from repobaseline import verify as V  # noqa: E402
from repobaseline.gh import Response  # noqa: E402
from test_repo_baseline import FakeRunner, base_cfg, codeowners_response, compliant_routes  # noqa: E402

ROOT = HERE.parents[3]
TOOL = HERE.parent
B = "repos/o/r"
CO = f"{B}/contents/.github/CODEOWNERS?ref=main"
ERRORS = f"{B}/codeowners/errors?ref=main"
WRITERS = f"{B}/collaborators?permission=push&per_page=100"
SINGLE = {"single_maintainer": True, "single_maintainer_reason": "one maintainer",
          "required_approvals": 0, "require_code_owner_review": False, "require_last_push_approval": False}


def run(cfg, mutate=None):
    routes = compliant_routes(cfg)
    if mutate:
        mutate(routes)
    return V.run_verify(cfg, "o", "r", FakeRunner(routes))[0]


def row(rows, rid):
    return next(r for r in rows if r.id == rid)


# --------------------------------------------------------------------------- C-01 (R2-I1)

class InitSettingsPathTests(unittest.TestCase):
    """init output (baseline plus CODEOWNERS block) through run_verify: codeowners.floor checks .harness/."""

    def init_cfg(self):
        a = I.from_mapping({"dev_lead": "lead", "code_owners": ["lead"], "security_owner": "@o/sec"})
        text = I.baseline_text((TOOL / "baseline.toml").read_text(), a, "private", ".harness")
        cfg = C.parse_config(tomllib.loads(text))
        return a, cfg

    def test_template_ships_no_settings_path(self):
        raw = tomllib.loads((TOOL / "baseline.toml").read_text())
        self.assertEqual(raw["settings_path_in_repo"], "")
        self.assertEqual(raw["config_path_in_repo"], ".harness/baseline.toml")

    def test_init_baseline_checks_dot_harness(self):
        a, cfg = self.init_cfg()
        self.assertEqual(cfg["settings_path_in_repo"], "")
        self.assertEqual(C.settings_dir_in_repo(cfg), ".harness")
        block = I.codeowners_block(a, ".harness")
        r = row(run(cfg, lambda rt: rt.__setitem__(CO, codeowners_response(block))), "codeowners.floor")
        self.assertEqual(r.status, V.PASS, r.detail)
        self.assertIn(".harness", r.detail)

    def test_unowned_dot_harness_file_fails_naming_it(self):
        a, cfg = self.init_cfg()
        block = I.codeowners_block(a, ".harness") + "/.harness/suppressions.yml\n"
        r = row(run(cfg, lambda rt: rt.__setitem__(CO, codeowners_response(block))), "codeowners.floor")
        self.assertEqual(r.status, V.FAIL)
        self.assertIn(".harness/suppressions.yml", r.detail)
        self.assertNotIn("harness/config", r.detail)


# --------------------------------------------------------------------------- C-02 (R2-I5)

class CodeownersBindingTests(unittest.TestCase):
    def test_pattern_shapes_follow_github(self):
        for pattern, path, want in [
            ("/.github/* @a", ".github/workflows/x.yml", []),   # files directly in .github/ only
            ("/.github/* @a", ".github/dependabot.yml", ["@a"]),
            ("docs/* @a", "docs/a/b.md", []),
            ("docs/* @a", "docs/a.md", ["@a"]),
            ("/.github/** @a", ".github/workflows/x.yml", ["@a"]),
            ("/.github/ @a", ".github/workflows/x.yml", ["@a"]),
            ("*.yml @a", ".github/workflows/x.yml", ["@a"]),
            ("/apps @a", "apps/x/y.cs", ["@a"]),
        ]:
            with self.subTest(pattern=pattern, path=path):
                self.assertEqual(V.codeowners_owner(pattern, path), want)

    def test_owner_must_be_a_login_team_or_email(self):
        for line, want in [("/.github/ nobody TODO", []), ("/.github/ @o/sec TODO", ["@o/sec"]),
                           ("/.github/ sec@example.invalid", ["sec@example.invalid"]), ("/.github/ @lead", ["@lead"])]:
            with self.subTest(line=line):
                self.assertEqual(V.codeowners_owner(line, ".github/workflows/x.yml"), want)

    def floor(self, text, errors=None):
        def m(rt):
            rt[CO] = codeowners_response(text)
            if errors is not None:
                rt[ERRORS] = errors
        return row(run(base_cfg(), m), "codeowners.floor")

    def test_star_or_plain_word_fails(self):
        full = "/.github/ @o/sec\n/tools/repo-baseline/ @o/sec\n" + SI.codeowners_lines("@o/sec")
        self.assertEqual(self.floor(full).status, V.PASS)
        self.assertEqual(self.floor(full.replace("/.github/ @o/sec", "/.github/* @o/sec")).status, V.FAIL)
        self.assertEqual(self.floor(full.replace("/.github/ @o/sec", "/.github/ nobody")).status, V.FAIL)

    def test_github_reported_error_fails(self):
        full = "/.github/ @o/sec\n/tools/repo-baseline/ @o/sec\n"
        r = self.floor(full, Response(200, {"errors": [{"line": 1, "kind": "Unknown owner", "source": "/.github/ @o/sec"}]}))
        self.assertEqual(r.status, V.FAIL)
        self.assertIn("Unknown owner", r.detail)

    def test_errors_unreadable_is_error(self):
        full = "/.github/ @o/sec\n/tools/repo-baseline/ @o/sec\n"
        r = self.floor(full, Response(403, {"message": "Resource not accessible by personal access token"}))
        self.assertEqual(r.status, V.ERROR)
        self.assertIn("Contents: read", r.detail)


# --------------------------------------------------------------------------- C-03 (R2-I7)

class SingleMaintainerWritersTests(unittest.TestCase):
    def cfg(self):
        return base_cfg(branch_ruleset=dict(SINGLE))

    def live_single(self, rt, writers):
        cfg = self.cfg()
        rt[f"{B}/rulesets/1"] = Response(200, copy.deepcopy(P.branch_ruleset_payload(cfg)))
        rt[WRITERS] = writers

    def rows(self, writers, co=None):
        def m(rt):
            self.live_single(rt, writers)
            if co is not None:
                rt[CO] = codeowners_response(co)
        return run(self.cfg(), m)

    def test_one_writer_is_not_configured(self):
        rows = self.rows(Response(200, [{"login": "me", "type": "User"}, {"login": "dependabot[bot]", "type": "Bot"}]))
        self.assertEqual(row(rows, "ruleset.branch.floor.approvals").status, V.NOT_CONFIGURED)

    def test_two_writers_fail(self):
        rows = self.rows(Response(200, [{"login": "me", "type": "User"}, {"login": "new", "type": "User"}]),
                         co="/.github/ @me\n")
        r = row(rows, "ruleset.branch.floor.approvals")
        self.assertEqual(r.status, V.FAIL)
        self.assertIn("2 people can write", r.detail)
        self.assertEqual(row(rows, "codeowners.floor").status, V.FAIL)   # the escape no longer covers it
        self.assertEqual(V.summarise(rows)["status"], V.FAIL)

    def test_unreadable_is_error(self):
        rows = self.rows(Response(403, {"message": "Resource not accessible by personal access token"}))
        self.assertEqual(row(rows, "ruleset.branch.floor.approvals").status, V.ERROR)

    def test_without_the_escape_nothing_is_read(self):
        runner = FakeRunner(compliant_routes(base_cfg()))
        V.run_verify(base_cfg(), "o", "r", runner)
        self.assertNotIn(WRITERS, runner.calls)


# --------------------------------------------------------------------------- C-04 lives in harness/tests

# --------------------------------------------------------------------------- C-05 (R2-I4)

class SplitTagRulesetTests(unittest.TestCase):
    def all_cfgs(self):
        for rc in (False, True):
            for ab in (False, True):
                if ab and not rc:
                    continue
                yield base_cfg(tag_ruleset={"restrict_creation": rc, "admin_bypass": ab})

    def test_no_ruleset_with_update_or_deletion_has_a_bypass(self):
        for cfg in self.all_cfgs():
            for body in (P.tag_ruleset_payload(cfg), P.tag_creation_ruleset_payload(cfg), P.branch_ruleset_payload(cfg)):
                if body is None:
                    continue
                types = {r["type"] for r in body["rules"]}
                if types & {"update", "deletion", "non_fast_forward"}:
                    self.assertEqual(body["bypass_actors"], [], body["name"])

    def test_admin_bypass_needs_restrict_creation(self):
        with self.assertRaises(C.ConfigError):
            base_cfg(tag_ruleset={"restrict_creation": False, "admin_bypass": True})

    def test_harness_repo_config_has_both_rulesets(self):
        cfg = C.load_config(ROOT / ".harness" / "baseline.toml")
        self.assertEqual(P.tag_ruleset_payload(cfg)["bypass_actors"], [])
        self.assertEqual(P.tag_creation_ruleset_payload(cfg)["bypass_actors"], [P.ADMIN_BYPASS])

    def test_plan_creates_creation_first_and_the_split_is_not_weaker(self):
        cfg = base_cfg(tag_ruleset={"restrict_creation": True, "admin_bypass": True})
        old = P.tag_ruleset_payload(cfg)
        old["bypass_actors"] = [dict(P.ADMIN_BYPASS)]
        old["rules"].append({"type": "creation"})                  # the 3.3.0 single tag ruleset
        ex = PL.Existing(rulesets={cfg["branch_ruleset"]["name"]: 1, cfg["tag_ruleset"]["name"]: 2},
                         ruleset_detail={cfg["branch_ruleset"]["name"]: P.branch_ruleset_payload(cfg),
                                         cfg["tag_ruleset"]["name"]: old})
        ctx = P.Context("o", "r", "private", "team", "free", "main", resolved=True, admin=True)
        steps = PL.build_plan(cfg, ctx, ex)
        whys = [s.why for s in steps]
        i_create = whys.index("Release-tag creation ruleset")
        i_tag = whys.index("Release-tag ruleset (no bypass)")
        self.assertLess(i_create, i_tag)
        self.assertEqual(steps[i_create].method, "POST")
        self.assertEqual(steps[i_tag].weaker, [])
        self.assertIn("removes rule creation", steps[i_tag].diff)
        self.assertEqual(steps[i_tag].body["bypass_actors"], [])

    def test_live_bypass_on_the_tag_ruleset_fails_the_floor(self):
        cfg = base_cfg()
        rows = run(cfg, lambda rt: rt[f"{B}/rulesets/2"].data.__setitem__("bypass_actors", [dict(P.ADMIN_BYPASS)]))
        self.assertEqual(row(rows, "ruleset.tag.floor").status, V.FAIL)
        self.assertEqual(row(run(cfg), "ruleset.tag.floor").status, V.PASS)


# --------------------------------------------------------------------------- C-06 (R2-M1)

class TagFloorTests(unittest.TestCase):
    def test_patterns_must_cover_v_tags(self):
        with self.assertRaises(C.ConfigError) as cm:
            base_cfg(tag_ruleset={"patterns": ["zzz-never*"]})
        self.assertIn("tag_ruleset.patterns", str(cm.exception))
        base_cfg(tag_ruleset={"patterns": ["v*", "release-*"]})       # wider is fine

    def test_live_include_or_exclude_fails(self):
        cfg = base_cfg()
        for label, cond in [("include", {"ref_name": {"include": ["refs/tags/zzz-never*"], "exclude": []}}),
                            ("exclude", {"ref_name": {"include": ["refs/tags/v*"], "exclude": ["refs/tags/v3*"]}}),
                            ("other", {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}, "repository_name": {}})]:
            with self.subTest(label):
                rows = run(cfg, lambda rt: rt[f"{B}/rulesets/2"].data.__setitem__("conditions", cond))
                self.assertEqual(row(rows, "ruleset.tag.floor").status, V.FAIL)

    def test_live_rule_missing_fails(self):
        cfg = base_cfg()
        rows = run(cfg, lambda rt: rt[f"{B}/rulesets/2"].data.__setitem__(
            "rules", [{"type": "update"}, {"type": "non_fast_forward"}]))
        self.assertIn("deletion not blocked", row(rows, "ruleset.tag.floor").detail)

    def test_narrower_conditions_are_weaker(self):
        live = P.tag_ruleset_payload(base_cfg())
        want = copy.deepcopy(live)
        want["conditions"]["ref_name"] = {"include": ["refs/tags/v*"], "exclude": ["refs/tags/v9*"]}
        _, weaker, _, _ = PL.ruleset_diff(want, live)
        self.assertTrue(any("adds exclude" in w for w in weaker), weaker)
        want["conditions"]["ref_name"] = {"include": ["refs/tags/release-*"], "exclude": []}
        _, weaker, _, _ = PL.ruleset_diff(want, live)
        self.assertTrue(any("no longer applies" in w for w in weaker), weaker)


# --------------------------------------------------------------------------- C-07 (R2-M2)

class HarnessEnvWithoutConfigTests(unittest.TestCase):
    def test_config_without_environments_still_checks_harness_main(self):
        cfg = base_cfg(environments={})

        def m(rt):
            rt[f"{B}/environments?per_page=100"] = Response(200, {"environments": [
                {"name": "harness-main", "deployment_branch_policy": None, "protection_rules": []}]})
        r = row(run(cfg, m), "env.harness-main.floor")
        self.assertEqual(r.status, V.FAIL)

    def test_list_unreadable_is_error(self):
        cfg = base_cfg(environments={})
        r = row(run(cfg, lambda rt: rt.__setitem__(f"{B}/environments?per_page=100", Response(403, {}))),
                "env.harness-main.floor")
        self.assertEqual(r.status, V.ERROR)


# --------------------------------------------------------------------------- C-08 (R2-M3)

class SecurityOwnerFilesTests(unittest.TestCase):
    def test_one_list_and_every_file_is_the_security_owners(self):
        self.assertIs(V.SETTINGS_FILES, C.SETTINGS_FILES)
        self.assertIn("accepted-access.yml", C.SETTINGS_FILES)
        self.assertIn("advisory-decisions.yml", C.SETTINGS_FILES)
        a = I.from_mapping({"dev_lead": "lead", "code_owners": ["lead"], "security_owner": "@o/sec"})
        block = I.codeowners_block(a, ".harness")
        for name in C.SETTINGS_FILES:
            with self.subTest(name):
                self.assertEqual(V.codeowners_owner(block, f".harness/{name}"), ["@o/sec"])


# --------------------------------------------------------------------------- C-09 (R2-M4)

class InitDefaultsTests(unittest.TestCase):
    def test_required_keys_only_write_a_loadable_file(self):
        a = I.from_mapping({"dev_lead": "lead", "code_owners": ["lead"], "security_owner": "@o/sec"})
        self.assertFalse(a.prevent_self_review)
        text = I.baseline_text((TOOL / "baseline.toml").read_text(), a, "private", ".harness")
        cfg = C.parse_config(tomllib.loads(text))
        self.assertFalse(cfg["environments"]["prod"]["prevent_self_review"])

    def test_last_push_off_is_a_plain_error(self):
        with self.assertRaises(I.InitError) as cm:
            I.from_mapping({"dev_lead": "lead", "code_owners": ["lead"], "security_owner": "@o/sec", "require_last_push_approval": False})
        self.assertIn("require_last_push_approval", str(cm.exception))

    def test_test_repo_with_last_push_off_writes_the_escape(self):
        a = I.from_mapping({"dev_lead": "lead", "code_owners": ["lead"], "security_owner": "@o/sec", "require_last_push_approval": False,
                            "test_repo": True})
        text = I.baseline_text((TOOL / "baseline.toml").read_text(), a, "private", ".harness")
        cfg = C.parse_config(tomllib.loads(text))
        self.assertTrue(cfg["branch_ruleset"]["single_maintainer"])


# --------------------------------------------------------------------------- C-10 (R2-M10)

class CodeqlAgeTests(unittest.TestCase):
    def test_fifteen_days(self):
        now = dt.datetime(2026, 12, 16, tzinfo=dt.timezone.utc)
        path = f"{B}/code-scanning/analyses?tool_name=CodeQL&ref=refs/heads/main&per_page=1"
        for days, want in ((14, V.PASS), (15, V.PASS), (16, V.FAIL)):
            r = FakeRunner({path: Response(200, [{"created_at": (now - dt.timedelta(days=days)).isoformat()}])})
            self.assertEqual(V.codeql_analysis_row(r, B, True, "main", now).status, want, days)


# --------------------------------------------------------------------------- C-17 (R2-D1)

class HarnessRepoBaselineTests(unittest.TestCase):
    def test_paths_name_this_repo(self):
        cfg = C.load_config(ROOT / ".harness" / "baseline.toml")
        self.assertEqual(cfg["config_path_in_repo"], ".harness/baseline.toml")
        for p in cfg["codeowners"]["paths"]:
            with self.subTest(p):
                self.assertTrue((ROOT / p.strip("/")).exists(), p)


# --------------------------------------------------------------------------- C-19 verify half

class ReleaseReviewersWithoutEnterpriseTests(unittest.TestCase):
    def test_private_team_plan_is_not_configured_never_pass_or_fail(self):
        cfg = base_cfg(environments={"harness-release": {"required_reviewers": ["owner"]}})

        def m(rt):
            rt[f"{B}/environments?per_page=100"] = Response(200, {"environments": [
                {"name": "harness-release", "deployment_branch_policy": {"protected_branches": False,
                                                                        "custom_branch_policies": True},
                 "protection_rules": []}]})
            rt[f"{B}/environments/harness-release/deployment-branch-policies?per_page=100"] = Response(
                200, {"branch_policies": [{"name": "main", "type": "branch"}]})
        rows = run(cfg, m)
        r = row(rows, "env.harness-release.reviewers")
        self.assertEqual(r.status, V.NOT_CONFIGURED)
        self.assertIn("Enterprise", r.detail)


# --------------------------------------------------------------------------- C-18 (R2-D4)

class SamplesTests(unittest.TestCase):
    def test_samples_equal_the_script_output(self):
        p = subprocess.run([sys.executable, str(TOOL / "make_samples.py"), "--check"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)


if __name__ == "__main__":
    unittest.main()
