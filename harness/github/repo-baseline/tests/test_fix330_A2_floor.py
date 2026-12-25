"""3.3.0 fix A2 (review I2, live-tested): GitHub counts a "Final verdict" check run or commit status
posted with a workflow job's own token as the required check (app 15368). A same-repo pull request
that changes /.github/ can post one, or switch the gate off. The floor now makes that change need a
code owner, approved after the last push:

- config: require_last_push_approval is part of the approvals floor (single_maintainer escape only);
- verify ruleset.branch.floor.approvals: FAIL without last push approval;
- verify codeowners.floor: the default branch's CODEOWNERS owns /.github/ and the baseline config;
- generate: CODEOWNERS always lists /.github/.

No network: gh is never called.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from repobaseline import config as C  # noqa: E402
from repobaseline import generate as G  # noqa: E402
from repobaseline import verify as V  # noqa: E402
from repobaseline.gh import Response  # noqa: E402
from test_repo_baseline import FakeRunner, base_cfg, codeowners_response, compliant_routes  # noqa: E402

B = "repos/o/r"
CO = f"{B}/contents/.github/CODEOWNERS?ref=main"
SINGLE = {"single_maintainer": True, "single_maintainer_reason": "one maintainer, cannot approve own pull requests"}


def run(cfg, mutate=None):
    routes = compliant_routes(cfg)
    if mutate:
        mutate(routes)
    return V.run_verify(cfg, "o", "r", FakeRunner(routes))[0]


def row(rows, rid):
    return next(r for r in rows if r.id == rid)


class LastPushFloorTests(unittest.TestCase):
    def test_config_refuses_last_push_off(self):
        with self.assertRaises(C.ConfigError) as cm:
            base_cfg(branch_ruleset={"require_last_push_approval": False})
        self.assertIn("require_last_push_approval", str(cm.exception))

    def test_single_maintainer_may_turn_it_off_with_a_gap(self):
        cfg = base_cfg(branch_ruleset={"require_last_push_approval": False, **SINGLE})
        self.assertIn("require_last_push_approval=False", C.single_maintainer_gap(cfg))

    def test_live_ruleset_without_last_push_fails(self):
        cfg = base_cfg()

        def m(r):
            # 4.0.0-beta.5 (B5E): last-push approval lives in the review ruleset (4).
            rs = r[f"{B}/rulesets/4"].data
            for rule in rs["rules"]:
                if rule["type"] == "pull_request":
                    rule["parameters"]["require_last_push_approval"] = False
        rows = run(cfg, m)
        r = row(rows, "ruleset.branch.floor.approvals")
        self.assertEqual(r.status, V.FAIL)
        self.assertIn("require_last_push_approval=False", r.detail)

    def test_compliant_passes_and_names_last_push(self):
        r = row(run(base_cfg()), "ruleset.branch.floor.approvals")
        self.assertEqual(r.status, V.PASS)
        self.assertIn("last push approval", r.detail)


class CodeownersFloorTests(unittest.TestCase):
    def test_compliant_passes(self):
        r = row(run(base_cfg()), "codeowners.floor")
        self.assertEqual(r.status, V.PASS, r.detail)

    def test_missing_file_fails(self):
        rows = run(base_cfg(), lambda r: r.pop(CO))
        r = row(rows, "codeowners.floor")
        self.assertEqual(r.status, V.FAIL)
        self.assertIn("no CODEOWNERS", r.detail)
        self.assertEqual(V.summarise(rows)["status"], V.FAIL)

    def test_no_file_and_no_contents_access_is_error(self):
        def m(r):
            r.pop(CO)
            r.pop(f"{B}/contents/?ref=main")
        r = row(run(base_cfg(), m), "codeowners.floor")
        self.assertEqual(r.status, V.ERROR)
        self.assertIn("Contents: read", r.detail)

    def test_root_location_is_read(self):
        def m(r):
            r[f"{B}/contents/CODEOWNERS?ref=main"] = r.pop(CO)
        self.assertEqual(row(run(base_cfg(), m), "codeowners.floor").status, V.PASS)

    def test_github_folder_without_owner_fails(self):
        for text in ("/src/ @o/dev\n/tools/repo-baseline/ @o/sec\n",
                     "/.github/ @o/sec\n/tools/repo-baseline/ @o/sec\n/.github/workflows/\n",   # later line unowns it
                     "/.github/ @CHANGE-ME-org/owners\n/tools/repo-baseline/ @o/sec\n"):
            with self.subTest(text=text):
                rows = run(base_cfg(), lambda r, t=text: r.__setitem__(CO, codeowners_response(t)))
                r = row(rows, "codeowners.floor")
                self.assertEqual(r.status, V.FAIL, r.detail)
                self.assertIn(".github/", r.detail)

    def test_settings_folder_without_owner_fails(self):
        rows = run(base_cfg(), lambda r: r.__setitem__(CO, codeowners_response("/.github/ @o/sec\n")))
        r = row(rows, "codeowners.floor")
        self.assertEqual(r.status, V.FAIL)
        self.assertIn("tools/repo-baseline/baseline.toml", r.detail)

    def test_unreadable_is_error_never_pass(self):
        rows = run(base_cfg(), lambda r: r.__setitem__(CO, Response(403, {"message": "Resource not accessible by integration"})))
        self.assertEqual(row(rows, "codeowners.floor").status, V.ERROR)

    def test_single_maintainer_is_not_configured_never_pass(self):
        cfg = base_cfg(branch_ruleset={"required_approvals": 0, "require_code_owner_review": False,
                                       "require_last_push_approval": False, **SINGLE})
        r = row(run(cfg, lambda r: r.pop(CO)), "codeowners.floor")
        self.assertEqual(r.status, V.NOT_CONFIGURED)
        self.assertIn("one maintainer", r.detail)

    def test_pattern_shapes(self):
        cases = [("* @a", ".github/workflows/x.yml", ["@a"]),
                 ("/.github/** @a", ".github/workflows/x.yml", ["@a"]),
                 (".github/ @a", ".github/workflows/x.yml", ["@a"]),
                 ("**/workflows/ @a", ".github/workflows/x.yml", ["@a"]),
                 ("/.github/workflows/*.yml @a", ".github/workflows/sub/x.yml", []),
                 ("/docs/ @a", ".github/workflows/x.yml", []),
                 ("* @a\n/.github/", ".github/workflows/x.yml", [])]
        for text, path, want in cases:
            with self.subTest(text=text, path=path):
                self.assertEqual(V.codeowners_owner(text, path), want)


class GenerateFloorTests(unittest.TestCase):
    def test_github_always_listed(self):
        cfg = base_cfg(codeowners={"owners": ["@o/s"], "paths": ["/src/"]})
        rules = [ln.split()[0] for ln in G.codeowners(cfg).splitlines() if ln and not ln.startswith("#")]
        self.assertEqual(rules[0], "/.github/")
        self.assertIn("/src/", rules)

    def test_not_duplicated(self):
        cfg = base_cfg(codeowners={"owners": ["@o/s"], "paths": ["/.github/", "/src/"]})
        rules = [ln.split()[0] for ln in G.codeowners(cfg).splitlines() if ln and not ln.startswith("#")]
        self.assertEqual(rules.count("/.github/"), 1)

    def test_generated_file_passes_verify(self):
        cfg = base_cfg(codeowners={"owners": ["@o/s"], "paths": []})
        rows = run(cfg, lambda r: r.__setitem__(CO, codeowners_response(G.codeowners(cfg))))
        self.assertEqual(row(rows, "codeowners.floor").status, V.PASS)


class CommentTests(unittest.TestCase):
    def test_app_binding_comment_no_longer_claims_statuses_are_excluded(self):
        text = (Path(C.__file__)).read_text()
        self.assertNotIn("by any token with statuses: write, does not count", text)
        self.assertIn("tested live in 3.3.0", text)


if __name__ == "__main__":
    unittest.main()
