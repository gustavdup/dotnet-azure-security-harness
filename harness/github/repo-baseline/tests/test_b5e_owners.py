"""4.0.0-beta.5 (B5E): code owners in init, the generated integrity block, the split rulesets and their verify rows.

No network: gh is never called.
"""

from __future__ import annotations

import copy
import io
import sys
import tempfile
import tomllib
import unittest
from unittest import mock
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from repobaseline import cli  # noqa: E402
from repobaseline import config as C  # noqa: E402
from repobaseline import generate as G  # noqa: E402
from repobaseline import init as I  # noqa: E402
from repobaseline import owners as O  # noqa: E402
from repobaseline import payloads as P  # noqa: E402
from repobaseline import planner as PL  # noqa: E402
from repobaseline import verify as V  # noqa: E402
from repobaseline.gh import Response  # noqa: E402
from test_repo_baseline import FakeRunner, base_cfg, codeowners_response, compliant_routes  # noqa: E402

TEMPLATE = Path(__file__).resolve().parent.parent / "baseline.toml"
B = "repos/o/r"
CO = f"{B}/contents/.github/CODEOWNERS?ref=main"
LOCKS = [".github/workflows/**", ".github/actions/**", ".github/codeowners", "harness/config/integrity.yml",
         "harness/validate/sentinel/**", ".harness/baseline.toml"]


def cfg_with(owners, fallback="", **over):
    return base_cfg(tier="ghas", plan="enterprise",
                    code_owners={"owners": owners, "single_owner_fallback": fallback}, **over)


def answers(**over):
    d = {"dev_lead": "lead", "security_owner": "@acme/sec", "required_approvals": 1, "plan": "enterprise",
         "code_owners": ["lead", "sec2"]}
    d.update(over)
    return I.from_mapping(d)


def rows_of(cfg, routes):
    return {r.id: r for r in V.run_verify(cfg, "o", "r", FakeRunner(routes))[0]}


# --------------------------------------------------------------------------- init


class InitCodeOwnerTests(unittest.TestCase):
    def test_two_owners_no_fallback(self):
        a = answers()
        self.assertEqual((a.code_owners, a.single_owner_fallback), (["lead", "sec2"], ""))
        t = tomllib.loads(I.baseline_text(TEMPLATE.read_text(), a, "private", ".harness"))
        self.assertEqual(t["code_owners"], {"owners": ["lead", "sec2"], "single_owner_fallback": ""})
        C.parse_config(t)

    def test_one_owner_defaults_to_the_review_bypass(self):
        a = answers(code_owners=["@Lead"])
        self.assertEqual((a.code_owners, a.single_owner_fallback), (["lead"], C.FALLBACK_BYPASS))
        cfg = C.parse_config(tomllib.loads(I.baseline_text(TEMPLATE.read_text(), a, "private", ".harness")))
        self.assertEqual(C.review_bypass_owner(cfg), "lead")

    def test_one_owner_with_a_second_reviewer(self):
        a = answers(code_owners="lead", single_owner_fallback="rel1")
        self.assertEqual(a.single_owner_fallback, "second_reviewer:rel1")
        cfg = C.parse_config(tomllib.loads(I.baseline_text(TEMPLATE.read_text(), a, "private", ".harness")))
        self.assertFalse(C.review_bypass_owner(cfg))
        self.assertEqual(C.integrity_block_owners(cfg), ["lead", "rel1"])

    def test_shape_refusals(self):
        for owners, fb, msg in ((["copilot-swe-agent"], "", "bot or agent"),
                                (["harness-si-harness[bot]"], "", "user login"),
                                (["github-actions"], "", "bot or agent"),
                                (["@acme/sec"], "", "user login"),
                                ([], "", "required"),
                                (["lead"], "lead", "must not be the code owner"),
                                (["lead", "x"], C.FALLBACK_BYPASS, "one code owner only")):
            with self.subTest(owners=owners, fb=fb), self.assertRaises(I.InitError) as cm:
                answers(code_owners=owners, single_owner_fallback=fb)
            self.assertIn(msg, str(cm.exception))

    def test_lookup_refuses_bot_agent_missing_and_no_write(self):
        routes = {
            "users/lead": Response(200, {"id": 1, "type": "User"}),
            "repos/acme/app/collaborators/lead/permission": Response(200, {"permission": "write"}),
            "users/robot": Response(200, {"id": 2, "type": "Bot"}),
            "users/agentperson": Response(200, {"id": 3, "type": "User"}),
            "users/reader": Response(200, {"id": 4, "type": "User"}),
            "repos/acme/app/collaborators/reader/permission": Response(200, {"permission": "read"}),
            "repos/acme/app/actions/variables/HARNESS_AGENT_LOGINS": Response(200, {"value": "agentperson, x[bot]"}),
        }
        a = answers(code_owners=["lead", "robot", "agentperson", "ghost", "reader"])
        errs = I.check_code_owners(FakeRunner(routes), "acme", "app", a)
        joined = "\n".join(errs)
        self.assertEqual(len(errs), 4, errs)
        self.assertIn("robot: a Bot account", joined)
        self.assertIn("agentperson: listed as an agent", joined)
        self.assertIn("ghost: user not found", joined)
        self.assertIn("reader: needs write access", joined)
        self.assertNotIn("code owner lead", joined)

    def test_answers_file_needs_code_owners(self):
        with self.assertRaises(I.InitError):
            I.from_mapping({"dev_lead": "lead", "security_owner": "@acme/sec"})

    def test_interactive_question(self):
        def inp(prompt=""):
            if prompt.startswith("Dev lead"):
                return "lead"
            if prompt.startswith("Security owner"):
                return "@acme/sec"
            if prompt.startswith("Code owners"):
                return "lead"
            if prompt.startswith("Fallback"):
                return "bypass"
            return ""
        with redirect_stdout(io.StringIO()):
            a = I.ask(inp)
        self.assertEqual((a.code_owners, a.single_owner_fallback), (["lead"], C.FALLBACK_BYPASS))


# --------------------------------------------------------------------------- the block


class BlockTests(unittest.TestCase):
    def test_lock_paths_parser_and_codeowners_form(self):
        text = "x: 1\nlock_paths:\n  - .github/workflows/**   # c\n  - \".harness/baseline.toml\"\nother: 2\n"
        self.assertEqual(O.lock_paths(text), [".github/workflows/**", ".harness/baseline.toml"])
        self.assertEqual(O.to_codeowners(".github/workflows/**"), "/.github/workflows/")
        self.assertEqual(O.to_codeowners(".github/codeowners"), "/.github/CODEOWNERS")
        with self.assertRaises(O.OwnersError):
            O.to_codeowners("harness/*.py")

    def test_product_repo_block_has_no_lock_paths(self):
        cfg = cfg_with(["lead", "sec"])
        block = O.integrity_block(cfg, LOCKS)
        self.assertNotIn("/harness/validate/sentinel/", block)
        s = C.settings_dir_in_repo(cfg)
        for p in (f"/{s}/", "/" + cfg["config_path_in_repo"].lstrip("/"), "/.github/workflows/", "/.github/CODEOWNERS"):
            self.assertIn(f"\n{p.ljust(40)} @lead @sec\n", block)

    def test_harness_repo_block_has_every_lock_path_owned_by_all_owners(self):
        cfg = cfg_with(["lead", "sec"], settings_path_in_repo="harness/config")
        text = O.merge("* @someone\n/harness/ @other\n", O.integrity_block(cfg, LOCKS))
        for lp in LOCKS:
            probe = O.to_codeowners(lp).lstrip("/")
            probe = probe + "x.yml" if probe.endswith("/") else probe
            with self.subTest(lock=lp):
                self.assertEqual(V.codeowners_owner(text, probe), ["@lead", "@sec"])

    def test_second_reviewer_is_named_on_every_line(self):
        cfg = cfg_with(["lead"], "second_reviewer:rel1")
        for line in O.integrity_block(cfg).splitlines():
            if line and not line.startswith("#"):
                self.assertTrue(line.endswith("@lead @rel1"), line)

    def test_note_marks_every_line(self):
        cfg = base_cfg(code_owners={"owners": ["lead"], "single_owner_fallback": C.FALLBACK_BYPASS, "note": "TEST REPO"})
        lines = [x for x in O.integrity_block(cfg).splitlines() if x and not x.startswith("#")]
        self.assertTrue(lines and all(x.endswith("@lead  # TEST REPO") for x in lines), lines)
        text = O.merge("", O.integrity_block(cfg))
        self.assertEqual(V.codeowners_owner(text, ".github/workflows/a.yml"), ["@lead"])
        self.assertEqual(O.block_owner_sets(O.integrity_block(cfg)), {frozenset({"lead"})})

    def test_placed_after_existing_lines_which_are_unchanged(self):
        existing = "# mine\n/src/ @someone\n\n/docs/ @writer\n"
        out = O.merge(existing, O.integrity_block(cfg_with(["lead", "sec"])))
        self.assertTrue(out.startswith(existing))
        self.assertTrue(out.rstrip().endswith(O.END))

    def test_idempotent_and_last_in_both_orders(self):
        cfg = cfg_with(["lead", "sec"])
        blk = O.integrity_block(cfg)
        once = O.merge("/src/ @someone\n", blk)
        self.assertEqual(O.merge(once, blk), once)
        # init's own block re-written after the integrity block: the integrity block is moved back to the end.
        harness = I.codeowners_block(answers(), ".harness")
        a = O.merge(I.merge_codeowners(once, harness), blk)
        b = O.merge(I.merge_codeowners(O.merge(I.merge_codeowners("/src/ @someone\n", harness), blk), harness), blk)
        for t in (a, b):
            self.assertEqual(t.count(O.BEGIN), 1)
            self.assertTrue(t.rstrip().endswith(O.END))
            self.assertEqual(O.owner_lines_after(t), [])
        self.assertEqual(I.lines_after_block(a), [])

    def test_write_all_appends_the_block_last(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            (root / ".github").mkdir()
            (root / ".github" / "CODEOWNERS").write_text("/src/ @someone\n")
            I.write_all(root, ".harness", TEMPLATE.read_text(), answers(), "private")
            I.write_all(root, ".harness", TEMPLATE.read_text(), answers(), "private")
            co = (root / ".github" / "CODEOWNERS").read_text()
            self.assertTrue(co.startswith("/src/ @someone\n"))
            self.assertEqual(co.count(O.BEGIN), 1)
            self.assertTrue(co.rstrip().endswith(O.END))
            self.assertIn("/.harness/baseline.toml                  @lead @sec2", co)

    def test_owners_block_cli(self):
        with tempfile.TemporaryDirectory() as t:
            conf, co = Path(t) / "b.toml", Path(t) / "CODEOWNERS"
            conf.write_text('[code_owners]\nowners = ["lead", "sec"]\n')
            co.write_text("/src/ @x\n")
            run = lambda *x: cli.main(["--config", str(conf), "owners-block", "--codeowners", str(co), *x])  # noqa: E731
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(run("--check"), 1)
                self.assertEqual(run(), 0)
                self.assertEqual(run("--check"), 0)


# --------------------------------------------------------------------------- plan


class PlanTests(unittest.TestCase):
    def steps(self, cfg, ready=None, ids=None):
        c = P.Context("o", "r", "private", "enterprise", "ghas", "main")
        c.integrity_ready = ready
        c.user_ids.update(ids or {})
        return PL.build_plan(cfg, c, None), c

    def test_verdicts_has_no_bypass_and_review_holds_the_approvals(self):
        cfg = cfg_with(["lead"], C.FALLBACK_BYPASS)
        c = P.Context("o", "r", "private", "enterprise", "ghas", "main")
        c.user_ids["lead"] = 9
        v, r = P.branch_ruleset_payload(cfg, c), P.review_ruleset_payload(cfg, c)
        self.assertEqual(v["bypass_actors"], [])
        pr_v = next(x for x in v["rules"] if x["type"] == "pull_request")["parameters"]
        self.assertEqual((pr_v["required_approving_review_count"], pr_v["require_code_owner_review"]), (0, False))
        pr_r = r["rules"][0]["parameters"]
        self.assertEqual((pr_r["required_approving_review_count"], pr_r["require_code_owner_review"],
                          pr_r["require_last_push_approval"]), (1, True, True))
        self.assertEqual(r["bypass_actors"], [{"actor_id": 9, "actor_type": "User", "bypass_mode": "pull_request"}])

    def test_single_owner_warning_and_two_owner_no_bypass(self):
        steps, _ = self.steps(cfg_with(["lead"], C.FALLBACK_BYPASS))
        text = "\n".join(s.note for s in steps if s.note)
        self.assertIn("WARNING: one code owner (lead)", text)
        steps, c = self.steps(cfg_with(["lead", "sec"]))
        self.assertEqual(P.review_ruleset_payload(cfg_with(["lead", "sec"]), c)["bypass_actors"], [])
        self.assertNotIn("WARNING: one code owner", "\n".join(s.note for s in steps if s.note))

    def test_mf1_guard(self):
        cfg = cfg_with(["lead", "sec"])
        c = P.Context("o", "r", "private", "enterprise", "ghas", "main")
        for ready, want in ((None, False), ({C.INTEGRITY_VERDICT: False, C.PIN_CHECK: True}, False),
                            ({C.INTEGRITY_VERDICT: True, C.PIN_CHECK: True}, True)):
            c.integrity_ready = ready
            checks = [x["context"] for x in next(r for r in P.branch_ruleset_payload(cfg, c)["rules"]
                                                  if r["type"] == "required_status_checks")["parameters"]["required_status_checks"]]
            with self.subTest(ready=ready):
                self.assertEqual(C.INTEGRITY_VERDICT in checks, want)
                self.assertIn("Final verdict", checks)
        steps, _ = self.steps(cfg, None)
        text = "\n".join(f"{s.why} {s.note}" for s in steps)
        self.assertIn("MF1", text)
        self.assertIn("add after the caller is on the default branch", text)

    def test_lock_check_ready_in_the_addon_named_workflow(self):
        cfg = cfg_with(["lead", "sec"], settings_path_in_repo="harness/config")
        routes = {f"{B}/contents/.github/workflows/gate.yml?ref=main": codeowners_response("  integrity-verdict:\n"),
                  f"{B}/contents/.github/workflows/addon-integrity-lock.yml?ref=main":
                      codeowners_response(f"    name: {C.LOCK_CHECK}\n"),
                  f"{B}/contents/harness/{C.ADDON_FRAGMENT}?ref=main": codeowners_response("reserved: []\n")}
        ready, _ = V.integrity_ready(FakeRunner(routes), B, "main", cfg)
        self.assertEqual(ready, {C.INTEGRITY_VERDICT: True, C.LOCK_CHECK: True})

    def test_addon_checks_need_the_fragment_on_the_harness_default_branch(self):
        # The caller holds the jobs, but the add-on fragment is not on the default branch: never required.
        cfg = cfg_with(["lead", "sec"], settings_path_in_repo="harness/config")
        routes = {f"{B}/contents/.github/workflows/gate.yml?ref=main": codeowners_response("  integrity-verdict:\n"),
                  f"{B}/contents/.github/workflows/addon-integrity-lock.yml?ref=main":
                      codeowners_response(f"    name: {C.LOCK_CHECK}\n")}
        ready, _ = V.integrity_ready(FakeRunner(routes), B, "main", cfg)
        self.assertEqual(ready, {C.INTEGRITY_VERDICT: False, C.LOCK_CHECK: False})
        c = P.Context("o", "r", "private", "enterprise", "ghas", "main")
        c.integrity_ready = ready
        self.assertNotIn(C.INTEGRITY_VERDICT, P.required_checks(cfg, c))
        # The fragment present but the caller without the job: still not required.
        routes[f"{B}/contents/harness/{C.ADDON_FRAGMENT}?ref=main"] = codeowners_response("reserved: []\n")
        routes[f"{B}/contents/.github/workflows/gate.yml?ref=main"] = codeowners_response("jobs:\n  gate:\n")
        ready, _ = V.integrity_ready(FakeRunner(routes), B, "main", cfg)
        self.assertEqual(ready[C.INTEGRITY_VERDICT], False)
        # Both: required.
        routes[f"{B}/contents/.github/workflows/gate.yml?ref=main"] = codeowners_response("  integrity-verdict:\n")
        ready, _ = V.integrity_ready(FakeRunner(routes), B, "main", cfg)
        self.assertEqual(ready, {C.INTEGRITY_VERDICT: True, C.LOCK_CHECK: True})
        # A fragment read error: nothing decided (None), never required.
        routes[f"{B}/contents/harness/{C.ADDON_FRAGMENT}?ref=main"] = Response(500, {"message": "boom"})
        self.assertIsNone(V.integrity_ready(FakeRunner(routes), B, "main", cfg)[0])

    def test_product_repo_addon_check_needs_the_local_fragment(self):
        cfg = cfg_with(["lead", "sec"])
        routes = {f"{B}/contents/.github/workflows/pr-gate.yml?ref=main": codeowners_response("  integrity-verdict:\n"),
                  f"{B}/contents/.github/workflows/pin-check.yml?ref=main":
                      codeowners_response("    uses: acme/harness/.github/workflows/pin-check.yml@" + "1" * 40 + "\n")}
        self.assertTrue(C.addon_fragment_local())
        ready, _ = V.integrity_ready(FakeRunner(routes), B, "main", cfg)
        self.assertEqual(ready, {C.INTEGRITY_VERDICT: True, C.PIN_CHECK: True})
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(C.addon_fragment_local(Path(d)))
            with mock.patch.object(C, "HARNESS_HOME", Path(d)):
                ready, _ = V.integrity_ready(FakeRunner(routes), B, "main", cfg)
        # No add-on: the Integrity verdict is never required; the core pin check still is.
        self.assertEqual(ready, {C.INTEGRITY_VERDICT: False, C.PIN_CHECK: True})

    def test_pin_check_is_the_context_github_reports(self):
        # A reusable workflow's check is "<caller job name> / <called job name>" (review: plan showed the
        # pin check pending forever under the called job's name alone).
        import yaml
        root = Path(__file__).resolve().parents[4]          # the repo root
        caller = yaml.safe_load((root / "harness" / "templates" / "caller" / "pin-check.yml").read_text())
        called = yaml.safe_load((root / ".github" / "workflows" / "pin-check.yml").read_text())
        (cjob,) = caller["jobs"].values()
        (job,) = called["jobs"].values()
        self.assertEqual(C.PIN_CHECK, f"{cjob['name']} / {job['name']}")
        # the installed caller satisfies the readiness needle; a comment naming the check does not
        self.assertIn(C.PIN_CALL, (root / "harness" / "templates" / "caller" / "pin-check.yml").read_text())
        cfg = cfg_with(["lead", "sec"])
        routes = {f"{B}/contents/.github/workflows/pr-gate.yml?ref=main": codeowners_response("  integrity-verdict:\n"),
                  f"{B}/contents/.github/workflows/pin-check.yml?ref=main":
                      codeowners_response(f"# {C.PIN_CHECK}\n")}
        ready, _ = V.integrity_ready(FakeRunner(routes), B, "main", cfg)
        self.assertFalse(ready[C.PIN_CHECK])

    def test_harness_repo_checks(self):
        cfg = cfg_with(["lead", "sec"], settings_path_in_repo="harness/config")
        self.assertEqual([c for c, _w, _n in C.integrity_checks(cfg)], [C.INTEGRITY_VERDICT, C.LOCK_CHECK])
        self.assertEqual([c for c, _w, _n in C.integrity_checks(cfg_with(["lead", "sec"]))],
                         [C.INTEGRITY_VERDICT, C.PIN_CHECK])


# --------------------------------------------------------------------------- verify


class VerifyTests(unittest.TestCase):
    def setUp(self):
        self.cfg = cfg_with(["lead", "sec"])
        self.routes = compliant_routes(self.cfg)

    def test_compliant_twin(self):
        rows = rows_of(self.cfg, self.routes)
        for rid in ("code_owners.recorded", "codeowners.agents", "codeowners.integrity_block",
                    "ruleset.branch.integrity_checks", "ruleset.review.bypass", "ruleset.branch.bypass",
                    "ruleset.branch.floor.approvals"):
            with self.subTest(rid=rid):
                self.assertEqual(rows[rid].status, V.PASS, rows[rid])

    def test_block_missing(self):
        self.routes[CO] = codeowners_response(G.codeowners(self.cfg))
        self.assertEqual(rows_of(self.cfg, self.routes)["codeowners.integrity_block"].status, V.FAIL)

    def test_block_differs(self):
        blk = O.integrity_block(self.cfg).replace("/.github/workflows/", "/.github/workflowz/")
        self.routes[CO] = codeowners_response(O.merge(G.codeowners(self.cfg), blk))
        r = rows_of(self.cfg, self.routes)["codeowners.integrity_block"]
        self.assertEqual(r.status, V.FAIL)
        self.assertIn("differs", r.detail)

    def test_recorded_owners_differ_from_the_block(self):
        other = cfg_with(["lead", "zed"])
        self.routes[CO] = codeowners_response(O.merge(G.codeowners(self.cfg), O.integrity_block(other)))
        r = rows_of(self.cfg, self.routes)["codeowners.integrity_block"]
        self.assertEqual(r.status, V.FAIL)
        self.assertIn("recorded owners", r.detail)

    def test_lines_after_the_block(self):
        text = O.merge(G.codeowners(self.cfg), O.integrity_block(self.cfg)) + "/.github/ @someone\n"
        self.routes[CO] = codeowners_response(text)
        self.assertEqual(rows_of(self.cfg, self.routes)["codeowners.integrity_block"].status, V.FAIL)

    def test_agent_anywhere_in_codeowners(self):
        for who in ("@copilot-swe-agent", "@harness-si-harness[bot]", "@agentx"):
            routes = copy.deepcopy(self.routes)
            routes[f"{B}/actions/variables/HARNESS_AGENT_LOGINS"] = Response(200, {"value": "agentx"})
            routes[CO] = codeowners_response("/docs/ " + who + "\n" + O.merge(G.codeowners(self.cfg),
                                                                               O.integrity_block(self.cfg)))
            with self.subTest(who=who):
                self.assertEqual(rows_of(self.cfg, routes)["codeowners.agents"].status, V.FAIL)

    def test_no_recorded_owners(self):
        cfg = cfg_with([])
        self.assertEqual(rows_of(cfg, compliant_routes(cfg))["code_owners.recorded"].status, V.FAIL)

    def test_verdicts_bypass_fails(self):
        self.routes[f"{B}/rulesets/1"].data["bypass_actors"] = [{"actor_id": 1, "actor_type": "User",
                                                                  "bypass_mode": "pull_request"}]
        self.assertEqual(rows_of(self.cfg, self.routes)["ruleset.branch.bypass"].status, V.FAIL)

    def test_integrity_verdict_missing_after_the_guard(self):
        rs = self.routes[f"{B}/rulesets/1"].data
        rule = next(r for r in rs["rules"] if r["type"] == "required_status_checks")
        rule["parameters"]["required_status_checks"] = [x for x in rule["parameters"]["required_status_checks"]
                                                        if x["context"] != C.INTEGRITY_VERDICT]
        r = rows_of(self.cfg, self.routes)["ruleset.branch.integrity_checks"]
        self.assertEqual(r.status, V.FAIL)
        # Before the caller is on the default branch: not required yet, SKIPPED (never FAIL, never PASS).
        self.routes[f"{B}/contents/.github/workflows/pr-gate.yml?ref=main"] = codeowners_response("jobs:\n  gate:\n")
        r = rows_of(self.cfg, self.routes)["ruleset.branch.integrity_checks"]
        self.assertEqual(r.status, V.SKIPPED, r)

    def test_two_owners_any_review_bypass_fails(self):
        self.routes[f"{B}/rulesets/4"].data["bypass_actors"] = [{"actor_id": 4242, "actor_type": "User",
                                                                  "bypass_mode": "pull_request"}]
        rows = rows_of(self.cfg, self.routes)
        self.assertEqual(rows["ruleset.review.bypass"].status, V.FAIL)
        self.assertEqual(rows["ruleset.branch.floor.approvals"].status, V.FAIL)

    def test_code_owner_review_off_fails(self):
        self.routes[f"{B}/rulesets/4"].data["rules"][0]["parameters"]["require_code_owner_review"] = False
        rows = rows_of(self.cfg, self.routes)
        self.assertEqual(rows["ruleset.review.pull_request"].status, V.FAIL)
        self.assertEqual(rows["ruleset.branch.floor.approvals"].status, V.FAIL)

    def test_single_owner_bypass_is_not_configured_and_each_use_listed(self):
        cfg = cfg_with(["lead"], C.FALLBACK_BYPASS)
        routes = compliant_routes(cfg)
        suites = f"{B}/rulesets/rule-suites?ref=refs/heads/main&time_period=month&rule_suite_result=bypass&per_page=100"
        routes[suites] = Response(200, [{"actor_name": "lead", "pushed_at": "2026-12-01T00:00:00Z",
                                         "after_sha": "abcdef12345"}])
        rows = rows_of(cfg, routes)
        self.assertEqual(rows["ruleset.review.bypass"].status, V.PASS)
        self.assertEqual(rows["ruleset.branch.floor.approvals"].status, V.NOT_CONFIGURED)
        self.assertEqual(rows["ruleset.review.bypass_uses"].status, V.NOT_CONFIGURED)
        self.assertIn("abcdef1", rows["ruleset.review.bypass_uses"].detail)
        routes[suites] = Response(200, [{"actor_name": "mallory", "pushed_at": "2026-12-01T00:00:00Z",
                                         "after_sha": "abcdef12345"}])
        self.assertEqual(rows_of(cfg, routes)["ruleset.review.bypass_uses"].status, V.FAIL)
        routes[suites] = Response(403, {"message": "no"})
        self.assertEqual(rows_of(cfg, routes)["ruleset.review.bypass_uses"].status, V.ERROR)

    def test_unreadable_codeowners_is_error(self):
        self.routes[CO] = Response(403, {"message": "Resource not accessible"})
        rows = rows_of(self.cfg, self.routes)
        self.assertEqual(rows["codeowners.integrity_block"].status, V.ERROR)
        self.assertEqual(rows["codeowners.agents"].status, V.ERROR)


if __name__ == "__main__":
    unittest.main()


# --------------------------------------------------------------------------- review 334 regressions


class Review334Tests(unittest.TestCase):
    def ctx(self):
        c = P.Context("o", "r", "private", "enterprise", "ghas", "main")
        c.user_ids["lead"] = 9
        c.integrity_ready = {}
        return c

    def live_single(self, cfg, c):
        """The live state before beta.5: one default-branch ruleset holding the approvals, no R-review."""
        live = P.branch_ruleset_payload(cfg, c)
        pr = next(r for r in live["rules"] if r["type"] == "pull_request")["parameters"]
        pr.update(required_approving_review_count=1, require_code_owner_review=True, require_last_push_approval=True)
        return live

    def verdict_step(self, cfg, existing):
        return next(s for s in PL.build_plan(cfg, self.ctx(), existing) if "R-verdicts" in s.why)

    def test_mf1_move_into_a_bypassable_review_ruleset_is_weaker(self):
        cfg = cfg_with(["lead"], C.FALLBACK_BYPASS)
        live = self.live_single(cfg, self.ctx())
        ex = PL.Existing(rulesets={"baseline-default-branch": 5}, ruleset_detail={"baseline-default-branch": live})
        weaker = self.verdict_step(cfg, ex).weaker
        for key in P.REVIEW_PARAMS:
            self.assertTrue(any(w.startswith(f"pull_request.{key} moves to R-review") for w in weaker), weaker)

    def test_mf1_same_bypass_already_live_or_two_owners_is_not_weaker(self):
        cfg = cfg_with(["lead"], C.FALLBACK_BYPASS)
        c = self.ctx()
        live = self.live_single(cfg, c)
        review = P.review_ruleset_payload(cfg, c)
        ex = PL.Existing(rulesets={"baseline-default-branch": 5, review["name"]: 6},
                         ruleset_detail={"baseline-default-branch": live, review["name"]: copy.deepcopy(review)})
        self.assertEqual(self.verdict_step(cfg, ex).weaker, [])
        cfg2 = cfg_with(["lead", "sec"])
        live2 = self.live_single(cfg2, c)
        ex2 = PL.Existing(rulesets={"baseline-default-branch": 5}, ruleset_detail={"baseline-default-branch": live2})
        self.assertEqual(self.verdict_step(cfg2, ex2).weaker, [])

    def test_mf3_code_owners_keeps_every_other_line(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            (root / ".harness").mkdir()
            team = ('tier = "free"\nplan = "team"\n# the team\'s own note\n[branch_ruleset]\n'
                    'required_status_checks = ["Final verdict", "Team check"]\n[environments.dev]\n')
            (root / ".harness" / "baseline.toml").write_text(team)
            (root / ".github").mkdir()
            (root / ".github" / "CODEOWNERS").write_text("/src/ @someone\n")
            I.set_code_owners(root, ".harness", ["Lead", "sec"])
            text = (root / ".harness" / "baseline.toml").read_text()
            self.assertTrue(text.startswith(team.rstrip("\n")), text)
            self.assertEqual(tomllib.loads(text)["code_owners"], {"owners": ["lead", "sec"], "single_owner_fallback": ""})
            co = (root / ".github" / "CODEOWNERS").read_text()
            self.assertTrue(co.startswith("/src/ @someone\n") and co.rstrip().endswith(O.END))
            # Again with one owner: the table is updated in place, nothing else moves.
            I.set_code_owners(root, ".harness", ["lead"])
            text2 = (root / ".harness" / "baseline.toml").read_text()
            self.assertEqual(text2.count("[code_owners]"), 1)
            self.assertEqual(tomllib.loads(text2)["code_owners"]["single_owner_fallback"], C.FALLBACK_BYPASS)
            self.assertTrue(text2.startswith(team.rstrip("\n")))
            with self.assertRaises(I.InitError):
                I.set_code_owners(root, ".harness", ["copilot-swe-agent"])

    def test_mf3_code_owners_cli_and_init_refuses_to_rebuild(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            (root / ".harness").mkdir()
            (root / ".harness" / "baseline.toml").write_text('tier = "free"\n')
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                code = cli.main(["code-owners", "--owners", "lead,sec", "--repo-root", str(root)])
            self.assertEqual(code, 0)
            self.assertIn("[code_owners]", (root / ".harness" / "baseline.toml").read_text())
            with self.assertRaises(I.InitError) as cm:
                I.run("o", "r", root, ".harness", TEMPLATE, FakeRunner({}), answers(), True)
            self.assertIn("code-owners", str(cm.exception))

    def test_s2_bypass_use_login_case(self):
        routes = {f"{B}/rulesets/rule-suites?ref=refs/heads/main&time_period=month&rule_suite_result=bypass&per_page=100":
                  Response(200, [{"actor_name": "Lead", "pushed_at": "2026-12-01T00:00:00Z", "after_sha": "abc"}])}
        self.assertEqual(V.bypass_uses_row(FakeRunner(routes), B, "main", "lead").status, V.NOT_CONFIGURED)

    def test_s3_review_ruleset_must_cover_the_default_branch(self):
        cfg = cfg_with(["lead", "sec"])
        routes = compliant_routes(cfg)
        routes[f"{B}/rulesets/4"].data["conditions"] = {"ref_name": {"include": ["refs/heads/other"], "exclude": []}}
        self.assertNotEqual(rows_of(cfg, routes)["ruleset.branch.floor.approvals"].status, V.PASS)
