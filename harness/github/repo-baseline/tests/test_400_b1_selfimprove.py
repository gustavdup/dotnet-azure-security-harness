"""4.0.0 (group B1): repo-baseline for self-improvement. The labels, the environment
harness-self-improve (default branch only), the variables (never the master switch), no
self-improvement secret at repo or organisation level, the CODEOWNERS floor for agent-locked paths,
extra deployment branches for an environment (RB: harness-release from the gate branches), and
init keeping owners.yml's other blocks.

No network: gh is never called.
"""

from __future__ import annotations

import importlib
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from repobaseline import cli  # noqa: E402
from repobaseline import config as C  # noqa: E402
from repobaseline import generate as G  # noqa: E402
from repobaseline import init as I  # noqa: E402
from repobaseline import payloads as P  # noqa: E402
from repobaseline import planner as PL  # noqa: E402
from repobaseline import selfimprove as SI  # noqa: E402
from repobaseline import verify as V  # noqa: E402
from repobaseline.gh import Response  # noqa: E402
from test_repo_baseline import (DEPENDABOT, REPO_CONFIG, FakeRunner, base_cfg, codeowners_response,  # noqa: E402
                                compliant_routes, ctx)

B = "repos/o/r"
CO = f"{B}/contents/.github/CODEOWNERS?ref=main"
LABELS = f"{B}/labels?per_page=100"
SWITCH = f"{B}/actions/variables/HARNESS_SELF_IMPROVE"
REPO_SECRETS = f"{B}/actions/secrets?per_page=100"
ORG_SECRETS = f"{B}/actions/organization-secrets?per_page=100"
TEMPLATE = Path(__file__).resolve().parent.parent / "baseline.toml"
HARNESS_LIB = Path(__file__).resolve().parents[3] / "lib"


def cfg_ghas(**over):
    return base_cfg(tier="ghas", plan="enterprise", **over)


def run(cfg, mutate=None):
    routes = compliant_routes(cfg)
    if mutate:
        mutate(routes)
    runner = FakeRunner(routes)
    return V.run_verify(cfg, "o", "r", runner)[0], runner


def row(rows, rid):
    return next(r for r in rows if r.id == rid)


def secrets(*names):
    return Response(200, {"total_count": len(names), "secrets": [{"name": n} for n in names]})


def env_entry(name, policy=None):
    return {"name": name, "protection_rules": [],
            "deployment_branch_policy": policy if policy is not None else
            {"protected_branches": False, "custom_branch_policies": True}}


def with_si_env(routes, policy=None, branches=(("main", "branch"),)):
    routes[f"{B}/environments?per_page=100"].data["environments"].append(env_entry(SI.ENVIRONMENT, policy))
    routes[f"{B}/environments/{SI.ENVIRONMENT}/deployment-branch-policies?per_page=100"] = Response(200, {
        "branch_policies": [{"name": n, "type": t} for n, t in branches]})


class NamesContractTests(unittest.TestCase):
    """repo-baseline reads the one list (harnesslib/selfimprove/names.py) and never copies it."""

    def test_same_names_as_the_harness_library(self):
        sys.path.insert(0, str(HARNESS_LIB))
        try:
            names = importlib.import_module("harnesslib.selfimprove.names")
        finally:
            sys.path.remove(str(HARNESS_LIB))
        self.assertEqual([x["name"] for x in SI.labels()], list(names.LABELS))
        self.assertEqual({x["name"]: (x["color"], x["description"]) for x in SI.labels()}, names.LABELS)
        self.assertEqual(SI.ENVIRONMENT, names.ENVIRONMENT)
        self.assertEqual(SI.VARIABLES, tuple(names.VARIABLES))
        self.assertEqual(SI.SECRETS, tuple(names.SECRETS))
        self.assertNotIn(names.VAR_SWITCH, SI.MANAGED_VARIABLES)
        self.assertIn(names.SETTINGS_FILE, C.SETTINGS_FILES)
        self.assertIn(names.IGNORES_FILE, C.SETTINGS_FILES)

    def test_every_probe_is_agent_locked(self):
        # The CODEOWNERS floor covers paths HX-BOTPR also locks (harnesslib/agentpaths.py, group G1).
        sys.path.insert(0, str(HARNESS_LIB))
        try:
            agentpaths = importlib.import_module("harnesslib.agentpaths")
        finally:
            sys.path.remove(str(HARNESS_LIB))
        for probe in SI.AGENT_LOCKED_PROBES:
            self.assertTrue(agentpaths.is_locked(probe), probe)
        for name in SI.SETTINGS_FILES:
            self.assertTrue(agentpaths.is_locked(f".harness/{name}"), name)

    def test_switch_rule(self):
        for value, on in (("on", True), (" on\n", True), ("On", False), ("true", False), ("", False), (None, False)):
            self.assertEqual(SI.variable_on(value), on, value)


class LabelTests(unittest.TestCase):
    def test_every_label_is_required_with_the_contract_colour(self):
        cfg = C.parse_config({}, DEPENDABOT)
        req = {x["name"]: x for x in cfg["labels"]["required"]}
        for lab in SI.labels():
            self.assertEqual(req[lab["name"]], lab)
        for name in ("harness-si", "si:new-gate", "harness-waiting", "harness-go-ahead", "harness-needs-human",
                     "harness-raise:attempts", "harness-raise:budget", "si:snooze", "si:wontfix", "si-reject:unsafe"):
            self.assertIn(name, req)
        self.assertIn("dependencies", req)   # Dependabot's still there

    def test_contract_wins_over_a_configured_colour(self):
        cfg = C.parse_config({"labels": {"label": [{"name": "harness-go-ahead", "color": "000000"}]}})
        go = next(x for x in cfg["labels"]["required"] if x["name"] == "harness-go-ahead")
        self.assertEqual(go["color"], SI.names.LABELS["harness-go-ahead"][0])

    def test_switched_off_and_validated(self):
        cfg = C.parse_config({"labels": {"self_improve": False}})
        self.assertFalse({x["name"] for x in SI.labels()} & {x["name"] for x in cfg["labels"]["required"]})
        with self.assertRaises(C.ConfigError):
            C.parse_config({"labels": {"self_improve": "yes"}})

    def test_shipped_config_requires_them(self):
        cfg = C.load_config(REPO_CONFIG)
        self.assertTrue(cfg["labels"]["self_improve"])
        self.assertLessEqual({x["name"] for x in SI.labels()}, {x["name"] for x in cfg["labels"]["required"]})

    def test_plan_creates_only_the_missing_ones(self):
        cfg = C.parse_config({})
        have = {x["name"].lower() for x in cfg["labels"]["required"]} - {"harness-go-ahead", "si:snooze"}
        steps = PL.build_plan(cfg, ctx(), PL.Existing(labels=have))
        posts = [s.body for s in steps if s.kind == "write" and s.path.endswith("/labels")]
        self.assertEqual([p["name"] for p in posts], ["harness-go-ahead", "si:snooze"])
        self.assertEqual(posts[0]["color"], SI.names.LABELS["harness-go-ahead"][0])

    def test_verify_fails_on_a_missing_label_and_says_why(self):
        cfg = cfg_ghas()
        rows, _ = run(cfg, lambda r: r.__setitem__(LABELS, Response(200, [
            {"name": x["name"]} for x in cfg["labels"]["required"] if x["name"] != "harness-waiting"])))
        r = row(rows, "labels.harness-waiting")
        self.assertEqual(r.status, V.FAIL)
        self.assertIn("self-improvement", r.detail)
        self.assertEqual(row(rows, "labels.harness-go-ahead").status, V.PASS)

    def test_more_than_100_labels_are_paged(self):
        cfg = cfg_ghas()
        filler = [{"name": f"team-{i}"} for i in range(100)]
        rest = [{"name": x["name"]} for x in cfg["labels"]["required"]]

        def m(r):
            r[LABELS] = Response(200, filler)
            r[LABELS + "&page=2"] = Response(200, rest)
        rows, runner = run(cfg, m)
        self.assertIn(LABELS + "&page=2", runner.calls)
        self.assertTrue(all(x.status == V.PASS for x in rows if x.id.startswith("labels.")))
        names, status = cli.list_labels(FakeRunner({LABELS: Response(200, filler), LABELS + "&page=2": Response(200, rest)}), B)
        self.assertEqual(status, 0)
        self.assertIn("harness-si", names)
        self.assertIn("team-7", names)

    def test_list_labels_reports_an_unreadable_page(self):
        names, status = cli.list_labels(FakeRunner({LABELS: Response(200, [{"name": "x"}] * 100),
                                                    LABELS + "&page=2": Response(403, {})}), B)
        self.assertIsNone(names)
        self.assertEqual(status, 403)


class VariableConfigTests(unittest.TestCase):
    def load(self, values):
        return C.parse_config({"harness_variables": {"self_improve": values}})

    def test_the_switch_is_refused(self):
        with self.assertRaises(C.ConfigError) as e:
            self.load({"HARNESS_SELF_IMPROVE": "on"})
        self.assertIn("setup.sh self-improve", str(e.exception))

    def test_a_secret_name_is_refused(self):
        for name in SI.SECRETS:
            with self.subTest(name=name), self.assertRaises(C.ConfigError) as e:
                self.load({name: "x"})
            self.assertIn("environment secret", str(e.exception))

    def test_unknown_and_non_text_values_are_refused(self):
        for values in ({"HARNESS_SI_SOMETHING": "x"}, {"OTHER": "x"}, {"HARNESS_AGENT_LOGINS": 3},
                       {"HARNESS_AGENT_LOGINS": "a;rm -rf"}, "not a table"):
            with self.subTest(values=values), self.assertRaises(C.ConfigError):
                self.load(values)

    def test_a_credential_value_is_refused(self):
        for value in ("ghp_" + "a" * 36, "github_pat_" + "b" * 30, "sk-ant-" + "c" * 20):
            with self.subTest(value=value[:8]), self.assertRaises(C.ConfigError) as e:
                self.load({"HARNESS_SI_APP_ID": value})
            self.assertIn("looks like a credential", str(e.exception))

    def test_managed_values_skip_empty(self):
        cfg = self.load({"HARNESS_AGENT_LOGINS": " harness-bot[bot], agent-user ", "HARNESS_FULL_DRAFT_AUTHORS": "",
                         "HARNESS_SI_APP_ID": "12345"})
        self.assertEqual(SI.managed_values(cfg), {"HARNESS_AGENT_LOGINS": "harness-bot[bot], agent-user",
                                                  "HARNESS_SI_APP_ID": "12345"})

    def test_shipped_config_manages_none(self):
        self.assertEqual(SI.managed_values(C.load_config(REPO_CONFIG)), {})


class VariablePlanTests(unittest.TestCase):
    def cfg(self):
        return C.parse_config({"harness_variables": {"self_improve": {"HARNESS_AGENT_LOGINS": "agent-user",
                                                                     "HARNESS_SI_APP_ID": "12345"}}})

    def test_never_writes_the_switch(self):
        for ex in (None, PL.Existing(variables={"HARNESS_SELF_IMPROVE": "off"})):
            steps = PL.build_plan(self.cfg(), ctx(), ex)
            self.assertFalse([s for s in steps if s.kind == "write" and "HARNESS_SELF_IMPROVE" in (s.path + str(s.body))])
            note = next(s for s in steps if "HARNESS_SELF_IMPROVE" in s.why)
            self.assertEqual(note.kind, "note")
            self.assertIn("setup.sh self-improve on|off", note.note)

    def test_writes_create_update_or_nothing(self):
        steps = PL.build_plan(self.cfg(), ctx(), PL.Existing(variables={"HARNESS_AGENT_LOGINS": None,
                                                                        "HARNESS_SI_APP_ID": "999"}))
        agent = next(s for s in steps if "HARNESS_AGENT_LOGINS" in s.why)
        self.assertEqual((agent.kind, agent.method, agent.path), ("write", "POST", "repos/o/r/actions/variables"))
        app = next(s for s in steps if "HARNESS_SI_APP_ID" in s.why)
        self.assertEqual((app.method, app.path), ("PATCH", "repos/o/r/actions/variables/HARNESS_SI_APP_ID"))
        same = PL.build_plan(self.cfg(), ctx(), PL.Existing(variables={"HARNESS_AGENT_LOGINS": "agent-user",
                                                                       "HARNESS_SI_APP_ID": "12345"}))
        self.assertEqual({s.kind for s in same if "HARNESS_SI_APP_ID" in s.why or "HARNESS_AGENT" in s.why}, {"note"})
        offline = PL.build_plan(self.cfg(), ctx())
        self.assertEqual(next(s for s in offline if "HARNESS_SI_APP_ID" in s.why).method, "PATCH")


class VerifyVariableTests(unittest.TestCase):
    def test_switch_row_is_information_only(self):
        cfg = cfg_ghas()
        rows, _ = run(cfg)
        r = row(rows, "variables.HARNESS_SELF_IMPROVE")
        self.assertEqual(r.status, V.PASS)
        self.assertIn("off", r.detail)
        for value, word in (("on", "on:"), ("yes", "not \"on\"")):
            rows, _ = run(cfg, lambda rt: rt.__setitem__(SWITCH, Response(200, {"value": value})))
            r = row(rows, "variables.HARNESS_SELF_IMPROVE")
            self.assertEqual(r.status, V.PASS)
            self.assertIn(word, r.detail)

    def test_managed_variable_compared(self):
        cfg = cfg_ghas(harness_variables={"self_improve": {"HARNESS_AGENT_LOGINS": "agent-user"}})
        path = f"{B}/actions/variables/HARNESS_AGENT_LOGINS"
        for resp, want in ((Response(200, {"value": "agent-user"}), V.PASS),
                           (Response(200, {"value": "someone-else"}), V.FAIL),
                           (Response(404, {}), V.FAIL),
                           (Response(403, {}), V.ERROR)):
            rows, _ = run(cfg, lambda rt: rt.__setitem__(path, resp))
            self.assertEqual(row(rows, "variables.HARNESS_AGENT_LOGINS").status, want, resp.status)

    def test_unmanaged_variables_are_not_judged(self):
        rows, _ = run(cfg_ghas())
        self.assertFalse([r for r in rows if r.id == "variables.HARNESS_AGENT_LOGINS"])


class SecretRowTests(unittest.TestCase):
    def status(self, mutate):
        rows, _ = run(cfg_ghas(), mutate)
        return row(rows, "secrets.self_improve")

    def test_clean_passes(self):
        def m(r):
            r[REPO_SECRETS] = secrets("DEPLOY_KEY")
            r[ORG_SECRETS] = secrets("ORG_NPM_TOKEN")
        self.assertEqual(self.status(m).status, V.PASS)

    def test_each_secret_at_repo_level_fails(self):
        for name in (*SI.SECRETS, "HARNESS_SI_FUTURE_TOKEN"):
            with self.subTest(name=name):
                r = self.status(lambda rt: rt.__setitem__(REPO_SECRETS, secrets("DEPLOY_KEY", name)))
                self.assertEqual(r.status, V.FAIL)
                self.assertIn(f"{name} (repo)", r.detail)
                self.assertIn(SI.ENVIRONMENT, r.detail)

    def test_an_organisation_secret_visible_to_the_repo_fails(self):
        r = self.status(lambda rt: rt.__setitem__(ORG_SECRETS, secrets("HARNESS_SI_COPILOT_TOKEN")))
        self.assertEqual(r.status, V.FAIL)
        self.assertIn("(organisation)", r.detail)

    def test_no_access_is_error_while_on_and_not_configured_while_off(self):
        def denied(on):
            def m(rt):
                rt[REPO_SECRETS] = Response(403, {"message": "Resource not accessible"})
                if on:
                    rt[SWITCH] = Response(200, {"value": "on"})
            return m
        r = self.status(denied(True))
        self.assertEqual(r.status, V.ERROR)
        self.assertIn("Secrets: read", r.detail)
        r = self.status(denied(False))
        self.assertEqual(r.status, V.NOT_CONFIGURED)

    def test_only_get_and_names(self):
        _, runner = run(cfg_ghas(), lambda rt: rt.__setitem__(REPO_SECRETS, secrets("HARNESS_SI_AGENT_TOKEN")))
        self.assertIn(REPO_SECRETS, runner.calls)
        self.assertFalse([c for c in runner.calls if "/secrets/" in c])   # never one secret by name


class EnvironmentFloorTests(unittest.TestCase):
    def test_config_refuses_any_other_branch(self):
        for env in ({"deploy_from": "any"}, {"deploy_tag_patterns": ["v*"]}, {"deploy_branch_patterns": ["feature/**"]}):
            with self.subTest(env=env), self.assertRaises(C.ConfigError) as e:
                base_cfg(environments={SI.ENVIRONMENT: env})
            self.assertIn("floor: environments.harness-self-improve", str(e.exception))

    def test_shipped_config_plans_it_main_only(self):
        cfg = C.load_config(REPO_CONFIG)
        self.assertIn(SI.ENVIRONMENT, cfg["environments"])
        steps = PL.build_plan(cfg, ctx())
        pols = [s.body for s in steps if s.path.endswith(f"/environments/{SI.ENVIRONMENT}/deployment-branch-policies")]
        self.assertEqual(pols, [{"name": "main", "type": "branch"}])

    def _pre_400_config(self, d):
        """A baseline.toml as 3.4.0 wrote it: the template without the harness-self-improve block."""
        text = TEMPLATE.read_text(encoding="utf-8")
        start = text.index(f"[environments.{SI.ENVIRONMENT}]")
        end = text.index("[environments.", start + 1)
        p = Path(d) / "baseline.toml"
        p.write_text(text[:start] + text[end:], encoding="utf-8")
        return C.load_config(p)

    def _si_steps(self, steps):
        return [s for s in steps if f"/environments/{SI.ENVIRONMENT}" in (s.path or "")
                or f"'{SI.ENVIRONMENT}'" in s.why]

    def test_pre_400_config_still_plans_it_main_only(self):
        """SETUP-3: a 3.4.0 baseline.toml (no block) plans the environment and its branch policy, with
        the same settings as the 4.0.0 template block."""
        with tempfile.TemporaryDirectory() as d:
            old = self._pre_400_config(d)
        self.assertNotIn(SI.ENVIRONMENT, old["environments"])   # verify still reads the config as written
        new = C.load_config(TEMPLATE)
        got = [(s.method, s.path, s.body) for s in self._si_steps(PL.build_plan(old, ctx()))]
        want = [(s.method, s.path, s.body) for s in self._si_steps(PL.build_plan(new, ctx()))]
        self.assertEqual(got, want)
        self.assertEqual([b for m, p, b in got if p.endswith("/deployment-branch-policies")],
                         [{"name": "main", "type": "branch"}])
        put = [b for m, p, b in got if m == "PUT"]
        self.assertEqual(len(put), 1)
        self.assertEqual(put[0]["deployment_branch_policy"],
                         {"protected_branches": False, "custom_branch_policies": True})

    def test_unlisted_environment_is_read_before_apply(self):
        """resolve reads its live branch policies too, so a second --apply does not add the policy again."""
        cfg = cfg_ghas()
        routes = compliant_routes(cfg)
        routes[f"{B}"] = Response(200, {"visibility": "private", "default_branch": "main",
                                        "permissions": {"admin": True}, "owner": {"type": "User"}})
        with_si_env(routes)
        runner = FakeRunner(routes)
        _, existing, _ = cli.resolve(cfg, "o", "r", runner)
        self.assertEqual(existing.branch_policies.get(SI.ENVIRONMENT), {("main", "branch")})
        steps = self._si_steps(PL.build_plan(cfg, ctx(), existing))
        self.assertFalse([s for s in steps if s.method == "POST"])
        self.assertTrue([s for s in steps if s.kind == "note" and "Already present" in s.note])

    def test_explicit_block_wins(self):
        cfg = base_cfg(environments={SI.ENVIRONMENT: {"wait_timer": 5}})
        puts = [s for s in self._si_steps(PL.build_plan(cfg, ctx(visibility="public"))) if s.method == "PUT"]
        self.assertEqual(len(puts), 1)
        self.assertEqual(puts[0].body["wait_timer"], 5)
        self.assertEqual(C.plan_environments(cfg)[SI.ENVIRONMENT]["wait_timer"], 5)

    def test_verify_whatever_the_config_lists(self):
        cfg = cfg_ghas()   # no harness-self-improve in the config
        rid = f"env.{SI.ENVIRONMENT}.floor"
        rows, _ = run(cfg)
        self.assertEqual(row(rows, rid).status, V.PASS)   # absent, switch off
        rows, _ = run(cfg, lambda r: r.__setitem__(SWITCH, Response(200, {"value": "on"})))
        self.assertEqual(row(rows, rid).status, V.FAIL)   # absent, switch on: first job would create it open
        rows, _ = run(cfg, lambda r: r.__setitem__(SWITCH, Response(500, {})))
        self.assertEqual(row(rows, rid).status, V.ERROR)
        rows, _ = run(cfg, with_si_env)
        self.assertEqual(row(rows, rid).status, V.PASS)
        rows, _ = run(cfg, lambda r: with_si_env(r, branches=(("main", "branch"), ("feature/**", "branch"))))
        self.assertEqual(row(rows, rid).status, V.FAIL)
        rows, _ = run(cfg, lambda r: with_si_env(r, policy={"protected_branches": True, "custom_branch_policies": False}))
        self.assertEqual(row(rows, rid).status, V.FAIL)

    def test_unreadable_environments_list_is_error(self):
        rows, _ = run(cfg_ghas(), lambda r: r.__setitem__(f"{B}/environments?per_page=100", Response(403, {})))
        self.assertEqual(row(rows, f"env.{SI.ENVIRONMENT}.floor").status, V.ERROR)


class DeployBranchPatternTests(unittest.TestCase):
    """RB: harness-release must also deploy from the gate branches (beta releases)."""

    def cfg(self, **env):
        return base_cfg(environments={"harness-release": {"deploy_branch_patterns": ["feature/**"], **env}})

    def test_plan_adds_the_branch_policies(self):
        steps = PL.build_plan(self.cfg(), ctx())
        pols = [s.body for s in steps if s.path.endswith("/environments/harness-release/deployment-branch-policies")]
        self.assertEqual(pols, [{"name": "main", "type": "branch"}, {"name": "feature/**", "type": "branch"}])
        self.assertEqual(P.deployment_branch_policies({"deploy_from": "default_branch", "deploy_tag_patterns": [],
                                                       "deploy_branch_patterns": ["main"]}, "main"),
                         [{"name": "main", "type": "branch"}])

    def test_verify_wants_them(self):
        cfg = self.cfg()
        path = f"{B}/environments/harness-release/deployment-branch-policies?per_page=100"

        def m(branches):
            def f(r):
                r[f"{B}/environments?per_page=100"].data["environments"].append(env_entry("harness-release"))
                r[path] = Response(200, {"branch_policies": [{"name": n, "type": "branch"} for n in branches]})
            return f
        rows, _ = run(cfg, m(["main", "feature/**"]))
        self.assertEqual(row(rows, "env.harness-release.deployment_branches").status, V.PASS)
        rows, _ = run(cfg, m(["main"]))
        self.assertEqual(row(rows, "env.harness-release.deployment_branches").status, V.FAIL)

    def test_refused_where_it_cannot_apply(self):
        for env in ({"deploy_from": "any"}, {"deploy_branch_patterns": ["bad pattern!"]},
                    {"deploy_branch_patterns": "feature/**"}):
            with self.subTest(env=env), self.assertRaises(C.ConfigError):
                self.cfg(**env)
        with self.assertRaises(C.ConfigError):
            base_cfg(environments={"harness-main": {"deploy_branch_patterns": ["feature/**"]}})


class CodeownersAgentFloorTests(unittest.TestCase):
    FULL = "/.github/ @o/sec\n/tools/repo-baseline/ @o/sec\n" + SI.codeowners_lines("@o/sec")

    def floor(self, text):
        rows, _ = run(base_cfg(), lambda r: r.__setitem__(CO, codeowners_response(text)))
        return row(rows, "codeowners.floor")

    def test_full_passes(self):
        r = self.floor(self.FULL)
        self.assertEqual(r.status, V.PASS, r.detail)
        self.assertIn("agent-locked", r.detail)

    def test_each_unowned_agent_path_fails_naming_it(self):
        for probe in SI.AGENT_LOCKED_PROBES:
            if probe.startswith(".github/"):
                continue   # owned by /.github/; checked below
            with self.subTest(probe=probe):
                r = self.floor(self.FULL + f"/{probe}\n")   # a later line with no owner wins
                self.assertEqual(r.status, V.FAIL, r.detail)
                self.assertIn(probe, r.detail)

    def test_agent_files_under_github_are_probed(self):
        for probe in (".github/hooks/harness-guard.json", ".github/agents/harness-self-improve.agent.md",
                      ".github/copilot-instructions.md"):
            with self.subTest(probe=probe):
                r = self.floor(self.FULL + f"/{probe}\n")
                self.assertEqual(r.status, V.FAIL)
                self.assertIn(probe, r.detail)

    def test_nested_instruction_files_need_the_unanchored_lines(self):
        anchored = self.FULL.replace("AGENTS.md @o/sec", "/AGENTS.md @o/sec")
        r = self.floor(anchored)
        self.assertEqual(r.status, V.FAIL)
        self.assertIn("src/App/AGENTS.md", r.detail)

    def test_settings_files_of_self_improvement_are_probed(self):
        for name in SI.SETTINGS_FILES:
            with self.subTest(name=name):
                r = self.floor(self.FULL + f"/tools/repo-baseline/{name}\n")
                self.assertEqual(r.status, V.FAIL)
                self.assertIn(name, r.detail)

    def test_generate_and_init_satisfy_the_floor(self):
        cfg = base_cfg()
        self.assertEqual(self.floor(G.codeowners(cfg)).status, V.PASS)
        cfg2 = base_cfg(config_path_in_repo=".harness/baseline.toml")
        block = I.codeowners_block(I.from_mapping({"dev_lead": "lead", "code_owners": ["lead"], "security_owner": "@acme/sec",
                                                   "required_approvals": 1, "prod_reviewers": ["a", "b"],
                                                   "plan": "enterprise"}), ".harness")
        rows, _ = run(cfg2, lambda r: r.__setitem__(CO, codeowners_response(block)))
        self.assertEqual(row(rows, "codeowners.floor").status, V.PASS)
        # Scanner ignore files are suppressions: the security owner alone; instructions: both.
        self.assertEqual(V.codeowners_owner(block, "src/.gitleaksignore"), ["@acme/sec"])
        self.assertEqual(sorted(V.codeowners_owner(block, "src/App/CLAUDE.md")), ["@acme/sec", "@lead"])
        self.assertEqual(V.codeowners_owner(block, ".harness/self-improve.yml"), ["@acme/sec"])
        self.assertEqual(V.codeowners_owner(block, ".harness/self-improve-ignores.yml"), ["@acme/sec"])

    def test_shipped_config_lists_the_patterns(self):
        paths = tomllib.loads(TEMPLATE.read_text())["codeowners"]["paths"]
        for p, _ in SI.AGENT_LOCKED_PATTERNS:
            self.assertIn(p, paths)


class OwnersYmlTests(unittest.TestCase):
    def test_rerun_keeps_routes(self):
        a = I.from_mapping({"dev_lead": "lead", "code_owners": ["lead"], "security_owner": "@acme/sec", "required_approvals": 1,
                            "prod_reviewers": ["rel1", "@rel2"], "plan": "enterprise"})
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / ".harness").mkdir()
            (root / ".harness" / "owners.yml").write_text(
                "version: 1\nowners:\n  \"[Dev lead]\": \"@old\"\n\n# Who gets which task\nroutes:\n"
                "  - paths: [\"src/**\"]\n    to: \"@acme/app\"\n", encoding="utf-8")
            I.write_all(root, ".harness", TEMPLATE.read_text(), a, "private")
            text = (root / ".harness" / "owners.yml").read_text()
        self.assertIn('"[Dev lead]": "@lead"', text)
        self.assertNotIn("@old", text)
        self.assertIn("# Who gets which task\nroutes:\n  - paths: [\"src/**\"]\n    to: \"@acme/app\"\n", text)
        self.assertEqual(text.count("owners:"), 1)

    def test_fresh_file_has_no_extra_blocks(self):
        a = I.from_mapping({"dev_lead": "lead", "code_owners": ["lead"], "security_owner": "@acme/sec", "required_approvals": 1,
                            "prod_reviewers": ["rel1", "@rel2"], "plan": "enterprise"})
        self.assertEqual(I.owners_yml(a), I.owners_yml(a, ""))
        self.assertTrue(I.owners_yml(a).endswith('"[Network owner]": "@acme/sec"\n'))


if __name__ == "__main__":
    unittest.main()
