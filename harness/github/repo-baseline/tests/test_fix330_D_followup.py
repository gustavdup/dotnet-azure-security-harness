"""3.3.0 bucket D follow-up: the I8 addendum (environment, plan and Actions side of the floor), M22
(security owner owns the gate's settings files), M23 (CodeQL workflow state and analysis age), M24
(team permission media type) and M27 (oidc --subject-only never prints a guessed subject).

No network: gh is never called.
"""

from __future__ import annotations

import datetime as dt
import io
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from repobaseline import cli  # noqa: E402
from repobaseline import config as C  # noqa: E402
from repobaseline import init as I  # noqa: E402
from repobaseline import verify as V  # noqa: E402
from repobaseline.gh import Response  # noqa: E402
from test_repo_baseline import FakeRunner, base_cfg, compliant_routes  # noqa: E402

B = "repos/o/r"
ANALYSES = f"{B}/code-scanning/analyses?tool_name=CodeQL&ref=refs/heads/main&per_page=1"


def vcfg(**over):
    return base_cfg(tier="ghas", plan="enterprise", **over)


def rows_for(cfg, mutate=None, visibility="private"):
    routes = compliant_routes(cfg, visibility=visibility)
    if mutate:
        mutate(routes)
    return V.run_verify(cfg, "o", "r", FakeRunner(routes))[0]


def row(rows, rid):
    return next(r for r in rows if r.id == rid)


class ConfigFloorAddendumTests(unittest.TestCase):
    def test_actions_and_security_floor(self):
        for over in ({"actions": {"default_workflow_permissions": "write"}},
                     {"actions": {"can_approve_pull_request_reviews": True}},
                     {"actions": {"allowed_actions": "all"}},
                     {"actions": {"fork_pr_run_workflows": True}},
                     {"actions": {"fork_pr_require_approval": False}},
                     {"security": {"dependabot_alerts": False}},
                     {"security": {"dependabot_security_updates": False}},
                     {"security": {"secret_scanning": False}},
                     {"security": {"push_protection": False}}):
            with self.subTest(over=over), self.assertRaises(C.ConfigError) as cm:
                base_cfg(**over)
            self.assertIn("floor", str(cm.exception))

    def test_harness_main_must_deploy_from_the_default_branch(self):
        for env in ({"deploy_from": "any"}, {"deploy_tag_patterns": ["v*"]}):
            with self.subTest(env=env), self.assertRaises(C.ConfigError):
                base_cfg(environments={"harness-main": env})
        base_cfg(environments={"harness-main": {}})


class HarnessEnvFloorTests(unittest.TestCase):
    """The harness-main environment is checked whatever the config lists."""

    def add_env(self, routes, policy, branches):
        routes[f"{B}/environments?per_page=100"].data["environments"].append(
            {"name": "harness-main", "deployment_branch_policy": policy, "protection_rules": []})
        routes[f"{B}/environments/harness-main/deployment-branch-policies?per_page=100"] = Response(
            200, {"branch_policies": [{"name": n, "type": t} for n, t in branches]})

    def test_config_without_it_live_any_branch_fails(self):
        rows = rows_for(vcfg(), lambda r: self.add_env(r, None, []))
        self.assertEqual(row(rows, "env.harness-main.floor").status, V.FAIL)
        self.assertEqual(V.summarise(rows)["status"], V.FAIL)

    def test_live_extra_branch_fails(self):
        custom = {"protected_branches": False, "custom_branch_policies": True}
        rows = rows_for(vcfg(), lambda r: self.add_env(r, custom, [("main", "branch"), ("feature/*", "branch")]))
        self.assertEqual(row(rows, "env.harness-main.floor").status, V.FAIL)
        rows = rows_for(vcfg(), lambda r: self.add_env(r, custom, [("main", "branch")]))
        self.assertEqual(row(rows, "env.harness-main.floor").status, V.PASS)

    def test_azure_identity_without_the_environment_fails(self):
        def azure(r):
            r[f"{B}/actions/variables/HARNESS_AZURE_CLIENT_ID"] = Response(200, {"name": "HARNESS_AZURE_CLIENT_ID", "value": "x"})
        self.assertEqual(row(rows_for(vcfg(), azure), "env.harness-main.floor").status, V.FAIL)
        self.assertEqual(row(rows_for(vcfg()), "env.harness-main.floor").status, V.PASS)

        def denied(r):
            r[f"{B}/actions/variables/HARNESS_AZURE_CLIENT_ID"] = Response(403, {"message": "Resource not accessible"})
        self.assertEqual(row(rows_for(vcfg(), denied), "env.harness-main.floor").status, V.ERROR)


class RulesetsUnavailableTests(unittest.TestCase):
    def test_free_private_is_never_pass(self):
        cfg = base_cfg(plan="free")
        rows = rows_for(cfg)
        self.assertEqual(row(rows, "ruleset.branch").status, V.ERROR)
        self.assertIn("no required check", row(rows, "ruleset.branch").detail)
        self.assertNotEqual(V.summarise(rows)["status"], V.PASS)

    def test_accepted_reason_is_not_configured(self):
        cfg = base_cfg(plan="free", branch_ruleset={"rulesets_unavailable_reason": "free plan, owner accepts"})
        rows = rows_for(cfg)
        self.assertEqual(row(rows, "ruleset.branch").status, V.NOT_CONFIGURED)
        self.assertIn("owner accepts", row(rows, "ruleset.branch").detail)

    def test_public_free_still_checks_rulesets(self):
        rows = rows_for(base_cfg(plan="free"), visibility="public")
        self.assertEqual(row(rows, "ruleset.branch.floor").status, V.PASS)


class CodeqlTests(unittest.TestCase):
    """M23."""

    def cfg(self):
        return vcfg(security={"code_scanning": "advanced"})

    def setworkflows(self, wfs):
        def m(r):
            r[f"{B}/code-scanning/default-setup"] = Response(200, {"state": "not-configured"})
            r[f"{B}/actions/workflows?per_page=100"] = Response(200, {"workflows": wfs})
        return m

    def test_active_codeql_workflow_passes(self):
        rows = rows_for(self.cfg(), self.setworkflows([{"path": ".github/workflows/codeql.yml", "state": "active"}]))
        self.assertEqual(row(rows, "security.code_scanning").status, V.PASS)
        self.assertEqual(row(rows, "security.code_scanning_recent").status, V.PASS)

    def test_disabled_or_lookalike_workflow_fails(self):
        for wfs in ([{"path": ".github/workflows/codeql.yml", "state": "disabled_manually"}],
                    [{"path": ".github/workflows/not-codeql-backup.yml", "state": "active"}],
                    []):
            with self.subTest(wfs=wfs):
                rows = rows_for(self.cfg(), self.setworkflows(wfs))
                self.assertEqual(row(rows, "security.code_scanning").status, V.FAIL)

    def test_stale_or_missing_analysis_fails(self):
        old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=20)).isoformat()
        for resp, want in ((Response(200, [{"created_at": old}]), V.FAIL),
                           (Response(200, []), V.FAIL),
                           (Response(403, {"message": "Resource not accessible by integration"}), V.ERROR)):
            with self.subTest(want=want, status=resp.status):
                rows = rows_for(self.cfg(), lambda r, resp=resp: r.__setitem__(ANALYSES, resp))
                self.assertEqual(row(rows, "security.code_scanning_recent").status, want)


class CodeownersTests(unittest.TestCase):
    """M22."""

    def answers(self, **over):
        d = {"dev_lead": "lead", "code_owners": ["lead"], "security_owner": "@acme/sec", "prod_reviewers": ["a", "b"], "plan": "enterprise"}
        d.update(over)
        return I.from_mapping(d)

    def test_gate_settings_files_are_the_security_owners(self):
        rows = {}
        for ln in I.codeowners_block(self.answers(), ".harness").splitlines():
            if ln and not ln.startswith("#"):
                p, *who = ln.split()
                rows[p] = " ".join(who)
        for f in ("rollout.yml", "suppressions.yml", "alert-routes.yml", "owners.yml", "baseline.toml", "baselines/"):
            self.assertEqual(rows[f"/.harness/{f}"], "@acme/sec", f)
        self.assertEqual(rows["/.harness/"], "@lead")
        self.assertEqual(rows["/.github/"], "@acme/sec @lead")

    def test_lines_after_the_block_warn(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            (root / ".github").mkdir()
            (root / ".github" / "CODEOWNERS").write_text(
                I.codeowners_block(self.answers(), ".harness") + "/.harness/suppressions.yml @someone\n")
            err = io.StringIO()
            with redirect_stderr(err):
                I.write_all(root, ".harness", (Path(__file__).resolve().parent.parent / "baseline.toml").read_text(),
                            self.answers(), "private")
            self.assertIn("after the harness block", err.getvalue())
            self.assertEqual(I.lines_after_block((root / ".github" / "CODEOWNERS").read_text()),
                             ["/.harness/suppressions.yml @someone"])


class AnonymousAllowlistTests(unittest.TestCase):
    """M33 (bucket H request): the allowlist named in app.yml is a security-owner row."""

    def answers(self):
        return I.from_mapping({"dev_lead": "lead", "code_owners": ["lead"], "security_owner": "@acme/sec", "prod_reviewers": ["a", "b"],
                               "plan": "enterprise"})

    def write_app(self, root, line):
        (root / ".harness").mkdir(parents=True, exist_ok=True)
        (root / ".harness" / "app.yml").write_text(
            "version: 1\n# anonymous_allowlist_file: commented/out.txt\n" + line + "\n")

    def test_allowlist_row_is_the_security_owners(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            self.write_app(root, "anonymous_allowlist_file: test/App.SecurityTests/Security/anonymous-allowlist.txt")
            self.assertEqual(I.anonymous_allowlist(root, ".harness"),
                             "test/App.SecurityTests/Security/anonymous-allowlist.txt")
            I.write_all(root, ".harness", (Path(__file__).resolve().parent.parent / "baseline.toml").read_text(),
                        self.answers(), "private")
            co = (root / ".github" / "CODEOWNERS").read_text()
            line = next(ln for ln in co.splitlines() if "anonymous-allowlist.txt" in ln)
            self.assertEqual(line.split(), ["/test/App.SecurityTests/Security/anonymous-allowlist.txt", "@acme/sec"])

    def test_no_allowlist_no_row(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            self.write_app(root, "")
            self.assertEqual(I.anonymous_allowlist(root, ".harness"), "")
            self.assertEqual(I.anonymous_allowlist(root / "missing", ".harness"), "")

    def test_odd_path_refused_before_writing(self):
        template = (Path(__file__).resolve().parent.parent / "baseline.toml").read_text()
        for bad in ('"../outside.txt"', '"a b.txt"', "a b.txt", "/etc/x", "x\\y"):
            with self.subTest(bad=bad), tempfile.TemporaryDirectory() as t:
                root = Path(t)
                self.write_app(root, f"anonymous_allowlist_file: {bad}")
                with self.assertRaises(I.InitError) as cm:
                    I.write_all(root, ".harness", template, self.answers(), "private")
                self.assertIn("anonymous_allowlist_file", str(cm.exception))
                self.assertFalse((root / ".harness" / "baseline.toml").exists())


class TeamPermissionTests(unittest.TestCase):
    """M24: the permission check asks for the repository media type, and copes with a 204."""

    class Fake:
        def __init__(self, routes):
            self.routes, self.accepts = routes, {}

        def get(self, path, accept=None):
            self.accepts[path] = accept
            return self.routes.get(path, Response(404, {"message": "Not Found"}))

    def test_media_type_sent(self):
        f = self.Fake({"orgs/acme/teams/sec/repos/acme/app": Response(200, {"permissions": {"push": True}})})
        self.assertEqual(I.team_repo_permissions(f, "acme", "sec", "acme", "app"), {"push": True})
        self.assertEqual(f.accepts["orgs/acme/teams/sec/repos/acme/app"], I.TEAM_REPO_MEDIA_TYPE)

    def test_204_falls_back_to_the_team_repo_list(self):
        f = self.Fake({"orgs/acme/teams/sec/repos/acme/app": Response(204),
                       "orgs/acme/teams/sec/repos?per_page=100": Response(200, [
                           {"full_name": "acme/other", "permissions": {"admin": True}},
                           {"full_name": "acme/app", "permissions": {"push": True, "admin": False}}])})
        self.assertEqual(I.team_repo_permissions(f, "acme", "sec", "acme", "app"), {"push": True, "admin": False})

    def test_no_access(self):
        self.assertEqual(I.team_repo_permissions(self.Fake({}), "acme", "sec", "acme", "app"), {})


class OidcSubjectOnlyTests(unittest.TestCase):
    """M27."""

    def run_cli(self, routes, *extra):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(cli, "GhRunner", lambda **k: FakeRunner(routes)), redirect_stdout(out), \
                redirect_stderr(err):
            code = cli.main(["--config", str(Path(__file__).resolve().parent.parent / "baseline.toml"),
                             "oidc", "--repo", "o/r", "--subject-only", *extra])
        return code, out.getvalue()

    def test_unreadable_prefix_exits_non_zero(self):
        code, out = self.run_cli({})
        self.assertEqual(code, 2)
        self.assertEqual(out, "")

    def test_immutable_without_ids_exits_non_zero(self):
        code, _ = self.run_cli({f"{B}/actions/oidc/customization/sub": Response(200, {"use_immutable_subject": True})})
        self.assertEqual(code, 2)

    def test_allow_assumed_and_offline_print_the_classic_form(self):
        for flag in ("--allow-assumed", "--offline"):
            code, out = self.run_cli({}, flag)
            self.assertEqual((code, out.strip()), (0, "repo:o/r:environment:harness-main"), flag)

    def test_read_prefix_prints(self):
        code, out = self.run_cli({f"{B}/actions/oidc/customization/sub": Response(200, {"use_default": True})})
        self.assertEqual((code, out.strip()), (0, "repo:o/r:environment:harness-main"))


if __name__ == "__main__":
    unittest.main()
