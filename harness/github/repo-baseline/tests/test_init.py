"""repo-baseline init: answers, owner checks (read only), the files it writes."""

import io
import sys
import tempfile
import tomllib
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from repobaseline import cli  # noqa: E402
from repobaseline import config as C  # noqa: E402
from repobaseline import init as I  # noqa: E402
from repobaseline import selfimprove as SI  # noqa: E402
from repobaseline.gh import Response  # noqa: E402

TEMPLATE = Path(__file__).resolve().parent.parent / "baseline.toml"


class Fake:
    """Answers GETs from a dict; anything else fails the test."""

    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def get(self, path, accept=None):
        self.calls.append(path)
        r = self.routes.get(path, Response(404, {"message": "Not Found"}))
        return Response(r.status, r.data, r.error, path)

    def send(self, *a, **k):  # pragma: no cover
        raise AssertionError("init must not write to GitHub")


def org_routes(team_push=True, members=3, user_perm="write"):
    return {
        "repos/acme/app": Response(200, {"visibility": "private", "owner": {"type": "Organization"}}),
        "orgs/acme/teams/sec": Response(200, {"id": 7}),
        "orgs/acme/teams/sec/repos/acme/app": Response(200, {"permissions": {"push": team_push}}),
        "orgs/acme/teams/sec/members?per_page=100": Response(200, [{"login": f"m{i}"} for i in range(members)]),
        "users/lead": Response(200, {"id": 1, "type": "User"}),
        "repos/acme/app/collaborators/lead/permission": Response(200, {"permission": user_perm}),
        "users/rel1": Response(200, {"id": 2, "type": "User"}),
        "repos/acme/app/collaborators/rel1/permission": Response(200, {"permission": "admin"}),
        "users/rel2": Response(200, {"id": 3, "type": "User"}),
        "repos/acme/app/collaborators/rel2/permission": Response(200, {"permission": "maintain"}),
    }


def answers(**over):
    d = {"dev_lead": "lead", "code_owners": ["lead"], "security_owner": "@acme/sec", "required_approvals": 1,
         "prod_reviewers": ["rel1", "@rel2"], "plan": "enterprise"}
    d.update(over)
    return I.from_mapping(d)


class AnswerTests(unittest.TestCase):
    def test_owners_are_normalised(self):
        a = answers()
        self.assertEqual((a.dev_lead, a.security_owner, a.network), ("@lead", "@acme/sec", "@acme/sec"))
        self.assertEqual(a.prod_reviewers, ["@rel1", "@rel2"])

    def test_bad_values_are_refused(self):
        for over, msg in (({"dev_lead": "not a login"}, "not a GitHub login"),
                          ({"required_approvals": 0}, "only allowed with test_repo"),
                          ({"required_approvals": 7}, "from 0 to 6"),
                          ({"prod_reviewers": ["solo"]}, "single prod reviewer"),
                          ({"tier": "gold"}, "tier"),
                          ({"surprise": 1}, "unknown keys")):
            with self.subTest(over=over), self.assertRaisesRegex(I.InitError, msg):
                answers(**over)

    def test_a_test_repo_may_have_zero_approvals_and_one_reviewer(self):
        a = answers(required_approvals=0, prod_reviewers=["lead"], prevent_self_review=False, test_repo=True)
        self.assertEqual(a.required_approvals, 0)


class OwnerCheckTests(unittest.TestCase):
    def test_all_present_with_write_access(self):
        errors, warnings, vis = I.check_owners(Fake(org_routes()), "acme", "app", answers())
        self.assertEqual(errors, [])
        self.assertEqual(vis, "private")
        self.assertTrue(any("@lead is one person" in w for w in warnings))

    def test_missing_user_team_without_write_and_read_only_user_fail(self):
        routes = org_routes(team_push=False, user_perm="read")
        errors, _, _ = I.check_owners(Fake(routes), "acme", "app", answers())
        self.assertTrue(any("@acme/sec: the team has no write access" in e for e in errors))
        self.assertTrue(any("@lead: needs write access" in e for e in errors))
        del routes["users/rel1"]
        errors, _, _ = I.check_owners(Fake(routes), "acme", "app", answers())
        self.assertTrue(any("@rel1: user not found" in e for e in errors))

    def test_small_team_and_non_enterprise_prod_reviewers_warn(self):
        _, warnings, _ = I.check_owners(Fake(org_routes(members=1)), "acme", "app", answers(plan="team"))
        self.assertTrue(any("fewer than two members" in w for w in warnings))
        self.assertTrue(any("need GitHub Enterprise" in w for w in warnings))

    def test_team_of_another_org_is_refused(self):
        errors, _, _ = I.check_owners(Fake(org_routes()), "acme", "app", answers(security_owner="@other/sec"))
        self.assertTrue(any("must belong to the org" in e for e in errors))


def _owned(pattern: str, path: str) -> bool:
    """CODEOWNERS match for the shapes the block uses (case-sensitive, like GitHub): `/dir/` owns
    everything under it, `/file` is anchored at the root, `**/*.ext` and a bare name match the file
    name at any depth."""
    import fnmatch
    if pattern.startswith("/"):
        return path.startswith(pattern[1:]) if pattern.endswith("/") else path == pattern[1:]
    name = path.rsplit("/", 1)[-1]
    return fnmatch.fnmatchcase(name, pattern.removeprefix("**/"))


def _block_rows(co: str) -> list[tuple[str, str]]:
    block = co.split(I.BEGIN, 1)[1].split(I.END, 1)[0]
    return [(ln.split()[0], " ".join(ln.split()[1:])) for ln in block.splitlines()
            if ln.strip() and not ln.startswith("#")]


class CodeownersBlockTests(unittest.TestCase):
    """3.1.2: build files decide what PR-01 and PR-01-CA trust, so the block owns them."""

    def setUp(self):
        self.co = I.codeowners_block(answers(), ".harness")
        self.rows = _block_rows(self.co)

    def owner_of(self, path: str) -> str:
        last = ""
        for pat, who in self.rows:            # later lines win
            if _owned(pat, path):
                last = who
        return last

    def test_every_build_pattern_is_in_the_block_with_both_owners(self):
        pats = dict(self.rows)
        for p in ("Directory.Build.props", "Directory.Build.targets", "Directory.Build.rsp",
                  "Directory.Packages.props", "global.json", "NuGet.Config", "NuGet.config",
                  "nuget.config", "**/*.props", "**/*.targets"):
            self.assertEqual(pats.get(p), "@acme/sec @lead", p)
        self.assertEqual(pats["/.github/"], "@acme/sec @lead")

    def test_build_files_at_any_depth_are_owned(self):
        for path in ("Directory.Build.props", "src/A/Directory.Build.props", "src/Directory.Build.targets",
                     "Directory.Build.rsp", "Directory.Packages.props", "global.json", "src/global.json",
                     "NuGet.Config", "nuget.config", "src/NuGet.config", "build/x.targets",
                     "eng/Versions.props", "src/A/obj/A.csproj.nuget.g.props"):
            self.assertEqual(self.owner_of(path), "@acme/sec @lead", path)

    def test_project_files_are_not_owned_but_the_line_is_there_commented(self):
        self.assertEqual(self.owner_of("src/A/A.csproj"), "")
        self.assertEqual(self.owner_of("src/A/Program.cs"), "")
        commented = [ln for ln in self.co.splitlines() if "*.csproj" in ln]
        self.assertEqual(len(commented), 1)
        self.assertTrue(commented[0].startswith("# **/*.csproj "))
        self.assertTrue(commented[0][2:].split()[1:] == ["@acme/sec", "@lead"])

    def test_the_local_secret_hook_is_owned_by_both(self):
        self.assertEqual(dict(self.rows).get("/.githooks/"), "@acme/sec @lead")
        for path in (".githooks/pre-commit", ".githooks/gitleaks.toml", ".githooks/githooks.targets"):
            self.assertEqual(self.owner_of(path), "@acme/sec @lead", path)
        self.assertEqual(self.owner_of("src/.githooks/x"), "")  # anchored at the repo root

    def test_settings_rows_still_win_after_the_build_rows(self):
        self.assertEqual(self.owner_of(".harness/app.yml"), "@lead")
        self.assertEqual(self.owner_of(".harness/suppressions.yml"), "@acme/sec")  # 3.3.0 M22: security owner only
        self.assertEqual(self.owner_of(".github/workflows/pr-gate.yml"), "@acme/sec @lead")

    def test_one_owner_for_both_roles(self):
        rows = dict(_block_rows(I.codeowners_block(answers(dev_lead="@acme/sec"), ".harness")))
        self.assertEqual(rows["Directory.Build.props"], "@acme/sec")
        self.assertEqual(rows["/.github/"], "@acme/sec")

    def test_rerun_on_an_old_block_gives_one_new_block(self):
        old = "/src/ @someone\n\n" + I.BEGIN + "\n/.github/ @lead\n/.harness/ @lead\n" + I.END + "\n/docs/ @d\n"
        merged = I.merge_codeowners(old, self.co)
        self.assertEqual(merged.count(I.BEGIN), 1)
        self.assertIn("**/*.targets", merged)
        self.assertTrue(merged.startswith("/src/ @someone\n"))
        self.assertIn("/docs/ @d", merged)


class WriteTests(unittest.TestCase):
    def test_writes_baseline_owners_codeowners_and_roles(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / ".harness").mkdir()
            (root / ".harness" / "rollout.yml").write_text('PR-01: { owner: "[Dev lead]" }\nPR-04: { owner: "[Security owner]" }\n')
            (root / ".github").mkdir()
            (root / ".github" / "CODEOWNERS").write_text("/src/ @someone\n")
            a = answers()
            I.write_all(root, ".harness", TEMPLATE.read_text(), a, "private")
            cfg = C.load_config(root / ".harness" / "baseline.toml")
            br, prod = cfg["branch_ruleset"], cfg["environments"]["prod"]
            self.assertEqual((br["required_approvals"], br["require_code_owner_review"], br["require_last_push_approval"]),
                             (1, True, True))
            self.assertEqual((prod["required_reviewers"], prod["reviewer_teams"], prod["prevent_self_review"]),
                             (["rel1", "rel2"], [], True))
            self.assertEqual(cfg["codeowners"]["owners"], ["@acme/sec", "@lead"])
            self.assertEqual(cfg["config_path_in_repo"], ".harness/baseline.toml")
            self.assertEqual(cfg["expected_visibility"], "private")
            self.assertNotIn("TEST REPO", (root / ".harness" / "baseline.toml").read_text())
            co = (root / ".github" / "CODEOWNERS").read_text()
            self.assertTrue(co.startswith("/src/ @someone\n"))
            self.assertIn("/.harness/suppressions.yml", co)
            self.assertIn("@acme/sec @lead", co)
            self.assertIn('owner: "@lead"', (root / ".harness" / "rollout.yml").read_text())
            owners = (root / ".harness" / "owners.yml").read_text()
            self.assertIn('"[Security owner]": "@acme/sec"', owners)
            # Re-run replaces the block, keeps the lines outside it.
            I.write_all(root, ".harness", TEMPLATE.read_text(), answers(dev_lead="rel1", code_owners=["rel1"]), "private")
            co2 = (root / ".github" / "CODEOWNERS").read_text()
            self.assertEqual(co2.count(I.BEGIN), 1)
            self.assertIn("/src/ @someone", co2)
            self.assertNotIn("@lead", co2)

    def test_harness_pattern_is_added_once_and_the_source_is_checked(self):
        a = answers()
        text = I.baseline_text(TEMPLATE.read_text(), a, "private", ".harness", "o/h")
        text = I.baseline_text(text, a, "private", ".harness", "o/h")
        pats = tomllib.loads(text)["actions"]["patterns_allowed"]
        self.assertEqual(pats.count("o/h/.github/workflows/*@*"), 1)
        self.assertIn("azure/login@*", pats)
        self.assertEqual(tomllib.loads(text)["codeowners"]["paths"],
                         ["/.github/", *I.BUILD_FILE_PATTERNS, *I.HOOK_PATTERNS, "/.harness/",
                          *(p for p, _ in SI.AGENT_LOCKED_PATTERNS)])
        with self.assertRaises(I.InitError):
            I.harness_pattern("not a repo")

    def test_test_repo_values_are_marked(self):
        a = answers(required_approvals=0, prod_reviewers=["lead"], prevent_self_review=False, test_repo=True)
        text = I.baseline_text(TEMPLATE.read_text(), a, "public", ".harness")
        self.assertIn("required_approvals = 0  # TEST REPO", text)
        self.assertIn('expected_visibility = "public"  # TEST REPO', text)
        tomllib.loads(text)


class CliTests(unittest.TestCase):
    def test_answers_file_with_yes_writes_and_plans_without_writing_to_github(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            ans = root / "answers.toml"
            ans.write_text('dev_lead = "lead"\ncode_owners = ["lead"]\nsecurity_owner = "@acme/sec"\nprod_reviewers = ["rel1", "rel2"]\n'
                           'plan = "enterprise"\n')
            fake = Fake(org_routes())
            orig_runner, orig_plan = cli.GhRunner, cli.cmd_plan
            seen = {}
            cli.GhRunner = lambda allow_writes=False: fake
            cli.cmd_plan = lambda args, cfg: seen.update(apply=args.apply, cfg=cfg) or 0
            try:
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    code = cli.main(["init", "--repo", "acme/app", "--config", str(ans), "--yes", "--repo-root", d,
                                     "--harness-source", "example-owner/dotnet-azure-security-harness"])
            finally:
                cli.GhRunner, cli.cmd_plan = orig_runner, orig_plan
            self.assertEqual(code, 0, err.getvalue())
            self.assertFalse(seen["apply"])
            self.assertEqual(seen["cfg"]["codeowners"]["owners"], ["@acme/sec", "@lead"])
            self.assertTrue((root / ".harness" / "owners.yml").is_file())
            # allowed_actions "selected" must let the callers run the harness's reusable workflows.
            self.assertIn("example-owner/dotnet-azure-security-harness/.github/workflows/*@*",
                          seen["cfg"]["actions"]["patterns_allowed"])

    def test_yes_without_answers_is_refused(self):
        err = io.StringIO()
        with redirect_stderr(err):
            code = cli.main(["init", "--repo", "acme/app", "--yes"])
        self.assertEqual(code, 3)
        self.assertIn("--yes needs --config", err.getvalue())

    def test_lookup_errors_write_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            routes = org_routes(user_perm="read")
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                code, written = I.run("acme", "app", Path(d), ".harness", TEMPLATE, Fake(routes), answers(), True)
            self.assertEqual((code, written), (3, None))
            self.assertFalse((Path(d) / ".harness").exists())

    def test_the_callers_follow_the_default_branch(self):
        """3.1.1: init reads the default branch and sets the callers' marked `branches:` lines."""
        tpl = Path(__file__).resolve().parents[3] / "templates" / "caller"
        with tempfile.TemporaryDirectory() as d:
            wf = Path(d) / ".github" / "workflows"
            wf.mkdir(parents=True)
            for name in ("pr-gate.yml", "codeql.yml"):
                (wf / name).write_text((tpl / name).read_text())
            routes = org_routes()
            routes["repos/acme/app"] = Response(200, {"visibility": "private", "owner": {"type": "Organization"},
                                                      "default_branch": "master"})
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                code, _ = I.run("acme", "app", Path(d), ".harness", TEMPLATE, Fake(routes), answers(), True)
            self.assertEqual(code, 0)
            gate = (wf / "pr-gate.yml").read_text()
            # 3.4.0: pull_request has no branch filter (the light check runs on every pull request);
            # only the push line names the default branch.
            self.assertEqual(gate.count("branches: [master]  # your default branch"), 1)
            self.assertNotIn("branches: [main]", gate + (wf / "codeql.yml").read_text())
            self.assertIn("dependabot-auto-merge.yml", out.getvalue())     # not copied yet: told what to set
            # Idempotent, and a repo on main keeps main.
            self.assertEqual(I.set_caller_branches(Path(d), "master"), ([], ["dependabot-auto-merge.yml"]))
            I.set_caller_branches(Path(d), "main")
            self.assertEqual((wf / "pr-gate.yml").read_text(), (tpl / "pr-gate.yml").read_text())


if __name__ == "__main__":
    unittest.main()


class LoadConfigTests(unittest.TestCase):
    def test_dependabot_labels_come_from_the_configs_own_repo_not_the_working_folder(self):
        import os
        with tempfile.TemporaryDirectory() as d:
            app, other = Path(d) / "app", Path(d) / "harness-clone"
            for root, label in ((app, "app-label"), (other, "harness-label")):
                (root / ".github").mkdir(parents=True)
                (root / ".github" / "dependabot.yml").write_text(
                    f"version: 2\nupdates:\n  - package-ecosystem: nuget\n    directory: /\n    labels: [{label}]\n")
            (app / ".harness").mkdir()
            (app / ".harness" / "baseline.toml").write_text(TEMPLATE.read_text())
            here = os.getcwd()
            os.chdir(other)
            try:
                cfg = C.load_config(app / ".harness" / "baseline.toml")
            finally:
                os.chdir(here)
            names = [x["name"] for x in cfg["labels"]["required"]]
            self.assertIn("app-label", names)
            self.assertNotIn("harness-label", names)


class LocalSecretHookTests(unittest.TestCase):
    """3.4.0: init writes the local secret hook (.githooks/ and the Directory.Build.targets import)
    into the onboarding pull request by default. It never blocks: a failure is a warning, init's
    exit code is unchanged, and verify reports the hook as information only."""

    def _init(self, root: Path, *extra):
        ans = root / "answers.toml"
        ans.write_text('dev_lead = "lead"\ncode_owners = ["lead"]\nsecurity_owner = "@acme/sec"\nplan = "enterprise"\n')
        fake = Fake(org_routes())
        orig_runner, orig_plan = cli.GhRunner, cli.cmd_plan
        cli.GhRunner = lambda allow_writes=False: fake
        cli.cmd_plan = lambda args, cfg: 0
        try:
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = cli.main(["init", "--repo", "acme/app", "--config", str(ans), "--yes", "--repo-root", str(root),
                                 "--harness-source", "example-owner/dotnet-azure-security-harness", *extra])
        finally:
            cli.GhRunner, cli.cmd_plan = orig_runner, orig_plan
        return code, out.getvalue(), err.getvalue()

    def _git(self, root: Path):
        import subprocess
        subprocess.run(["git", "init", "-q", str(root)], check=True)

    def test_init_writes_the_hook_and_the_build_import(self):
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self._git(root)
            code, out, err = self._init(root)
            self.assertEqual(code, 0, err)
            for f in ("pre-commit", "gitleaks.toml", "githooks.targets", ".gitattributes"):
                self.assertTrue((root / ".githooks" / f).is_file(), f)
            self.assertIn("githooks/githooks.targets", (root / "Directory.Build.targets").read_text())
            hooks = subprocess.run(["git", "-C", d, "config", "--get", "core.hooksPath"], capture_output=True, text=True)
            self.assertEqual(hooks.stdout.strip(), ".githooks")
            self.assertIn("with .githooks/", out)

    def test_another_hook_setup_is_left_alone(self):
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self._git(root)
            subprocess.run(["git", "-C", d, "config", "core.hooksPath", ".husky"], check=True)
            (root / "Directory.Build.targets").write_text("<Project />\n")
            code, out, err = self._init(root)
            self.assertEqual(code, 0, err)
            self.assertIn("left alone", out)
            self.assertEqual(subprocess.run(["git", "-C", d, "config", "--get", "core.hooksPath"],
                                            capture_output=True, text=True).stdout.strip(), ".husky")
            self.assertEqual((root / "Directory.Build.targets").read_text(), "<Project />\n")

    def test_no_hooks_writes_neither(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self._git(root)
            code, _, err = self._init(root, "--no-hooks")
            self.assertEqual(code, 0, err)
            self.assertFalse((root / ".githooks").exists() or (root / "Directory.Build.targets").exists())

    def test_a_failed_hook_install_is_a_warning_not_an_error(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)                       # not a git work tree: install-hooks.sh refuses
            code, _, err = self._init(root)
            self.assertEqual(code, 0)
            self.assertIn("WARNING: local secret hook not written", err)
            self.assertTrue((root / ".harness" / "baseline.toml").is_file())

    def test_verify_reports_the_hook_as_information_only(self):
        from repobaseline import verify as V
        base = "repos/acme/app"
        url = f"{base}/contents/.githooks/pre-commit?ref=main"
        self.assertEqual(V.githooks_row(Fake({url: Response(200, {"name": "pre-commit"})}), base, "main").status, V.PASS)
        for status in (404, 403, 401, 500, 0):
            row = V.githooks_row(Fake({url: Response(status, {})}), base, "main")
            self.assertEqual(row.status, V.NOT_CONFIGURED, status)
            self.assertIn("install-hooks.sh", row.detail)
        self.assertIn(V.NOT_CONFIGURED, V.UNCOUNTED)
