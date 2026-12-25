"""FX-R2 bucket SI: fixes from the 4.0.0 release reviews (self-improvement code, HX-BOTPR, detectors).
Each test names the review row it covers."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from harnesslib import botpr
from harnesslib.selfimprove import names
from harnesslib.selfimprove.engines import runner
from harnesslib.selfimprove.engines.base import EngineRequest

HARNESS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS / "validate" / "plants"))
import a2_runner_world as W  # noqa: E402


# ---------------------------------------------------------------- SI-8: the runner passes the editable kinds

def test_si8_runner_guard_gets_the_editable_workflow_kinds_from_config_load(tmp_path, monkeypatch):
    seen = []

    def fake_guard(repo_root, patch_path, category, harness_repo, go_ahead, editable_workflow_kinds=(), **kw):
        seen.append(tuple(editable_workflow_kinds))
        return botpr.Verdict(True)
    monkeypatch.setattr(botpr, "guard_patch", fake_guard)
    world = W.World(tmp_path)
    s = W.settings(world.root)
    assert s.agent_editable_workflows == ("code-scanning", "additive")      # what config.load gives: kind names
    eng = runner.RunnerEngine(checkout=world.checkout, provider=W.Coder(W.write("tests/test_more.py", "x = 1\n")),
                              settings=s, env={})
    req = EngineRequest(repo=W.REPO, issue_number=world.issue, category="missing-test", spec=s.role("code"),
                        instructions="x", branch=names.task_branch(world.issue, "Add a test for calc"),
                        base_ref="main", attempt=1, pr_number=None)
    r = eng.start(world.guarded(s), req)
    assert r.started and seen == [("code-scanning", "additive")]


# ---------------------------------------------------------------- SIGATE2-1, -3, -7: the issue body

import dataclasses  # noqa: E402

from harnesslib.selfimprove import config, controller, issues  # noqa: E402
from harnesslib.selfimprove.model import Evidence, Signal  # noqa: E402

sys.path.insert(0, str(HARNESS / "validate" / "plants" / "fakegh"))
import fakeapi  # noqa: E402

REPO = "acme/app"


def _settings():
    return dataclasses.replace(config.load(), enabled=True)


def _signal(**kw):
    d = dict(kind="check-error", category="harness-fix", repo=REPO, identity="errors:hx-thing:error",
             title="HX-THING reports ERROR", summary="The check ends ERROR two nights in a row.",
             evidence=[Evidence("HX-THING", "harness/lib/x.py", 1, "boom")], affected=["harness/lib/"])
    d.update(kw)
    return Signal(**d)


def _crlf(body: str) -> str:
    return body.replace("\r\n", "\n").replace("\n", "\r\n")


def test_sigate2_1_a_body_with_windows_line_ends_still_splits_and_has_its_plan():
    _t, body = issues.render(_signal(), _settings(), issues.IssueText(plan="1. Fix the parser."))
    web = _crlf(body)
    assert issues.splits(web) and issues.has_plan(web)
    _h, secs, _t2 = issues.split_sections(web)
    assert "Fix the parser." in secs[issues.PLAN_SECTION]
    assert botpr.plan_paths_from_body(web.replace("none yet: a person writes", "`harness/lib/x.py` (person)")) \
        == ["harness/lib/x.py"]


def test_sigate2_1_replace_keeps_a_persons_edit_and_never_falls_back_to_the_fresh_render():
    s, st = _signal(), _settings()
    _t, body = issues.render(s, st, issues.IssueText(plan="1. Fix the parser."))
    web = _crlf(body.replace("- May change: none yet", "- May change: `harness/lib/x.py`; none yet"))
    _t, fresh = issues.render(_signal(evidence=[Evidence("HX-THING", "harness/lib/x.py", 2, "boom again")]), st)
    merged = issues.replace_sections(web, fresh, (issues.SECTIONS[1], issues.SECTIONS[2]))
    assert "boom again" in merged and "Fix the parser." in merged and "`harness/lib/x.py`" in merged
    broken = "a person removed every heading\r\nMay change: `x`"
    assert not issues.splits(broken)
    assert issues.replace_sections(broken, fresh, (issues.SECTIONS[1],)) == broken


def test_sigate2_1_open_or_update_keeps_a_body_without_headings_and_says_so():
    g, st, s = fakeapi.FakeGitHub.empty(REPO), _settings(), _signal()
    n = issues.open_or_update(g, REPO, s, st)
    rec = g.repo(REPO)["issues"][str(n)]
    rec["body"] = rec["body"].split("\n", 1)[0] + "\r\nthe person rewrote it all\r\n"
    kept = rec["body"]
    assert issues.open_or_update(g, REPO, s, st) == n
    assert g.repo(REPO)["issues"][str(n)]["body"] == kept
    assert any("no longer has the harness's section headings" in c["body"] for c in g.repo(REPO)["comments"].values())


def test_sigate2_1_decide_starts_a_task_whose_body_a_person_saved_from_the_web_page():
    import si_c1_world as C1
    w = C1.World()
    n = w.task_issue("dependency-fix")
    rec = w.r["issues"][str(n)]
    rec["body"] = _crlf(rec["body"])          # stored as GitHub stores a browser edit
    assert issues.has_plan(rec["body"])
    out = controller.decide(w.step(), n)
    assert out["start"] == "yes", out


def test_sigate2_3_publish_keeps_the_persons_may_change_line():
    g, st, s = fakeapi.FakeGitHub.empty(REPO), _settings(), _signal()
    n = issues.open_or_update(g, REPO, s, st)
    rec = g.repo(REPO)["issues"][str(n)]
    rec["body"] = _crlf(rec["body"].replace(
        "- May change: " + issues.DEFAULT_PATHS["harness-fix"], "- May change: `harness/lib/x.py`"))
    issues.publish(g, REPO, n, s, st, {"plan": ("1. Fix the parser.", None)})
    body = g.repo(REPO)["issues"][str(n)]["body"]
    assert "Fix the parser." in body and botpr.plan_paths_from_body(body) == ["harness/lib/x.py"]
    assert body.count(names.MARK_SCOPE) == 1


def test_sigate2_3_publish_rewrites_a_body_without_headings_and_says_so():
    g, st, s = fakeapi.FakeGitHub.empty(REPO), _settings(), _signal()
    n = issues.open_or_update(g, REPO, s, st)
    rec = g.repo(REPO)["issues"][str(n)]
    rec["body"] = rec["body"].split("\n", 1)[0] + "\nall gone\n"
    issues.publish(g, REPO, n, s, st, {"plan": ("1. Fix the parser.", None)})
    assert issues.has_plan(g.repo(REPO)["issues"][str(n)]["body"])
    assert any("written again" in c["body"] for c in g.repo(REPO)["comments"].values())


def test_sigate2_7_white_space_rules_agree():
    assert issues.ai_text(" ## Evidence\nmore") == "Evidence\nmore"
    _t, body = issues.render(_signal(allowed_paths=["harness/lib/x.py"]), _settings(),
                             issues.IssueText(plan="line\n\u2028```\nnever closed"))
    assert botpr.plan_paths_from_body(body) == ["harness/lib/x.py"]


# ---------------------------------------------------------------- SI-4: a test file must sit in a test project

from harnesslib import agentpaths as AP  # noqa: E402

WEB = '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n'
TESTS = '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Microsoft.NET.Test.Sdk" Version="17.0.0" />' \
        '</ItemGroup></Project>\n'


def _trees(tmp_path, base: dict, added: dict):
    b, h = tmp_path / "base", tmp_path / "head"
    for root, files in ((b, base), (h, {**base, **added})):
        for rel, text in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text)
    return b, h, sorted(added)


def _facts(changed, category="missing-test"):
    return botpr.PrFacts(repo="acme/app", pr_number=2, author_login="acme-harness[bot]", author_type="Bot",
                         head_ref="harness-si/1-x", commit_authors=["acme-harness[bot]"], changed_files=changed,
                         task_issue=1, category=category, go_ahead=False, started_by_policy=True)


@pytest.mark.parametrize("rel", ["src/MyApp.Web.Mvc/Controllers/BackdoorTests.cs", "src/MyApp.Web.Mvc/Tests/Evil.cs",
                                 "src/MyApp.Web.Mvc/Tests/Evil.Tests.csproj"])
def test_si4_a_test_named_file_in_an_app_project_is_refused(tmp_path, rel):
    base = {"src/MyApp.Web.Mvc/MyApp.Web.Mvc.csproj": WEB, "tests/App.Tests/App.Tests.csproj": TESTS}
    added = {rel: TESTS if rel.endswith("proj") else "public class X {}\n"}
    if rel.endswith("Evil.cs"):
        added["src/MyApp.Web.Mvc/Tests/Evil.Tests.csproj"] = TESTS      # a nested test project does not help
    b, h, ch = _trees(tmp_path, base, added)
    for cat in ("missing-test", ""):
        v = botpr.judge(_facts(ch, cat or "missing-test") if cat else dataclasses.replace(_facts(ch), task_issue=1, category=""),
                        b, h, False)
        assert not v.ok and v.reason == "outside_category", v
        assert any("not a test project" in d for d in v.details), v.details


def test_si4_a_new_file_in_a_test_project_passes_and_a_loose_cs_file_is_refused(tmp_path):
    base = {"src/MyApp.Web.Mvc/MyApp.Web.Mvc.csproj": WEB, "tests/App.Tests/App.Tests.csproj": TESTS}
    b, h, ch = _trees(tmp_path, base, {"tests/App.Tests/Export/ExportTests.cs": "public class ExportTests {}\n"})
    assert botpr.judge(_facts(ch), b, h, False).ok
    b2, h2, ch2 = _trees(tmp_path / "2", {}, {"tests/LooseTests.cs": "public class LooseTests {}\n"})
    v = botpr.judge(_facts(ch2), b2, h2, False)
    assert not v.ok and any("no test project" in d for d in v.details)


def test_si4_a_new_test_project_with_its_tests_passes(tmp_path):
    b, h, ch = _trees(tmp_path, {"src/App/App.csproj": WEB},
                      {"tests/New.Tests/New.Tests.csproj": TESTS, "tests/New.Tests/NewTests.cs": "public class NewTests {}\n"})
    assert botpr.judge(_facts(ch), b, h, False).ok


def test_si4_the_patch_guard_reads_project_files_from_the_full_checkout(tmp_path):
    import subprocess
    repo = tmp_path / "repo"
    for rel, text in {"src/Web/Web.csproj": WEB, "tests/Web.Tests/Web.Tests.csproj": TESTS}.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)

    def patch(rel):
        p = tmp_path / (rel.replace("/", "_") + ".patch")
        p.write_text(f"diff --git a/{rel} b/{rel}\nnew file mode 100644\n--- /dev/null\n+++ b/{rel}\n@@ -0,0 +1 @@\n+public class T {{}}\n")
        return p
    assert botpr.guard_patch(repo, patch("tests/Web.Tests/ATests.cs"), "missing-test", False, False).ok
    v = botpr.guard_patch(repo, patch("src/Web/Tests/ATests.cs"), "missing-test", False, False)
    assert not v.ok and any("not a test project" in d for d in v.details)


def test_si4_folder_names_are_read_case_aware():
    assert AP.allowed("missing-test", "src/App.UnitTests/Thing.cs")
    assert AP.allowed("missing-test", "tests/test_calc.py")
    assert not AP.allowed("missing-test", "src/contests/rules.py")
    assert AP.is_test_path("src/contests/rules.py")          # unchanged for the weakening detector


# ---------------------------------------------------------------- SI-11: dependency-fix in the harness repo

@pytest.mark.parametrize("rel,ok", [
    ("harness/lib/harnesslib/__main__.py", False), ("harness/lib/harnesslib/scanners.py", False),
    ("harness/azure/setup.sh", False), ("harness/bin/repo-nightly.sh", False),
    ("harness/requirements.txt", False), ("harness/requirements-dev.txt", False),   # agent-locked (round 13, I4)
    ("package-lock.json", True),
    ("fixture-app/src/App/App.csproj", True), ("fixture-app/Directory.Packages.props", True),
    ("harness/tests/test_thing.py", False), ("harness/config/tools.yml", False),
])
def test_si11_dependency_fix_in_the_harness_repo_is_limited_to_dependency_files(rel, ok):
    assert AP.allowed("dependency-fix", rel, harness_repo=True) is ok
    assert AP.allowed("dependency-fix", "src/App/Services/Export.cs", harness_repo=False)    # products unchanged


def test_si11_the_issue_says_what_a_harness_repo_dependency_fix_may_change(monkeypatch):
    from harnesslib import paths
    monkeypatch.setattr(paths, "is_central", lambda: True)
    _t, body = issues.render(_signal(category="dependency-fix", kind="dependabot", identity="dependabot:x"), _settings())
    assert "package manifests and lock files only" in body


# ---------------------------------------------------------------- SI-9: found here, fixed in the harness repo

def test_si9_a_harness_repo_signal_found_in_a_product_repo_opens_an_issue_only_issue(monkeypatch):
    import si_c1_world as C1
    from harnesslib import paths
    from harnesslib.selfimprove.model import Signal as Sig
    monkeypatch.setattr(paths, "is_central", lambda: False)
    w = C1.World()
    sig = Sig(kind="coverage", category="new-gate", repo=C1.REPO, identity="coverage:language:go:none",
              title="Go files no check covers", summary="Go was added.", target_repo="acme/harness")
    out = controller.triage(w.step(), [sig])
    assert out["opened"] == 1 and not out["skipped"], out
    t = out["tasks"][0]
    assert t["issue_only"] is True
    body = w.r["issues"][str(t["issue_number"])]["body"]
    assert "the fix lands in `acme/harness`" in body and "Issue only" in body
    # a go-ahead does not start it here
    w.r["issues"][str(t["issue_number"])]["body"] += "\n" + C1.PLAN
    w.label(t["issue_number"], names.LABEL_GO_AHEAD, by="lead")
    d = controller.decide(w.step(), t["issue_number"])
    assert d["start"] == "no" and "changes the harness repo" in d["why"]


def test_si9_a_signal_found_in_another_repo_is_still_skipped():
    import si_c1_world as C1
    from harnesslib.selfimprove.model import Signal as Sig
    w = C1.World()
    sig = Sig(kind="coverage", category="new-gate", repo="acme/other", identity="coverage:language:go:none",
              title="Go files", target_repo="acme/harness")
    out = controller.triage(w.step(), [sig])
    assert out["opened"] == 0 and [x["why"] for x in out["skipped"]] == ["elsewhere"]


# ---------------------------------------------------------------- SI-7, SI-12: which task a pull request is

from harnesslib.selfimprove import ghfacts, limits  # noqa: E402
from harnesslib.selfimprove.engines import cloud_agent as CA  # noqa: E402


def _pr(ref, body, author, head_repo=REPO, number=5):
    return {"number": number, "head": {"ref": ref, "sha": "e" * 40, "repo": {"full_name": head_repo} if head_repo else None},
            "user": {"login": author, "type": "Bot"}, "body": body}


def test_si7_si12_one_rule_for_which_task_a_pull_request_belongs_to():
    w = frozenset({"github-actions[bot]", "acme-harness[bot]"})
    mark = names.MARK_PR.format(issue=7) + "\nFixes #7"
    assert ghfacts.pr_issue_number(_pr("harness-si/7-x", mark, "acme-harness[bot]"), REPO, w) == 7
    assert ghfacts.pr_issue_number(_pr("copilot/fix", "Fixes #7", "Copilot"), REPO, w) == 7         # what Copilot writes
    assert ghfacts.pr_issue_number(_pr("copilot/fix", "Fixes #7 and fixes #8", "Copilot"), REPO, w) is None
    assert ghfacts.pr_issue_number(_pr("harness-si/7-x", "Fixes #7", "acme-harness[bot]"), REPO, w) is None   # no marker
    assert ghfacts.pr_issue_number(_pr("harness-si/7-x", mark, "mallory"), REPO, w) is None          # not the harness
    assert ghfacts.pr_issue_number(_pr("copilot/fix", "Fixes #7", "mallory"), REPO, w) is None       # not the agent
    assert ghfacts.pr_issue_number(_pr("harness-si/7-x", mark, "acme-harness[bot]", "mallory/app"), REPO, w) is None  # a fork
    assert ghfacts.pr_issue_number(_pr("harness-si/7-x", mark, "acme-harness[bot]", None), REPO, w) is None
    assert botpr.task_from_pr("copilot/fix-parser", "Fixes #7") == (7, "")
    issue = {"assignees": [{"login": "Copilot"}]}
    assert ghfacts.agent_owns_issue(_pr("copilot/fix", "Fixes #7", "Copilot"), issue)
    assert not ghfacts.agent_owns_issue(_pr("copilot/fix", "Fixes #7", "Copilot"), {"assignees": []})


def test_si12_a_teams_own_copilot_pull_requests_do_not_fill_the_agent_limit():
    g = fakeapi.FakeGitHub.empty(REPO)
    for i in range(2):
        g.as_actor("Copilot").request("POST", f"/repos/{REPO}/pulls", {"title": f"team {i}", "head": f"copilot/team-{i}",
                                                                      "base": "main", "body": "Adds a feature"})
    assert limits.counters(g, REPO, "2026-12-22T10:00:00Z").open_agent_prs == 0


def test_si12_a_fork_on_a_reserved_branch_with_the_marker_is_not_the_task():
    g = fakeapi.FakeGitHub.empty(REPO)
    n = g.request("POST", f"/repos/{REPO}/issues", {"title": "t", "body": names.issue_marker("b" * 24)})["number"]
    g.as_actor("github-actions[bot]").request("POST", f"/repos/{REPO}/pulls", {
        "title": "x", "head": f"harness-si/{n}-x", "base": "main", "body": names.MARK_PR.format(issue=n),
        "_head_repo": "mallory/app"})
    assert ghfacts.find_pr(g, REPO, n) is None


def _a3_world(tmp_path):
    g = fakeapi.FakeGitHub.empty(REPO)
    g.repo(REPO)["variables"][names.VAR_SWITCH] = "on"
    n = g.request("POST", f"/repos/{REPO}/issues", {
        "title": "Add tests", "body": names.issue_marker("c" * 24) + "\n## Category and risk\n\n" + names.MARK_SCOPE
        + "\n- May change: `tests/**`\n", "assignees": ["copilot-swe-agent[bot]"]})["number"]
    g.request("POST", f"/repos/{REPO}/issues/{n}/labels", {"labels": [names.LABEL_TASK, names.category_label("missing-test")]})
    g.request("POST", f"/repos/{REPO}/issues/{n}/comments", {"body": ghfacts.marker("start", by="policy")})
    (tmp_path / "si.yml").write_text("enabled: true\nprovider: copilot\ncode_engine: cloud-agent\nstart: low-risk\n")
    return g, n, config.load(tmp_path / "si.yml")


def test_si7_guard_head_fills_the_same_task_facts_as_hx_botpr(tmp_path, monkeypatch):
    g, n, s = _a3_world(tmp_path)
    pr = g.as_actor("copilot-swe-agent[bot]").request("POST", f"/repos/{REPO}/pulls", {
        "title": "x", "head": "copilot/fix", "base": "main", "body": f"Fixes #{n}", "_head_sha": "e" * 40})
    seen = {}

    def judge(facts, *a, **k):
        seen["facts"] = facts
        return botpr.Verdict(True)
    monkeypatch.setattr(botpr, "judge", judge)
    full = g.request("GET", f"/repos/{REPO}/pulls/{pr['number']}")
    CA.guard_head(g, REPO, full, tmp_path, s, False)
    fx = seen["facts"]
    assert fx.task_issue == n and fx.category == "missing-test"
    assert fx.started_by_policy is True and fx.allowed_paths == ["tests/**"]


@pytest.mark.parametrize("actor,head_repo", [("mallory", ""), ("copilot-swe-agent[bot]", "mallory/app")])
def test_si7_approve_runs_needs_the_agent_and_this_repo(tmp_path, monkeypatch, actor, head_repo):
    g, n, s = _a3_world(tmp_path)
    body = {"title": "x", "head": "copilot/fix", "base": "main", "body": f"Fixes #{n}", "_head_sha": "e" * 40}
    if head_repo:
        body["_head_repo"] = head_repo
    pr = g.as_actor(actor).request("POST", f"/repos/{REPO}/pulls", body)
    monkeypatch.setattr(botpr, "judge", lambda *a, **k: botpr.Verdict(True))
    before = len(g.writes())
    out = CA.approve(g, g, REPO, pr["number"], "e" * 40, tmp_path, s, False)
    assert not out["approved"] and out["reason"] == "not_agent_pr" and len(g.writes()) == before


# ---------------------------------------------------------------- SI-5: a dependency fix starts from Dependabot's commit

def _dep_signal(pr=42, sha="d" * 40):
    return Signal(kind="dependabot", category="dependency-fix", repo=REPO, identity=f"dependabot:nuget:lib:{pr}",
                  title="Dependency update breaks the gate: nuget Lib", summary="Breaks the build.",
                  data={"dependabot_pr": pr, "head_sha": sha, "head_ref": "dependabot/nuget/lib", "base_ref": "main",
                        "fix_branch": names.dependency_fix_branch(pr)})


def test_si5_triage_records_the_dependabot_pr_and_decide_names_the_dep_branch(tmp_path):
    import json
    import os
    import subprocess
    import si_c1_world as C1
    w = C1.World()
    out = controller.triage(w.step(), [_dep_signal()])
    n = out["tasks"][0]["issue_number"]
    controller.triage(w.step(), [_dep_signal()])            # seen again: no second record
    recs = [c for c in w.comments(n) if "kind=dependabot" in c]
    assert len(recs) == 1 and "pr=42" in recs[0] and "head_sha=" + "d" * 40 in recs[0]
    w.r["issues"][str(n)]["body"] = w.r["issues"][str(n)]["body"].replace(issues.PLAN_MISSING, "1. Pin the API.")
    d = controller.decide(w.step(), n)
    assert d["start"] == "yes" and d["branch"] == "harness-si/dep-42", d
    # the start record turns that branch into the Dependabot pull request the parent is read from
    rec = tmp_path / "rec"
    rec.mkdir()
    (rec / "out.json").write_text(json.dumps(d))
    env = dict(os.environ, GITHUB_OUTPUT=str(tmp_path / "gh_out"))
    p = subprocess.run(["bash", str(HARNESS / "bin" / "si-start-record.sh"), "start", str(rec), str(n)], env=env,
                       capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    assert (rec / "dependabot_pr").read_text() == "42" and (rec / "branch").read_text() == "harness-si/dep-42"


def test_si5_a_dependabot_record_by_a_person_is_ignored():
    import si_c1_world as C1
    w = C1.World()
    n = w.task_issue("dependency-fix")
    w.as_("dev").request("POST", f"/repos/{C1.REPO}/issues/{n}/comments",
                         {"body": ghfacts.marker("dependabot", pr=7, head_sha="e" * 40)})
    d = controller.decide(w.step(), n)
    assert d["start"] == "yes" and d["branch"].startswith("harness-si/") and "dep-" not in d["branch"]


def test_si5_the_fix_pr_supersedes_the_dependabot_pr_and_comments_on_it_once(tmp_path, monkeypatch):
    monkeypatch.setattr(botpr, "guard_patch", lambda *a, **k: botpr.Verdict(True))
    world = W.World(tmp_path)
    dep = world.fake.as_actor("dependabot[bot]").request("POST", f"/repos/{W.REPO}/pulls", {
        "title": "Bump x", "head": "dependabot/nuget/x", "base": "main", "body": "notes"})
    world.fake.repo(W.REPO)["pulls"][str(dep["number"])]["head"]["sha"] = world.base
    s = W.settings(world.root)
    eng = runner.RunnerEngine(checkout=world.checkout, provider=W.Coder(W.write("src/app/calc.py", "x = 2\n")),
                              settings=s, env={})
    req = EngineRequest(repo=W.REPO, issue_number=world.issue, category="dependency-fix", spec=s.role("code"),
                        instructions="x", branch=names.dependency_fix_branch(dep["number"]), base_ref=world.base,
                        attempt=1, pr_number=None)
    r = eng.start(world.guarded(s), req)
    body = world.fake.request("GET", f"/repos/{W.REPO}/pulls/{r.pr_number}")["body"]
    assert body.startswith(names.MARK_PR.format(issue=world.issue)) and f"Supersedes #{dep['number']}" in body
    on_dep = [c["body"] for c in world.fake.repo(W.REPO)["comments"].values() if c["issue_number"] == dep["number"]]
    assert len(on_dep) == 1 and f"#{r.pr_number}" in on_dep[0]


# ---------------------------------------------------------------- SI-6: detectors without input say "not run"

import yaml  # noqa: E402

from harnesslib.selfimprove import detect as DT  # noqa: E402

ROOT = HARNESS.parent


def test_si6_a_detector_without_input_is_listed_as_not_run(tmp_path, monkeypatch):
    for k in ("HARNESS_HISTORY_DIR", "HARNESS_FLAKY_HISTORY", "HARNESS_DRILLS_DIR"):
        monkeypatch.delenv(k, raising=False)
    ctx = DT.DetectContext(repo=REPO, repo_root=tmp_path, harness_home=HARNESS, settings=_settings(),
                           is_harness_repo=True, results_dir=tmp_path / "none")
    r = DT.run(ctx, ["check-error", "flaky", "drill", "deprecation"])
    d = r.to_dict()
    assert d["not_run"] == [] and not r.signals
    kinds = sorted(x.split(":", 1)[0] for x in d["no_input"])
    assert kinds == ["check-error", "deprecation", "deprecation", "drill", "flaky"], d["no_input"]
    from harnesslib.selfimprove.model import SIGNALS_FILE_SCHEMA, check_schema
    check_schema(d, SIGNALS_FILE_SCHEMA, "signals file")


def test_si6_the_detect_job_restores_the_histories_the_gate_and_nightly_save():
    wf = yaml.safe_load((ROOT / ".github/workflows/self-improve.yml").read_text())
    steps = wf["jobs"]["si-detect"]["steps"]
    restored = {(s["with"]["path"], s["with"]["restore-keys"]) for s in steps
                if str(s.get("uses", "")).startswith("actions/cache/restore@")}
    saved = set()
    for name in ("repo-nightly.yml", "pr-gate.yml"):
        for job in yaml.safe_load((ROOT / ".github/workflows" / name).read_text())["jobs"].values():
            for s in job.get("steps") or []:
                if str(s.get("uses", "")).startswith(("actions/cache/save@", "actions/cache/restore@")):
                    saved.add((s["with"]["path"], s["with"].get("restore-keys") or s["with"]["key"].split("$")[0]))
    for path, prefix in restored:
        assert any(p == path and k.startswith(prefix.rstrip("-")) for p, k in saved), (path, prefix)
    assert {p for p, _ in restored} >= {"harness-state/history/repo-nightly.json", "harness-state/history/pr-gate.json",
                                        "harness-state/flaky"}
    env = next(s for s in steps if s.get("id") == "detect")["env"]
    assert {"HARNESS_HISTORY_DIR", "HARNESS_FLAKY_HISTORY", "HARNESS_DRILLS_DIR"} <= set(env)
    assert any("gh run download" in str(s.get("run", "")) for s in steps)
    for s in steps:                       # read only: nothing is saved from this job
        assert not str(s.get("uses", "")).startswith("actions/cache/save@")


# ---------------------------------------------------------------- SIGATE2-2: the request text is not cut at line ends

def test_sigate2_2_quoted_lines_fit_after_sanitising_and_a_long_text_says_it_was_cut():
    from harnesslib.selfimprove import detect_manual as DM
    from harnesslib.selfimprove import sanitize
    words = [f"Change List<string> to IReadOnlyList<string> in Export<T>() step{i} for @dev, fixes #12." for i in range(60)]
    text = " ".join(words)
    ev = DM._quoted(text, "Issue body: ", 8, "issue #40")
    shown = [sanitize.evidence_line(e) for e in ev]
    assert len(ev) == 8 and not any(s.endswith("...") for s in shown[:-1])
    kept = " ".join(e.message[len("Issue body: "):] for e in ev[:-1])
    assert text.startswith(kept + " ")                               # cut at a space, nothing lost in between
    assert ev[-1].message.startswith("(the text is cut here:") and "issue #40" in ev[-1].message
    left = int(ev[-1].message.split(": ")[1].split()[0])
    assert left == len(text) - len(kept)
    short = DM._quoted("add a retry", "Issue body: ", 8, "issue #40")
    assert [e.message for e in short] == ["Issue body: add a retry"]


# ---------------------------------------------------------------- SIGATE2-4, -5: HX-BOTPR's base and settings

def _git(repo, *args):
    import subprocess
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True,
                          env={"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
                               "GIT_COMMITTER_EMAIL": "t@example.invalid", "PATH": "/usr/bin:/bin:/usr/local/bin",
                               "HOME": str(repo)}).stdout.strip()


@pytest.fixture
def merged_repo(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / ".harness").mkdir()
    (repo / ".harness" / "self-improve.yml").write_text("start: low-risk\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    base = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-qb", "agent")
    (repo / "t.txt").write_text("agent\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "agent")
    head = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-q", "main")
    (repo / ".harness" / "self-improve.yml").write_text("start: never\n")      # tightened after the PR opened
    _git(repo, "commit", "-qam", "tighten")
    tip = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-q", "--detach", tip)
    _git(repo, "merge", "-q", "--no-ff", "-m", "M", "agent")
    return repo, base, head, tip


def test_sigate2_4_settings_are_read_from_the_base_branch_as_it_is_now(merged_repo, tmp_path):
    repo, base, head, tip = merged_repo
    at = botpr._merge_first_parent(repo, head) or base
    assert at == tip
    botpr._base_tree(repo, at, [".harness/self-improve.yml"], tmp_path / "s")
    assert (tmp_path / "s" / ".harness" / "self-improve.yml").read_text() == "start: never\n"
    src = (HARNESS / "lib" / "harnesslib" / "botpr.py").read_text()
    assert "_base_tree(repo_root, settings_at, [settings_rel]" in src


def test_sigate2_5_no_head_commit_never_trusts_a_merge_head(merged_repo):
    repo, base, head, tip = merged_repo
    assert botpr._merge_first_parent(repo, "") == ""
    assert botpr._diff_base(repo, base, "") == _git(repo, "merge-base", base, "HEAD")
    assert botpr._diff_base(repo, base, head) == tip
    src = (HARNESS / "lib" / "harnesslib" / "botpr.py").read_text()
    assert 'raise FactsError("the event names no head commit (pull_request.head.sha)")' in src


# ---------------------------------------------------------------- SIGATE2-6: a variable the workflow did not pass

def test_sigate2_6_in_actions_a_variable_not_passed_is_unknown_not_empty():
    from harnesslib.selfimprove import gh as G
    client = G.HttpGitHub("x", read_only=True)
    env = {"GITHUB_ACTIONS": "true", names.VAR_SWITCH: ""}
    assert G.live_variable(client, REPO, names.VAR_SWITCH, env) == ""             # passed, unset: empty
    with pytest.raises(G.GitHubError, match="not passed by the workflow"):
        G.live_variable(client, REPO, names.VAR_AGENT_LOGINS, env)
    with pytest.raises(G.GitHubError):
        G.job_variable(client, REPO, names.VAR_AGENT_LOGINS, env)
    assert G.job_variable(client, REPO, names.VAR_AGENT_LOGINS, dict(env, **{names.VAR_AGENT_LOGINS: "bot"})) == "bot"


def test_sigate2_6_every_self_improve_job_gets_the_names_it_reads():
    wf = yaml.safe_load((ROOT / ".github/workflows/self-improve.yml").read_text())
    for name in (names.VAR_SWITCH, names.VAR_AGENT_LOGINS, names.VAR_WRITER_LOGINS):
        assert name in wf["env"], name


# ---------------------------------------------------------------- SI-19, SI-20

def test_si19_never_send_ignores_case():
    s = _settings()
    for p in ("certs/Site.PFX", "certs/site.pfx", ".ENV", "config/.Env", "keys/Id_RSA"):
        assert s.never_send(p) is s.never_send(p.lower()), p
    assert s.never_send("certs/Site.PFX") and s.never_send(".ENV")
    assert not s.never_send("src/App/Program.cs")


def test_si20_approve_runs_refuses_when_not_every_changed_file_was_read(tmp_path, monkeypatch):
    from harnesslib.selfimprove.engines.base import EngineError
    g, n, s = _a3_world(tmp_path)
    pr = g.as_actor("copilot-swe-agent[bot]").request("POST", f"/repos/{REPO}/pulls", {
        "title": "x", "head": "copilot/fix", "base": "main", "body": f"Fixes #{n}", "_head_sha": "e" * 40})
    g.repo(REPO)["pulls"][str(pr["number"])]["changed_files"] = 3001          # more than the API lists
    monkeypatch.setattr(botpr, "judge", lambda *a, **k: botpr.Verdict(True))
    with pytest.raises(EngineError, match="changed files could be read"):
        CA.approve(g, g, REPO, pr["number"], "e" * 40, tmp_path, s, False)


# ---------------------------------------------------------------- SI-15: the parent commit from the AI job's artifact

@pytest.mark.parametrize("parent,want", [
    ("a" * 40, ["sha=" + "a" * 40]),
    ("a" * 40 + "\nhandover=no", ["handover=yes", "handover_reason=patch_refused"]),
    ("main", ["handover=yes", "handover_reason=patch_refused"]),
])
def test_si15_the_push_job_takes_only_a_commit_id_as_parent(tmp_path, parent, want):
    import subprocess
    wf = yaml.safe_load((ROOT / ".github/workflows/self-improve.yml").read_text())
    step = next(s for j in wf["jobs"].values() for s in j.get("steps") or [] if s.get("id") == "has")
    (tmp_path / "patch").mkdir()
    (tmp_path / "patch" / "change.patch").write_text("diff\n")
    (tmp_path / "patch" / "parent").write_text(parent)
    out = tmp_path / "out"
    p = subprocess.run(["bash", "-c", step["run"]], env={"RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(out),
                                                       "PATH": "/usr/bin:/bin"}, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    assert out.read_text().splitlines() == want
    handover = next(s for j in wf["jobs"].values() for s in j.get("steps") or []
                    if str(s.get("if", "")).startswith("steps.has.outputs.handover == 'yes'"))
    assert '--handover "$WHY"' in handover["run"] and handover["env"]["WHY"] == "${{ steps.has.outputs.handover_reason }}"


def test_si15_push_hands_over_when_asked(monkeypatch):
    seen = {}
    monkeypatch.setattr(runner, "_handover", lambda client, settings, repo, n, meta, rows: seen.update(meta=meta) or 1)
    monkeypatch.setattr(runner, "_settings", lambda: _settings())
    monkeypatch.setattr(runner, "run_push", lambda *a, **k: pytest.fail("pushed"))
    import argparse
    from harnesslib.selfimprove import gh as G
    monkeypatch.setattr(G, "client", lambda *a, **k: object())
    monkeypatch.setattr(runner, "task_facts", lambda *a, **k: {"issue": {}})      # a working task (SI3-3)
    monkeypatch.setattr(runner, "require_working", lambda *a, **k: None)
    a = argparse.Namespace(issue=4, patch="/nonexistent/change.patch", workdir="/tmp", task="", meta="", rows="",
                           branch="", dependabot_pr=0, handover="patch_refused")
    assert runner.cmd_push(a) == 1 and seen["meta"]["refused"] == "patch_refused"


# ---------------------------------------------------------------- SI-14: a crash is exit 2, never "no"

def test_si14_a_crash_in_a_command_is_exit_2(monkeypatch):
    from harnesslib.selfimprove import cli
    import types
    mod = types.ModuleType("harnesslib_si14_boom")
    mod.main = lambda a: (_ for _ in ()).throw(AttributeError("'list' object has no attribute 'get'"))
    monkeypatch.setitem(sys.modules, "harnesslib_si14_boom", mod)
    assert cli._lazy("harnesslib_si14_boom", "main", "push", False)(None) == cli.EXIT_ERROR


@pytest.mark.parametrize("meta", ['{"honoured": []}', '{"issue": "x"}', '[1]', '{"usage": {"usd": "lots"}}', "not json"])
def test_si14_push_refuses_a_facts_file_of_the_wrong_shape(tmp_path, monkeypatch, meta):
    import argparse
    monkeypatch.setattr(runner, "_settings", lambda: _settings())
    monkeypatch.setattr(runner, "run_push", lambda *a, **k: pytest.fail("pushed"))
    (tmp_path / "change.patch").write_text("diff\n")
    (tmp_path / "change.patch.json").write_text(meta)
    a = argparse.Namespace(issue=4, patch=str(tmp_path / "change.patch"), workdir=str(tmp_path), task="", meta="",
                           rows="", branch="", dependabot_pr=0, handover="")
    assert runner.cmd_push(a) == 2


# ---------------------------------------------------------------- SI-22: owner teams and a refused review request

def _to_done(w, s):
    import si_c1_world as C1  # noqa: F401
    n = w.task_issue()
    assert controller.decide(w.step(s), n)["start"] == "yes"
    pr = w.agent_pr(n)
    assert controller.judge(w.step(s), w.gate(pr, "success")["id"], None)["next"] == "review"
    controller.apply_review(w.step(s), n, {"json": {"verdict": "pass", "findings": []}, "usage": {"usd": 0.1}})
    o = controller.judge(w.step(s), w.gate(pr, "success")["id"], None)
    return n, pr, o


def test_si22_owner_teams_are_asked_to_review(monkeypatch):
    import si_c1_world as C1
    from harnesslib.selfimprove import routing
    monkeypatch.setattr(routing, "route", lambda *a, **k: routing.Route(reviewers=[], teams=["acme/security"]))
    seen = []
    w = C1.World()
    real = w.fake.request

    def spy(method, path, body=None, *a, **k):
        if path.endswith("/requested_reviewers"):
            seen.append(body)
        return real(method, path, body, *a, **k)
    monkeypatch.setattr(w.fake, "request", spy)
    n, pr, o = _to_done(w, C1.settings())
    assert o["next"] == "done" and seen == [{"reviewers": [], "team_reviewers": ["security"]}]
    assert any("reviewers asked: team security" in c for c in w.comments(n))


def test_si22_a_refused_review_request_is_said_not_raised(monkeypatch):
    import si_c1_world as C1
    from harnesslib.selfimprove import gh as G
    w = C1.World()
    real = w.fake.request

    def refuse(method, path, body=None, *a, **k):
        if path.endswith("/requested_reviewers"):
            raise G.GitHubError(422, "Reviews may only be requested from collaborators", path)
        return real(method, path, body, *a, **k)
    monkeypatch.setattr(w.fake, "request", refuse)
    n, pr, o = _to_done(w, C1.settings(handoff_to=("outsider",)))
    assert o["next"] == "done"
    assert any("reviewers asked: none" in c for c in w.comments(n))


# ---------------------------------------------------------------- SI-21: attempt numbers and the resume's failure text

def _start_record(tmp_path, kind, out, issue):
    import json
    import os
    import subprocess
    d = tmp_path / f"rec-{kind}"
    d.mkdir()
    (d / "out.json").write_text(json.dumps(out))
    p = subprocess.run(["bash", str(HARNESS / "bin" / "si-start-record.sh"), kind, str(d), str(issue)],
                       env=dict(os.environ, GITHUB_OUTPUT=str(tmp_path / f"gh-{kind}")), capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    return d


def test_si21_a_resume_names_its_attempt_pr_and_the_last_failure(tmp_path):
    import si_c1_world as C1
    w = C1.World()
    n = w.task_issue()
    assert controller.decide(w.step(), n)["start"] == "yes"
    pr = w.agent_pr(n)
    for i in range(3):
        controller.judge(w.step(), w.gate(pr, jobs=[{"name": f"job{i}", "conclusion": "failure"}])["id"], None)
        w.push(pr)
    w.label(n, names.LABEL_RAISE_ATTEMPTS, by="lead")
    out = controller.decide(w.step(), n)
    assert out["start"] == "yes" and out["attempt"] == 4 and out["pr_number"] == pr
    assert "job2" in out["failure"] and "raised a limit" in out["failure"]
    fail = tmp_path / "failure.md"
    fail.write_text(out["failure"])
    d = _start_record(tmp_path, "start", dict(out, failure_file=str(fail)), n)
    assert (d / "attempt").read_text() == "4" and (d / "pr").read_text() == str(pr)
    assert "job2" in (d / "failure.md").read_text()


def test_si21_a_fix_after_the_ai_review_is_the_next_attempt(tmp_path):
    d = _start_record(tmp_path, "fix", {"issue_number": 5, "next": "fix", "pr_number": 9, "attempt": 2}, 5)
    assert (d / "attempt").read_text() == "3" and (d / "kind").read_text() == "fix"
    d = _start_record(tmp_path, "start", {"issue_number": 5, "start": "yes", "branch": "harness-si/5-x"}, 5)
    assert (d / "attempt").read_text() == "1" and not (d / "pr").exists()



# ---------------------------------------------------------------- SI-13: HX-BOTPR trusts only the harness's category and start

def _filled(tmp_path, swap=None, start=True):
    g = fakeapi.FakeGitHub.empty(REPO)
    g.repo(REPO)["variables"][names.VAR_SWITCH] = "on"
    n = g.request("POST", f"/repos/{REPO}/issues", {"title": "t", "body": names.issue_marker("d" * 24),
                                                     "labels": [names.LABEL_TASK, names.category_label("harness-fix")]})["number"]
    if start:
        g.request("POST", f"/repos/{REPO}/issues/{n}/comments", {"body": ghfacts.marker("start", by="policy")})
    if swap:
        g.as_actor("triager").request("DELETE", f"/repos/{REPO}/issues/{n}/labels/{names.category_label('harness-fix')}")
        g.as_actor("triager").request("POST", f"/repos/{REPO}/issues/{n}/labels", {"labels": [names.category_label(swap)]})
    (tmp_path / "si.yml").write_text("enabled: true\nstart: always\n")
    s = config.load(tmp_path / "si.yml")
    issue = g.request("GET", f"/repos/{REPO}/issues/{n}")
    return botpr.fill_task(g, REPO, n, issue, s, botpr.PrFacts(repo=REPO, pr_number=9, author_login="copilot-swe-agent[bot]",
                                                                author_type="Bot", head_ref="copilot/x"))


def test_si13_a_category_label_a_person_swapped_is_not_trusted(tmp_path):
    assert _filled(tmp_path).category == "harness-fix"
    fx = _filled(tmp_path, swap="dependency-fix")
    assert fx.category == "" and not fx.started_by_policy        # the strictest set and no policy start
    assert any("strictest" in x for x in fx.notes)


def test_si13_started_by_policy_needs_the_harness_start_record(tmp_path):
    assert _filled(tmp_path).started_by_policy is True
    assert _filled(tmp_path, start=False).started_by_policy is False


# ---------------------------------------------------------------- SI-17: events that do nothing never replace a pending run

def test_si17_the_concurrency_group_lists_exactly_the_routes_that_act():
    import json
    import re
    wf = yaml.safe_load((ROOT / ".github/workflows/self-improve.yml").read_text())
    group = wf["concurrency"]["group"]
    route = (HARNESS / "bin" / "si-route.sh").read_text()
    issue_labels = set(json.loads(re.search(r"fromJSON\('(\[[^']*\])'\)", group).group(1)))
    acting = set()
    for line in re.findall(r"^\s*([a-z:|-]+)\) route=(?:resume|manual|ignore)", route, re.M):
        acting |= set(line.split("|"))
    assert issue_labels == acting
    for cmd in re.search(r'case "\$first" in ([^)]*)\)', route).group(1).split("|"):
        assert f"startsWith(github.event.comment.body, '{cmd}')" in group
    assert "'si-rollback'" in group and "'si-reject:'" in group and "si-reject:*) route=outcome" in route
    for prefix in re.search(r'reserved\(\) \{ case "\$1" in ([^)]*)\)', route).group(1).split("|"):
        assert f"startsWith(github.event.workflow_run.head_branch, '{prefix.rstrip('*')}')" in group
    assert "format('none-{0}', github.run_id)" in group and wf["concurrency"]["cancel-in-progress"] is False


# ---------------------------------------------------------------- SI-16: no push for a task that is not being worked on

@pytest.mark.parametrize("records,label,ok", [
    (["start"], True, True),
    (["start", "stop", "resume"], True, True),
    (["start", "stop"], True, False),          # an old run re-run after the task stopped
    (["start"], False, True),                  # the records decide: a label taken off changes nothing (FR12-4)
    ([], True, False),
])
def test_si16_push_requires_a_working_task(records, label, ok):
    g = fakeapi.FakeGitHub.empty(REPO)
    labels = [names.LABEL_TASK] + ([names.LABEL_WORKING] if label else [])
    n = g.request("POST", f"/repos/{REPO}/issues", {"title": "t", "body": names.issue_marker("e" * 24), "labels": labels})["number"]
    for kind in records:
        g.request("POST", f"/repos/{REPO}/issues/{n}/comments", {"body": ghfacts.marker(kind, by="policy")})
    issue = g.request("GET", f"/repos/{REPO}/issues/{n}")
    env = {names.VAR_WRITER_LOGINS: ""}
    if ok:
        runner.require_working(g, REPO, n, issue, env)
    else:
        with pytest.raises(runner.TaskNotWorking):
            runner.require_working(g, REPO, n, issue, env)


def test_si16_an_engine_error_in_push_hands_the_task_over(monkeypatch):
    import argparse
    from harnesslib.selfimprove import gh as G
    seen = {}
    monkeypatch.setattr(runner, "_settings", lambda: _settings())
    monkeypatch.setattr(G, "client", lambda *a, **k: object())
    monkeypatch.setattr(runner, "task_facts", lambda *a, **k: {"issue": {}})      # a working task (SI3-3)
    monkeypatch.setattr(runner, "require_working", lambda *a, **k: None)

    def moved(*a, **k):
        raise runner.EngineError("the checkout is at aaa, the branch at bbb")
    monkeypatch.setattr(runner, "run_push", moved)
    monkeypatch.setattr(runner, "_handover", lambda c, s, r, n, meta, rows: seen.update(meta=meta) or 1)
    a = argparse.Namespace(issue=4, patch="/nonexistent/change.patch", workdir="/tmp", task="", meta="", rows="",
                           branch="", dependabot_pr=0, handover="")
    assert runner.cmd_push(a) == 1
    assert seen["meta"]["refused"] == "patch_refused" and "branch at bbb" in seen["meta"]["error"]
    monkeypatch.setattr(runner, "run_push", lambda *a, **k: (_ for _ in ()).throw(runner.TaskNotWorking("#4 stop")))
    seen.clear()
    assert runner.cmd_push(a) == 1 and not seen                 # a stopped task: nothing written


# ---------------------------------------------------------------- PRT: pull_request_target lives alone (startup_failure)

def _wf_rules(files, **kw):
    from harnesslib import guards as GD
    return {f.get("rule") for f in GD.workflow_hardening(files, **kw).findings or []}


def test_prt_the_harness_repo_keeps_pull_request_target_alone():
    wfs = ROOT / ".github" / "workflows"
    main = yaml.safe_load((wfs / "self-improve.yml").read_text())
    pr = yaml.safe_load((wfs / "self-improve-pr.yml").read_text())
    on = lambda d: d.get("on", d.get(True))                        # noqa: E731
    assert "pull_request_target" not in on(main)
    assert set(on(pr)) == {"pull_request_target"}
    assert [j["uses"] for j in pr["jobs"].values()] == ["./.github/workflows/self-improve.yml"]
    files = {"self-improve.yml": (wfs / "self-improve.yml").read_text(), "self-improve-pr.yml": (wfs / "self-improve-pr.yml").read_text()}
    rules = _wf_rules(files)
    assert not rules & {"wf-pull-request-target", "wf-si-prt-split"}


def test_prt_wf01_refuses_pull_request_target_beside_other_triggers():
    wfs = ROOT / ".github" / "workflows"
    main = (wfs / "self-improve.yml").read_text().replace(
        "  issue_comment:\n    types: [created]\n", "  issue_comment:\n    types: [created]\n  pull_request_target:\n    types: [closed]\n", 1)
    assert "wf-pull-request-target" in _wf_rules({"self-improve.yml": main})          # harness repo: main file
    pr = yaml.safe_load((wfs / "self-improve-pr.yml").read_text())
    pr["on"] = {"pull_request_target": {"types": ["closed"]}, "schedule": [{"cron": "1 1 * * 1"}]}
    assert "wf-si-prt-split" in _wf_rules({"self-improve-pr.yml": yaml.safe_dump(pr, sort_keys=False)})
    pr["on"] = {"pull_request_target": {"types": ["closed"]}}
    pr["jobs"]["harness"]["uses"] = "./.github/workflows/other.yml"
    assert "wf-pull-request-target" in _wf_rules({"self-improve-pr.yml": yaml.safe_dump(pr, sort_keys=False)})


def test_prt_product_callers_split_and_the_old_single_caller_is_refused():
    tpl = HARNESS / "templates" / "caller"
    src, sha = "acme/harness-src", "a" * 40

    def pin(t):
        return t.replace("OWNER/HARNESS", src).replace("CHANGE-ME-40-char-commit-sha # vX.Y.Z", f"{sha} # v4.0.0")
    main, pr = pin((tpl / "self-improve.yml").read_text()), pin((tpl / "self-improve-pr.yml").read_text())
    assert "pull_request_target" not in yaml.safe_load(main)[True]
    rules = _wf_rules({"self-improve.yml": main, "self-improve-pr.yml": pr}, harness_source=src)
    assert not rules & {"wf-pull-request-target", "wf-si-prt-split"}
    old = main.replace("  issue_comment:\n    types: [created]", "  issue_comment:\n    types: [created]\n  pull_request_target:\n    types: [closed]", 1)
    assert "wf-si-prt-split" in _wf_rules({"self-improve.yml": old}, harness_source=src)


def test_prt_doctor_says_when_github_blocked_the_trigger():
    from harnesslib.selfimprove import health as H
    from harnesslib.selfimprove.model import Role

    class C:
        def __init__(self, conclusion):
            self.c = conclusion

        def request(self, method, path, params=None, **k):
            assert path.endswith("/actions/workflows/self-improve-pr.yml/runs")
            return {"workflow_runs": [{"created_at": "2026-12-20T01:00:00Z", "conclusion": "success"},
                                      {"created_at": "2026-12-22T01:00:00Z", "conclusion": self.c}]}
    assert H.pr_trigger_blocked(C("startup_failure"), REPO) == "2026-12-22T01:00:00Z"
    assert H.pr_trigger_blocked(C("success"), REPO) == ""
    s = _settings()
    st = {"switch": "on", "enabled": True, "switch_reason": "", "data_approved": True, "credentials": {},
          "claude_token": {}, "roles": {r.value: {"honoured": {}} for r in Role},
          "pr_trigger_blocked": "2026-12-22T01:00:00Z"}
    found = H.problems(st, s, {})
    hit = [p for p in found if "Actions policy" in p and "pull_request_target" in p]
    assert hit and not hit[0].endswith("(information)") and "self-improve-pr.yml only" in hit[0]
    off = H.problems(dict(st, switch="off", enabled=False), s, {})       # off: every pull request shows it
    assert [p for p in off if "Actions policy" in p and p.endswith("(information)")]


# ---------------------------------------------------------------- handed over by bucket GS

def test_gate13_policy_start_needs_the_settings_enabled(tmp_path):
    fx = _filled(tmp_path)
    assert fx.started_by_policy is True
    (tmp_path / "si.yml").write_text("enabled: false\nstart: always\n")
    g = fakeapi.FakeGitHub.empty(REPO)
    n = g.request("POST", f"/repos/{REPO}/issues", {"title": "t", "body": names.issue_marker("f" * 24),
                                                     "labels": [names.LABEL_TASK, names.category_label("harness-fix")]})["number"]
    g.request("POST", f"/repos/{REPO}/issues/{n}/comments", {"body": ghfacts.marker("start", by="policy")})
    fx = botpr.fill_task(g, REPO, n, g.request("GET", f"/repos/{REPO}/issues/{n}"), config.load(tmp_path / "si.yml"),
                         botpr.PrFacts(repo=REPO, pr_number=9, author_login="copilot-swe-agent[bot]",
                                       author_type="Bot", head_ref="copilot/x"))
    assert fx.started_by_policy is False


def test_gate13_a_task_issue_must_be_opened_by_a_writer_login():
    g = fakeapi.FakeGitHub.empty(REPO)
    n = g.as_actor("some-other[bot]").request("POST", f"/repos/{REPO}/issues", {
        "title": "t", "body": names.issue_marker("f" * 24), "labels": [names.LABEL_TASK]})["number"]
    g.repo(REPO)["issues"][str(n)]["user"]["type"] = "Bot"
    pr = g.as_actor("copilot-swe-agent[bot]").request("POST", f"/repos/{REPO}/pulls", {
        "title": "x", "head": "harness-si/1-x", "base": "main", "body": names.MARK_PR.format(issue=n)})
    pr = g.request("GET", f"/repos/{REPO}/pulls/{pr['number']}")
    pr["user"]["type"] = "Bot"
    fx = botpr.gather(g, REPO, {"pull_request": pr}, [], _settings(), agent_logins=("copilot-swe-agent[bot]",))
    assert any("not opened by the harness" in x for x in fx.notes)


def test_setup8_last_run_counts_only_successful_scheduled_runs():
    from harnesslib.selfimprove import health as H

    class C:
        def request(self, method, path, params=None, **k):
            if "/actions/workflows/" in path:
                return {"workflow_runs": [
                    {"event": "schedule", "status": "completed", "conclusion": "failure", "updated_at": "2026-12-21T03:50:00Z"},
                    {"event": "schedule", "status": "completed", "conclusion": "success", "updated_at": "2026-12-07T03:50:00Z"}]}
            return {}
    assert H.last_run(C(), REPO) == "2026-12-07T03:50:00Z"


def test_setuprel2_6_a_token_near_expiry_is_a_warning_and_the_live_call_still_runs(monkeypatch):
    from datetime import date, timedelta
    from harnesslib.selfimprove.providers import claude_subscription as CS
    made = (date.today() - timedelta(days=CS.TOKEN_LIFE_DAYS - 10)).isoformat()
    p = CS.ClaudeSubscription()
    monkeypatch.setattr(p, "live_check", lambda spec: ["live: called"])
    env = {names.SECRET_CLAUDE_OAUTH_TOKEN: "x", names.VAR_CLAUDE_OAUTH_TOKEN_CREATED: made}
    out = p.doctor(_settings().role("code"), env, live=True)
    assert any(x.endswith(CS.WARNING) and "expires on" in x for x in out) and "live: called" in out
