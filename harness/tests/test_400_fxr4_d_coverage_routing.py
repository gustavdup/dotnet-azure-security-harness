"""4.0.0 FX-R4 group D: where a coverage task's fix lands, and who makes it.

H-3: a Dependabot coverage gap names dependabot.yml AND the update settings file the gate compares it
with (updates.config_drift, WF-02, HX-VERSIONS), in the harness repo's layout and in a product repo's;
the additive fix passes both the drift check and HX-BOTPR for repo-config.
H-4: a coverage gap whose fix lives only where no agent task may write (a workflow outside the code
scanning exception, a repository setting) is an issue a person acts on: issue only (no AI role),
labelled harness-needs-human, no go-ahead asked for, and a go-ahead cannot start it.

Synthetic repos only (blind-test rule): a made-up harness-shaped repo and product repo."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from harnesslib import agentpaths, botpr, updates
from harnesslib.selfimprove import config, controller, detect, detect_coverage, issues, names
from harnesslib.selfimprove.model import Category

HARNESS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS / "validate" / "plants"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_400_d1_coverage import HX, SHA, _w, gaps, hx, lang_files, product  # noqa: E402,F401

UPDATES = """\
schedule:
  interval: weekly
  day: monday
  time: "06:00"
  timezone: UTC
  cooldown_days: 7
  open_pull_requests_limit: 5
jobs:
  actions:
    name: Actions
    kind: harness
    ecosystem: github-actions
    directories: ["/"]
    auto_merge: "off"
"""


def _entry(job_id: str, eco: str, directory: str) -> str:
    g = updates.harness_groups(job_id)
    lines = [f"  - package-ecosystem: {eco}", "    directories:", f'      - "{directory}"',
             "    schedule:", "      interval: weekly", "      day: monday", '      time: "06:00"', "      timezone: UTC",
             "    cooldown:", "      default-days: 7", "    open-pull-requests-limit: 5", "    groups:"]
    for name, body in g.items():
        lines.append(f"      {name}:")
        lines.append(f"        applies-to: {body['applies-to']}")
        if "update-types" in body:
            lines.append(f"        update-types: [{', '.join(body['update-types'])}]")
        lines.append('        patterns: ["*"]')
    return "\n".join(lines) + "\n"


DEPENDABOT = "version: 2\nupdates:\n" + _entry("actions", "github-actions", "/")


def _job(job_id: str, eco: str, directory: str) -> str:
    return (f"  {job_id}:\n    name: {job_id}\n    kind: harness\n    ecosystem: {eco}\n"
            f'    directories: ["{directory}"]\n    auto_merge: "off"\n')


def _harness_shaped(root: Path) -> Path:
    """A made-up repo in the harness repo's layout: the update settings in harness/config/."""
    _w(root, "harness/config/updates.yml", UPDATES)
    _w(root, ".github/dependabot.yml", DEPENDABOT)
    _w(root, "worker/Cargo.toml", "[package]\nname = \"w\"\n")
    return root


def _git(*a, cwd):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a], cwd=str(cwd),
                          check=True, capture_output=True, text=True).stdout


def _commit(repo: Path) -> None:
    _git("init", "-q", cwd=repo)
    _git("add", "-A", cwd=repo)
    _git("commit", "-qm", "base", cwd=repo)


def _patch(repo: Path, edits: dict, tmp: Path) -> Path:
    for rel, text in edits.items():
        (repo / rel).write_text((repo / rel).read_text() + text)
    p = tmp / "fix.patch"
    p.write_text(_git("diff", "--binary", cwd=repo))
    _git("checkout", "-q", "--", ".", cwd=repo)
    return p


# ---------------------------------------------------------------- H-3: the Dependabot scope


def test_harness_repo_repo_config_may_change_its_update_settings():
    assert agentpaths.allowed("repo-config", "harness/config/updates.yml", harness_repo=True)
    # not in a product repo, and never another harness/config file
    assert not agentpaths.allowed("repo-config", "harness/config/updates.yml", harness_repo=False)
    assert not agentpaths.allowed("repo-config", "harness/config/rollout.yml", harness_repo=True)
    assert not agentpaths.allowed("repo-config", "harness/config/self-improve.yml", harness_repo=True)
    assert agentpaths.allowed("repo-config", ".github/dependabot.yml", harness_repo=True)


def test_updates_file_by_layout(tmp_path, monkeypatch):
    monkeypatch.delenv("HARNESS_SETTINGS_DIR", raising=False)
    h = _harness_shaped(tmp_path / "h")
    assert detect_coverage.updates_file(h, True) == "harness/config/updates.yml"
    # the repo's own settings file wins when it exists (it is what the gate reads)
    _w(h, ".harness/updates.yml", UPDATES)
    assert detect_coverage.updates_file(h, True) == ".harness/updates.yml"
    p = tmp_path / "p"
    p.mkdir()
    assert detect_coverage.updates_file(p, False) == ".harness/updates.yml"
    monkeypatch.setenv("HARNESS_SETTINGS_DIR", "settings")
    assert detect_coverage.updates_file(p, False) == "settings/updates.yml"
    monkeypatch.setenv("HARNESS_SETTINGS_DIR", "../x")
    assert detect_coverage.updates_file(p, False) == ".harness/updates.yml"


def _dep_signal(repo: Path, home: Path, central: bool):
    ctx = detect.DetectContext(repo="acme/app" if not central else HX, repo_root=repo, harness_home=home,
                               settings=config.load(), is_harness_repo=central, harness_repo=HX)
    sigs = {s.identity: s for s in detect_coverage.detect(ctx)}
    return sigs["coverage:ecosystem:cargo:dependabot"]


def test_dependabot_gap_names_both_files_in_the_harness_layout(tmp_path, hx, monkeypatch):
    monkeypatch.delenv("HARNESS_SETTINGS_DIR", raising=False)
    repo = _harness_shaped(tmp_path / "h")
    s = _dep_signal(repo, hx, central=True)
    assert s.category == Category.REPO_CONFIG.value and not s.issue_only
    assert s.allowed_paths == [".github/dependabot.yml", "harness/config/updates.yml"]
    assert "harness/config/updates.yml" in s.summary and "new job" in s.summary
    _t, body = issues.render(s, config.load())
    assert "May change: `.github/dependabot.yml`, `harness/config/updates.yml`" in body


def test_dependabot_gap_names_both_files_in_a_product_repo(tmp_path, hx, monkeypatch):
    monkeypatch.delenv("HARNESS_SETTINGS_DIR", raising=False)
    repo = product(tmp_path)
    _w(repo, ".harness/updates.yml", UPDATES)
    _w(repo, "worker/Cargo.toml", "[package]\n")
    s = _dep_signal(repo, hx, central=False)
    assert s.allowed_paths == [".github/dependabot.yml", ".harness/updates.yml"] and not s.issue_only


@pytest.mark.parametrize("layout", ["harness", "product"])
def test_the_additive_fix_passes_the_drift_check_and_hx_botpr(tmp_path, layout, monkeypatch):
    monkeypatch.delenv("HARNESS_SETTINGS_DIR", raising=False)
    repo = tmp_path / "r"
    settings_file = "harness/config/updates.yml" if layout == "harness" else ".harness/updates.yml"
    _w(repo, settings_file, UPDATES)
    _w(repo, ".github/dependabot.yml", DEPENDABOT)
    _w(repo, "worker/Cargo.toml", "[package]\n")
    assert updates.sync_problems(repo / settings_file, repo / ".github/dependabot.yml") == []
    _commit(repo)
    # dependabot.yml alone (the old scope): the drift check fails, so the task could never pass
    only_dep = _patch(repo, {".github/dependabot.yml": _entry("worker", "cargo", "/worker")}, tmp_path)
    _git("apply", str(only_dep), cwd=repo)
    assert any("has no job" in p for p in updates.sync_problems(repo / settings_file, repo / ".github/dependabot.yml"))
    _git("checkout", "-q", "--", ".", cwd=repo)
    # both files, additions only: drift check clean, HX-BOTPR's patch guard passes for repo-config
    patch = _patch(repo, {".github/dependabot.yml": _entry("worker", "cargo", "/worker"),
                          settings_file: _job("worker", "cargo", "/worker")}, tmp_path)
    v = botpr.guard_patch(repo, patch, "repo-config", harness_repo=(layout == "harness"), go_ahead=True)
    assert v.ok, v
    _git("apply", str(patch), cwd=repo)
    assert updates.sync_problems(repo / settings_file, repo / ".github/dependabot.yml") == []


def test_repo_config_still_refuses_a_changed_job_in_the_harness_settings(tmp_path):
    repo = tmp_path / "r"
    _w(repo, "harness/config/updates.yml", UPDATES)
    _w(repo, ".github/dependabot.yml", DEPENDABOT)
    _commit(repo)
    (repo / "harness/config/updates.yml").write_text(UPDATES.replace('auto_merge: "off"', 'auto_merge: "patch"'))
    p = tmp_path / "x.patch"
    p.write_text(_git("diff", "--binary", cwd=repo))
    _git("checkout", "-q", "--", ".", cwd=repo)
    v = botpr.guard_patch(repo, p, "repo-config", harness_repo=True, go_ahead=True)
    assert not v.ok and v.reason == "outside_category", v


# ---------------------------------------------------------------- H-4: fixes no agent may make


SCAN_ONLY = ("on: [push]\njobs:\n  a:\n    runs-on: x\n    steps:\n"
             f"      - uses: github/codeql-action/init@{SHA}\n        with: {{languages: csharp}}\n")
SCAN_WITH_RUN = SCAN_ONLY + "      - run: echo prepare\n"


def _central_lang_signal(tmp_path, hx, wf_name: str, wf_text: str, kinds=("code-scanning",)):
    repo = product(tmp_path)
    _w(repo, f".github/workflows/{wf_name}", wf_text)
    lang_files(repo, ".go", 4)
    rep = gaps(repo, hx, harness_repo="acme/app")
    g = next(g for g in rep.gaps if g.identity == "coverage:language:go:code-scanning")
    return detect_coverage.to_signal(g, "acme/app", True, "acme/app", repo, kinds)


def test_harness_repo_code_scanning_workflow_is_a_persons_since_d5_needs_the_additive_rule(tmp_path, hx):
    # SEC5-1 (beta.3): kind code-scanning no longer bypasses the additive rule, which locks codeql.yml by
    # name and allows only listed inputs and languages: the old D5-only route is a person's change now.
    s = _central_lang_signal(tmp_path, hx, "codeql.yml", SCAN_ONLY)
    assert s.category == Category.HARNESS_FIX.value and s.issue_only
    assert "never agent-editable" in s.data["person_only"][0]


@pytest.mark.parametrize("name,text,kinds,why", [
    ("codeql.yml", SCAN_WITH_RUN, ("code-scanning",), "not a code scanning workflow"),
    ("pr-gate.yml", SCAN_ONLY, ("code-scanning",), "never agent-editable"),
    ("full-scan.yml", SCAN_ONLY, ("code-scanning",), "never agent-editable"),
    ("codeql.yml", SCAN_ONLY, (), "no workflow kind is agent-editable"),
])
def test_harness_repo_locked_workflow_makes_the_issue_a_persons(tmp_path, hx, name, text, kinds, why):
    s = _central_lang_signal(tmp_path, hx, name, text, kinds)
    assert s.category == Category.HARNESS_FIX.value      # same category, so the same fingerprint
    assert s.issue_only and s.allowed_paths == [f".github/workflows/{name}"]
    assert why in s.data["person_only"][0] and "a person makes it" in s.summary
    _t, body = issues.render(s, config.load())
    scope = body.split("## Category and risk")[1].split("\n## ")[0]
    assert "May change:" not in body and "waits for a person's" not in scope
    assert f"A person changes: `.github/workflows/{name}`" in scope
    assert issues.ISSUE_ONLY_LINE in body and names.LABEL_NEEDS_HUMAN in body
    assert issues.is_issue_only(body) and not issues.has_plan(body)


def test_product_repo_fix_in_its_own_workflow_is_a_persons(tmp_path, hx):
    repo = product(tmp_path)
    _w(repo, ".github/workflows/codeql.yml", SCAN_ONLY)
    lang_files(repo, ".go", 4)
    g = next(g for g in gaps(repo, hx).gaps if g.identity == "coverage:language:go:code-scanning")
    s = detect_coverage.to_signal(g, "acme/app", False, HX, repo, ("code-scanning",))
    assert s.category == Category.REPO_CONFIG.value and s.issue_only
    assert "workflows are agent-locked in a product repo" in s.data["person_only"][0]


def test_a_repository_setting_is_never_agent_work(tmp_path, hx):
    assert detect_coverage.agent_blocked("code scanning default setup", "harness-fix", tmp_path, True, ("code-scanning",))
    assert detect_coverage.agent_blocked("harness/config/rollout.yml", "harness-fix", tmp_path, True) or \
        not (tmp_path / "harness/config/rollout.yml").exists()
    _w(tmp_path, "harness/config/rollout.yml", "x: 1\n")
    assert "agent-locked" in detect_coverage.agent_blocked("harness/config/rollout.yml", "harness-fix", tmp_path, True)
    _w(tmp_path, "harness/lib/x.py", "x = 1\n")
    assert detect_coverage.agent_blocked("harness/lib/x.py", "harness-fix", tmp_path, True) == ""


def test_without_a_checkout_nothing_is_marked(tmp_path, hx):
    repo = product(tmp_path)
    _w(repo, ".github/workflows/codeql.yml", SCAN_WITH_RUN)
    lang_files(repo, ".go", 4)
    g = next(g for g in gaps(repo, hx).gaps if g.identity == "coverage:language:go:code-scanning")
    assert not detect_coverage.to_signal(g, "acme/app", False, HX).issue_only


# ---------------------------------------------------------------- H-4: triage, the issue, decide


def _locked_signal(tmp_path, hx):
    import si_c1_world as C1
    repo = product(tmp_path)
    _w(repo, ".github/workflows/codeql.yml", SCAN_ONLY)
    lang_files(repo, ".go", 4)
    g = next(g for g in gaps(repo, hx).gaps if g.identity == "coverage:language:go:code-scanning")
    return detect_coverage.to_signal(g, C1.REPO, False, HX, repo, ())


def test_triage_opens_it_for_a_person_with_no_ai_role(tmp_path, hx):
    import si_c1_world as C1
    w = C1.World()
    out = controller.triage(w.step(), [_locked_signal(tmp_path, hx)])
    t = out["tasks"][0]
    assert out["opened"] == 1 and t["issue_only"] is True and t["retry_roles"] is False
    n = t["issue_number"]
    assert names.LABEL_NEEDS_HUMAN in w.labels(n) and names.LABEL_WAITING not in w.labels(n)
    assert any("a person makes this change" in c for c in w.comments(n))
    # a person's go-ahead does not start it: removed, with the reason
    w.label(n, names.LABEL_GO_AHEAD, by="lead")
    d = controller.decide(w.step(), n)
    assert d["start"] == "no" and d["why"].startswith("issue only")
    assert names.LABEL_GO_AHEAD not in w.labels(n)
    assert any("no agent task may make the change" in c for c in w.comments(n))


def test_an_open_waiting_issue_is_handed_to_a_person_when_it_becomes_locked(tmp_path, hx):
    import dataclasses

    import si_c1_world as C1
    w = C1.World()
    locked = _locked_signal(tmp_path, hx)
    before = dataclasses.replace(locked, issue_only=False, data={k: v for k, v in locked.data.items() if k != "person_only"})
    n = controller.triage(w.step(), [before])["tasks"][0]["issue_number"]
    w.r["issues"][str(n)]["body"] = w.r["issues"][str(n)]["body"].replace(
        "## Suspected cause and proposed approach\n\nNot written yet", "## Suspected cause and proposed approach\n\nA plan")
    w.label(n, names.LABEL_WAITING, by="github-actions[bot]")
    assert not issues.is_issue_only(w.r["issues"][str(n)]["body"])
    out = controller.triage(w.step(), [locked])
    assert out["updated"] == 1
    body = w.r["issues"][str(n)]["body"]
    assert issues.is_issue_only(body) and "May change:" not in body
    assert names.LABEL_NEEDS_HUMAN in w.labels(n) and names.LABEL_WAITING not in w.labels(n)
    w.label(n, names.LABEL_GO_AHEAD, by="lead")
    assert controller.decide(w.step(), n)["start"] == "no"


def test_a_working_task_is_not_handed_over(tmp_path, hx):
    import dataclasses

    import si_c1_world as C1
    w = C1.World()
    locked = _locked_signal(tmp_path, hx)
    n = controller.triage(w.step(), [dataclasses.replace(locked, issue_only=False)])["tasks"][0]["issue_number"]
    w.label(n, names.LABEL_WORKING, by="github-actions[bot]")
    controller.triage(w.step(), [locked])
    assert not issues.is_issue_only(w.r["issues"][str(n)]["body"])
    assert names.LABEL_NEEDS_HUMAN not in w.labels(n)


def test_an_agent_fix_route_overrides_the_person_route(tmp_path, hx, monkeypatch):
    seen = []

    def route(gap, cat, repo_root, is_harness_repo, editable_kinds=()):
        seen.append((gap.identity, cat, is_harness_repo))
        return ["generated/scan.yml"] if gap.area == "language" else []
    monkeypatch.setattr(detect_coverage, "AGENT_FIX_ROUTES", [lambda *a: [], route])
    s = _central_lang_signal(tmp_path, hx, "pr-gate.yml", SCAN_ONLY)
    assert not s.issue_only and s.allowed_paths == ["generated/scan.yml"] and "person_only" not in s.data
    assert seen == [("coverage:language:go:code-scanning", Category.HARNESS_FIX.value, True)]
