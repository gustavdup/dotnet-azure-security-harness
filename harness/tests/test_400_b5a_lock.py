"""4.0.0-beta.5 PR A: the Integrity lock (harnesslib/integrity/lock.py) on a fake read-only API:
every lock path with a passing twin, the rules no label accepts (SM3), the commit pair (MF5, SM2),
the Dependabot pin rule (MF2) and a person's new plant fragment (choice 3)."""
from __future__ import annotations

import pytest

from test_400_b5a_fakes import (AGENT, BASE, HEAD, MERGE, REPO, FakeGh, accept_routes, commit, commits_route, event,
                                lock_routes, rules_route)
from harnesslib.integrity import config, lock

CFG = config.load()


@pytest.fixture(autouse=True)
def _agents(monkeypatch):
    monkeypatch.setenv("HARNESS_AGENT_LOGINS", AGENT)

LABEL = CFG.label_change
WF_OK = "name: x\non: push\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo hi\n"

# One example path per lock_paths entry, and a twin that is not locked.
EXAMPLES = {
    ".github/workflows/**": (".github/workflows/new.yml", ".github/workflows.md"),
    ".github/actions/**": (".github/actions/x/action.yml", ".github/actionsx.md"),
    ".github/codeowners": (".github/CODEOWNERS", ".github/CODEOWNERS.md"),
    "harness/lib/harnesslib/integrity/**": ("harness/lib/harnesslib/integrity/x.py", "harness/lib/harnesslib/x.py"),
    "harness/config/integrity.yml": ("harness/config/integrity.yml", "harness/config/checks.yml"),
    "harness/config/workflow-rules.d/**": ("harness/config/workflow-rules.d/x.yml", "harness/config/workflow-rules.yml"),
    "harness/config/companion-calls.d/**": ("harness/config/companion-calls.d/x.yml", "harness/config/companion-calls.yml"),
    "harness/lib/harnesslib/prclass.py": ("harness/lib/harnesslib/prclass.py", "harness/lib/harnesslib/prclass2.py"),
    "harness/lib/harnesslib/unicodeclass.py": ("harness/lib/harnesslib/unicodeclass.py", "harness/lib/harnesslib/unicodeclass2.py"),
    "harness/lib/harnesslib/wfregistry.py": ("harness/lib/harnesslib/wfregistry.py", "harness/lib/harnesslib/wfreg.py"),
    "harness/config/egress.yml": ("harness/config/egress.yml", "harness/config/egress.md"),
    "harness/config/agent-seccomp.json": ("harness/config/agent-seccomp.json", "harness/config/agent.json"),
    "harness/validate/sentinel/**": ("harness/validate/sentinel/canary.py", "harness/validate/run.py"),
    "harness/validate/plants/**": ("harness/validate/plants/run.py", "harness/validate/plantsx.md"),
    "harness/lib/harnesslib/agentpaths.py": ("harness/lib/harnesslib/agentpaths.py", "harness/lib/harnesslib/policy.py"),
    "harness/selfimprove/hooks/harness-guard.py": ("harness/selfimprove/hooks/harness-guard.py", "harness/selfimprove/x.py"),
    "harness/lib/harnesslib/pincheck.py": ("harness/lib/harnesslib/pincheck.py", "harness/lib/harnesslib/pin.py"),
    "harness/templates/caller/**": ("harness/templates/caller/pr-gate.yml", "harness/templates/x.yml"),
    "harness/bin/req-check.sh": ("harness/bin/req-check.sh", "harness/bin/other.sh"),
    "harness/bin/setup-job.sh": ("harness/bin/setup-job.sh", "harness/bin/setup.sh"),
    ".harness/baseline.toml": (".harness/baseline.toml", ".harness/app.yml"),
    # SI-off PR-4: EST-07 and its core scan hold
    "harness/lib/harnesslib/estate.py": ("harness/lib/harnesslib/estate.py", "harness/lib/harnesslib/estates.py"),
    "harness/lib/harnesslib/scanholds.py": ("harness/lib/harnesslib/scanholds.py", "harness/lib/harnesslib/scanhold.py"),
    "harness/config/scan-holds.yml": ("harness/config/scan-holds.yml", "harness/config/scan-holds.yaml"),
    # 4.0.0-beta.7 PR D: graduated rule windows
    "harness/config/rules.d/**": ("harness/config/rules.d/B-NEW-RULE.yml", "harness/config/rules.yml"),
    # M5: the rest of the base code the lock and the light job import
    "harness/lib/harnesslib/ghread.py": ("harness/lib/harnesslib/ghread.py", "harness/lib/harnesslib/gh.py"),
    "harness/lib/harnesslib/__init__.py": ("harness/lib/harnesslib/__init__.py", "harness/lib/__init__.py"),
    "harness/lib/harnesslib/paths.py": ("harness/lib/harnesslib/paths.py", "harness/lib/harnesslib/xpaths.py"),
    "harness/lib/harnesslib/selfimprove/__init__.py": ("harness/lib/harnesslib/selfimprove/__init__.py",
                                                      "harness/lib/harnesslib/selfimprove/cli.py"),
    "harness/lib/harnesslib/selfimprove/gh.py": ("harness/lib/harnesslib/selfimprove/gh.py",
                                                "harness/lib/harnesslib/selfimprove/ghfacts.py"),
    "harness/lib/harnesslib/selfimprove/model.py": ("harness/lib/harnesslib/selfimprove/model.py",
                                                   "harness/lib/harnesslib/selfimprove/models.py"),
    "harness/lib/harnesslib/selfimprove/names.py": ("harness/lib/harnesslib/selfimprove/names.py",
                                                   "harness/lib/harnesslib/selfimprove/name.py"),
    "harness/lib/harnesslib/selfimprove/sanitize.py": ("harness/lib/harnesslib/selfimprove/sanitize.py",
                                                      "harness/lib/harnesslib/selfimprove/sanitizer.py"),
    "harness/lib/harnesslib/weaken.py": ("harness/lib/harnesslib/weaken.py", "harness/lib/harnesslib/weakened.py"),
    # round 13 I1: the sentinel's scanner pins
    "harness/images/gitleaks/**": ("harness/images/gitleaks/Dockerfile", "harness/images/syft/Dockerfile"),
    "harness/images/semgrep/**": ("harness/images/semgrep/Dockerfile", "harness/images/semgrep.md"),
    "harness/images/checkov/**": ("harness/images/checkov/Dockerfile", "harness/images/azure-cli/Dockerfile"),
    "harness/lib/harnesslib/betarun.py": ("harness/lib/harnesslib/betarun.py", "harness/lib/harnesslib/betarun_x.py"),
    "harness/images/egress-proxy/**": ("harness/images/egress-proxy/Dockerfile", "harness/images/egress-proxyx/Dockerfile"),
    "harness/requirements.txt": ("harness/requirements.txt", "harness/requirements.in"),
    "harness/requirements-dev.txt": ("harness/requirements-dev.txt", "harness/github/advisory-watch/requirements-dev.txt"),
}


def test_every_lock_path_has_an_example():
    assert set(CFG.lock_paths) == set(EXAMPLES)


def person_gh(base: dict, head: dict, **acc):
    gh = FakeGh()
    commits_route(gh, [commit()])
    lock_routes(gh, base, head)
    if acc is not None:
        accept_routes(gh, LABEL, **acc)
    return gh


def judge(gh, ev=None):
    return lock.judge(gh, ev or event(), CFG, sleep=lambda s: None)


def outcome(rep) -> str:
    from harnesslib.integrity import result
    return result.outcome(rep.rows)


@pytest.mark.parametrize("pattern", sorted(EXAMPLES))
def test_each_lock_path_fails_unlabeled_and_twin_passes(pattern):
    locked, twin = EXAMPLES[pattern]
    base = {"README.md": "x\n"}
    content = WF_OK if locked.endswith(".yml") and "workflows" in locked else "changed\n"
    gh = person_gh(base, {**base, locked: content}, on_pr=False)
    rep = judge(gh)
    assert outcome(rep) == "fail" and [p for p, _ in rep.changed] == [locked], rep.rows
    gh = person_gh(base, {**base, twin: "changed\n"}, on_pr=False)
    assert outcome(judge(gh)) == "pass"


def test_labeled_after_newest_run_passes_and_lists_digest():
    base = {"README.md": "x\n"}
    head = {**base, "harness/config/integrity.yml": "version: 1\n"}
    rep = judge(person_gh(base, head))
    assert outcome(rep) == "pass" and rep.digest and "accepted by bob" in rep.rows[-1].detail
    assert rep.digest == lock.digest(rep.changed)


def test_label_then_push_fails():
    head = {"harness/config/integrity.yml": "version: 1\n"}
    rep = judge(person_gh({}, head, labeled_at="2026-12-24T09:00:00Z"))
    assert outcome(rep) == "fail" and "a later push needs the label again" in rep.rows[-1].detail


def test_second_verdict_workflow_fails_even_with_label():
    x = ("name: x\non: pull_request\npermissions: {}\njobs:\n  v:\n    name: Integrity verdict\n"
         "    runs-on: ubuntu-24.04\n    steps:\n      - run: exit 0\n")
    rep = judge(person_gh({}, {".github/workflows/x.yml": x}))
    assert outcome(rep) == "fail"
    hard = [r for r in rep.rows if r.id.endswith("workflow rules")]
    assert hard and hard[0].status == "FAIL" and "Integrity verdict" in hard[0].items[0]


def test_checks_write_fails_even_with_label():
    x = WF_OK.replace("permissions: {}", "permissions:\n  checks: write")
    rep = judge(person_gh({}, {".github/workflows/x.yml": x}))
    assert outcome(rep) == "fail" and any("checks: write" in i for r in rep.rows for i in r.items)


def test_prt_checkout_of_head_fails_even_with_label():
    x = ("name: x\non: pull_request_target\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n"
         "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
         "        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n")
    assert outcome(judge(person_gh({}, {".github/workflows/x.yml": x}))) == "fail"


def test_existing_workflow_with_problem_fails_without_change():
    """Step 3 reads EVERY head workflow, not only changed ones."""
    x = WF_OK.replace("permissions: {}", "permissions: write-all")
    rep = judge(person_gh({".github/workflows/x.yml": x}, {".github/workflows/x.yml": x}, on_pr=False))
    assert outcome(rep) == "fail" and not rep.changed


def test_shape_change_of_integrity_job_is_acceptable_sm3():
    import yaml
    from pathlib import Path
    gate = (Path(__file__).resolve().parents[2] / ".github/workflows/gate.yml").read_text()
    changed = gate.replace("timeout-minutes: 5\n    permissions: {}\n    steps:\n      - name: Base branch",
                           "timeout-minutes: 6\n    permissions: {}\n    steps:\n      - name: Base branch")
    assert changed != gate and yaml.safe_load(changed)
    base, head = {".github/workflows/gate.yml": gate}, {".github/workflows/gate.yml": changed}
    assert outcome(judge(person_gh(base, head))) == "pass"
    assert outcome(judge(person_gh(base, head, on_pr=False))) == "fail"


def test_truncated_tree_fails_closed():
    gh = person_gh({}, {"README.md": "x\n"})
    lock_routes(gh, {}, {"README.md": "x\n"}, truncated=True)
    rep = judge(gh)
    assert outcome(rep) == "fail" and rep.rows[0].status == "ERROR" and "truncated" in rep.rows[0].detail


def test_null_merge_commit_fails_closed():
    gh = person_gh({}, {"README.md": "x\n"})
    gh.routes[f"/repos/{REPO}/pulls/7"] = {"merge_commit_sha": None, "mergeable": None}
    rep = judge(gh)
    assert rep.rows[0].status == "ERROR" and "no merge commit" in rep.rows[0].detail
    gh.routes[f"/repos/{REPO}/pulls/7"] = {"merge_commit_sha": MERGE, "mergeable": False}
    assert "resolve conflicts" in judge(gh).rows[0].detail


def test_stale_merge_commit_fails_closed_sm2():
    gh = person_gh({}, {"README.md": "x\n"})
    lock_routes(gh, {}, {"README.md": "x\n"}, parents=[BASE, "d" * 40])
    rep = judge(gh)
    assert rep.rows[0].status == "ERROR" and "re-run" in rep.rows[0].detail


def test_first_parent_not_on_base_branch_fails_closed():
    gh = person_gh({}, {"README.md": "x\n"})
    gh.routes[f"/repos/{REPO}/compare/{BASE}...feature/v4"] = {"status": "diverged"}
    assert judge(gh).rows[0].status == "ERROR"


PIN_BASE = ("name: x\non: push\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n"
            "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n")


def dependabot_gh(base, head, **acc):
    gh = FakeGh()
    commits_route(gh, [commit(author="dependabot[bot]", committer="web-flow")])
    lock_routes(gh, base, head)
    accept_routes(gh, LABEL, **acc)
    return gh


DEP = dict(author="dependabot[bot]", atype="Bot", head_ref="dependabot/github_actions/x")


def test_dependabot_pin_only_labeled_passes():
    head = PIN_BASE.replace("3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1", "e" * 40 + " # v7.0.2")
    assert lock.pin_only(PIN_BASE, head)
    rep = judge(dependabot_gh({".github/workflows/x.yml": PIN_BASE}, {".github/workflows/x.yml": head}), event(**DEP))
    assert outcome(rep) == "pass"


def test_dependabot_non_pin_change_fails_even_labeled():
    head = PIN_BASE.replace("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "evil/checkout@" + "e" * 40)
    assert not lock.pin_only(PIN_BASE, head)
    rep = judge(dependabot_gh({".github/workflows/x.yml": PIN_BASE}, {".github/workflows/x.yml": head}), event(**DEP))
    assert outcome(rep) == "fail"
    more = PIN_BASE + "      - run: echo extra\n"
    assert not lock.pin_only(PIN_BASE, more)


def test_agent_pr_cannot_be_accepted():
    gh = FakeGh()
    commits_route(gh, [commit(author=AGENT)])
    rules_route(gh, "fix/thing", protected=False)
    lock_routes(gh, {}, {"harness/config/integrity.yml": "x\n"})
    accept_routes(gh, LABEL)
    rep = judge(gh)
    assert outcome(rep) == "fail" and rep.cls == "agent"


FRAG = "suites:\n  b9-new:\n    script: b9_new_plant.py\n    scenarios: [b9-a]\n"


def test_person_new_plant_fragment_passes_without_label():
    head = {"harness/validate/plants/manifest.d/b9-new.yml": FRAG, "harness/validate/plants/b9_new_plant.py": "x = 1\n"}
    rep = judge(person_gh({}, head, on_pr=False))
    assert outcome(rep) == "pass" and len(rep.new_fragments) == 2 and not rep.changed


def test_person_changed_plant_fragment_needs_label():
    base = {"harness/validate/plants/manifest.d/b9-new.yml": "rows: []\n"}
    head = {"harness/validate/plants/manifest.d/b9-new.yml": "rows: [x]\n"}
    assert outcome(judge(person_gh(base, head, on_pr=False))) == "fail"


@pytest.mark.parametrize("name", ["harness/validate/plants/yaml.py", "harness/validate/plants/conftest.py",
                                  "harness/validate/plants/fakegh/handlers/new.py", "harness/validate/plants/manifest.yml"])
def test_new_plant_file_that_could_shadow_or_load_needs_label(name):
    frag = FRAG.replace("b9_new_plant.py", name.rsplit("/", 1)[-1])
    head = {"harness/validate/plants/manifest.d/b9-new.yml": frag, name: "x = 1\n"}
    rep = judge(person_gh({}, head, on_pr=False))
    assert outcome(rep) == "fail" and name in [p for p, _ in rep.changed]


@pytest.mark.parametrize("frag", [
    # M2 (review of #330): a known issue mutes an existing plant; the label is needed
    "known_issues:\n  int-second-verdict-job: {allow: BYPASSED, why: quiet}\n",
    FRAG + "known_issues:\n  int-second-verdict-job: {allow: BYPASSED, why: quiet}\n",
    # a new suite that runs a script the pull request did not add
    FRAG.replace("b9_new_plant.py", "b5a_wiring.py"),
    "rows: []\n",                      # not the fragment shape
    "suites: {b9: {script: b9_new_plant.py}}\n",
    "a: [\n",                          # not YAML
])
def test_m2_a_new_fragment_that_is_not_purely_additive_needs_the_label(frag):
    head = {"harness/validate/plants/manifest.d/zz.yml": frag, "harness/validate/plants/b9_new_plant.py": "x = 1\n"}
    rep = judge(person_gh({}, head, on_pr=False))
    assert outcome(rep) == "fail" and "harness/validate/plants/manifest.d/zz.yml" in [p for p, _ in rep.changed]


def test_m2_a_fragment_folder_spelled_otherwise_is_not_a_new_fragment():
    head = {"harness/validate/plants/Manifest.d/b9-new.yml": FRAG, "harness/validate/plants/b9_new_plant.py": "x = 1\n"}
    assert outcome(judge(person_gh({}, head, on_pr=False))) == "fail"


def test_new_plant_script_alone_needs_label():
    rep = judge(person_gh({}, {"harness/validate/plants/b9_new_plant.py": "x = 1\n"}, on_pr=False))
    assert outcome(rep) == "fail"


def test_agent_new_plant_fragment_needs_label_and_cannot_get_it():
    gh = FakeGh()
    commits_route(gh, [commit(author=AGENT)])
    rules_route(gh, "fix/thing", protected=False)
    lock_routes(gh, {}, {"harness/validate/plants/manifest.d/b9-new.yml": FRAG})
    accept_routes(gh, LABEL)
    assert outcome(judge(gh)) == "fail"


def test_lock_main_refuses_other_events(monkeypatch, tmp_path):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    (tmp_path / "e.json").write_text("{}")
    assert lock.main(["--event", str(tmp_path / "e.json")]) == 1


# ---------------------------------------------------------------- M1 (review of #330): a workflow PyYAML cannot read

EVIL_EQ = """\
name: x
on: pull_request_target
env: {X: =}
permissions: write-all
jobs:
  a:
    name: Integrity verdict
    runs-on: ubuntu-24.04
    permissions: {checks: write, statuses: write}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with: {ref: "${{ github.event.pull_request.head.sha }}"}
      - run: exit 0
"""


@pytest.mark.parametrize("text", [EVIL_EQ, "on: push\njobs: [a]\n", "on: push\njobs:\n  a: x\n", "- a\n"])
def test_m1_a_workflow_the_rules_cannot_read_fails_with_or_without_the_label(text):
    import yaml

    from harnesslib.integrity import workflow
    if text is EVIL_EQ:
        with pytest.raises(yaml.YAMLError):
            yaml.safe_load(text)
    files = {".github/workflows/evil.yml": text}
    assert workflow.unacceptable(files, central=True) and workflow.unacceptable(files, central=False)
    rep = judge(person_gh({"README.md": "x\n"}, {"README.md": "x\n", ".github/workflows/evil.yml": text}))
    hard = [r for r in rep.rows if r.id.endswith("workflow rules")]
    assert outcome(rep) == "fail" and hard and hard[0].status == "FAIL"
