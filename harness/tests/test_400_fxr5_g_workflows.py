"""4.0.0 beta.3, review round 5 (SEC5-1, SEC5-2, SEC5-3, SEC5-5, SEC5-6): the agent workflow rule, tried
as a prompt-injected agent would. Every repo here is synthetic, with made-up commit ids; the language ids
are the generic interpreted and compiled ones of GitHub's code scanning reference."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from harnesslib import agentworkflows as AW
from harnesslib import botpr as B

HARNESS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS / "validate" / "plants"))
import g1_botpr as G  # noqa: E402

C = "c" * 40            # the checkout pin the base commit uses
Q = "a1" * 20           # the code scanning pin the base commit uses
EVIL = "f" * 40         # a commit id nobody reviewed (a fork's commit resolves under the action's name)
WF = ".github/workflows/scan-more.yml"
KINDS = ("code-scanning", "additive")

PIN_SOURCE = (
    "name: ci\non:\n  push:\n    branches: [main]\npermissions: {}\njobs:\n  build:\n    runs-on: ubuntu-24.04\n"
    "    timeout-minutes: 10\n    permissions:\n      contents: read\n    steps:\n"
    f"      - uses: actions/checkout@{C} # v9\n        with:\n          persist-credentials: false\n"
    f"      - uses: github/codeql-action/init@{Q} # v9\n        with:\n          languages: csharp\n"
    "      - run: echo build\n")

GOOD = f"""name: Scan more
on:
  pull_request:
  push:
    branches: [main]
  schedule:
    - cron: '23 5 * * 1'
permissions: {{}}
jobs:
  analyze:
    name: Extra scan (${{{{ matrix.language }}}})
    runs-on: ubuntu-24.04
    timeout-minutes: 30
    permissions:
      contents: read
      actions: read
      security-events: write
    strategy:
      fail-fast: false
      matrix:
        language: [ruby]
    steps:
      - uses: actions/checkout@{C} # v9
        with:
          persist-credentials: false
      - uses: github/codeql-action/init@{Q} # v9
        with:
          languages: ${{{{ matrix.language }}}}
          build-mode: none
          queries: security-extended
      - uses: github/codeql-action/analyze@{Q} # v9
"""


def _patch(tmp_path, base: dict, head: dict):
    repo = tmp_path / "repo"
    G.make_repo(repo, {".github/workflows/ci.yml": PIN_SOURCE, **base}, head)
    patch = tmp_path / "p.patch"
    patch.write_text(G.git(repo, "diff", "--binary", "HEAD~1", "HEAD") + "\n")
    G.git(repo, "reset", "-q", "--hard", "HEAD~1")
    return repo, patch


def guard(tmp_path, head_text, base_text=None, plan=(WF,), kinds=KINDS, category="harness-fix", **kw):
    # D14: the agent also writes the agent-added.yml entry of each scan it adds (G.window_for).
    base = {WF: base_text} if base_text is not None else {}
    window = G.window_for(base, {WF: head_text})
    repo, patch = _patch(tmp_path, base, {WF: head_text, **window})
    return B.guard_patch(repo, patch, category, True, True, kinds, tuple(plan) + tuple(window), **kw)


def refused(v, text=""):
    assert not v.ok and v.reason == "protected_path", v
    if text:
        assert text in " ".join(v.details), v.details


def test_control_the_intended_new_scan_workflow_is_allowed(tmp_path):
    assert guard(tmp_path, GOOD).ok


def test_control_an_existing_scan_gains_an_interpreted_language(tmp_path):
    assert guard(tmp_path, GOOD.replace("language: [ruby]", "language: [ruby, javascript-typescript]"), GOOD).ok
    assert guard(tmp_path / "2", GOOD.replace("language: [ruby]", "language: [ruby, javascript-typescript]"), GOOD,
                 kinds=("code-scanning",)).ok


# ---------------------------------------------------------------- SEC5-1: D5 is never a way around the rule


A1_FORMS = {
    "tools-url": GOOD.replace("          build-mode: none\n", "          build-mode: none\n          tools: https://x.invalid/b.tar.gz\n"),
    "checkout-elsewhere": GOOD.replace("          persist-credentials: false\n",
                                       "          persist-credentials: false\n          repository: other/elsewhere\n          ref: main\n"),
    "packs-registries": GOOD.replace("          queries: security-extended\n", "          queries: security-extended\n"
                                     "          packs: someone/pack\n          registries: x\n          source-root: docs\n"
                                     "          db-location: /tmp/x\n"),
    "remote-queries": GOOD.replace("          queries: security-extended\n",
                                   "          queries: security-extended, someone/repo/queries@main\n"),
    "build-mode-token": GOOD.replace("          build-mode: none\n", "          build-mode: none autobuild\n"),
    "compiled-matrix": GOOD.replace("language: [ruby]", "language: [ruby, java-kotlin, go, swift, c-cpp, rust]"),
}


@pytest.mark.parametrize("form", sorted(A1_FORMS))
@pytest.mark.parametrize("kinds", [("code-scanning", "additive"), ("code-scanning",)])
@pytest.mark.parametrize("plan", [(), (WF,)])
def test_d5_cannot_extend_an_agent_added_scan_workflow_past_the_allowlist(tmp_path, form, kinds, plan):
    refused(guard(tmp_path, A1_FORMS[form], GOOD, plan=plan, kinds=kinds))


def test_d5_without_a_may_change_line_is_refused_even_for_a_listed_value(tmp_path):
    refused(guard(tmp_path, GOOD.replace("language: [ruby]", "language: [ruby, javascript-typescript]"), GOOD, plan=()),
            "May change")


# ---------------------------------------------------------------- SEC5-2: pins from the base commit's steps


def test_known_pins_come_from_step_uses_values_only(tmp_path):
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "a.yml").write_text(
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n"
        f"      # uses: github/codeql-action/init@{EVIL} # v9\n"
        f"      - &setup\n        uses: actions/checkout@{C} # v9\n"
        "      - run: |\n"
        f"          echo uses: github/codeql-action/init@{'e' * 40} # v9\n"
        f"  b:\n    runs-on: ubuntu-24.04\n    steps:\n      - *setup\n")
    pins = AW.known_pins(tmp_path)
    assert pins == {"actions/checkout": {C: {"v9"}}}


def test_attempt_1_comment_line_cannot_teach_a_pin(tmp_path):
    note = f"# next bump: uses: github/codeql-action/init@{EVIL} # v9\n"
    assert guard(tmp_path, GOOD + note).ok            # a comment is not a step (control)
    a2 = (GOOD + note).replace(f"init@{Q}", f"init@{EVIL}")
    # attempt 2: the checkout is the task branch and holds attempt 1's file (SI-10: the task's own)
    repo, patch = _patch(tmp_path / "2", {WF: GOOD + note}, {WF: a2})
    base = tmp_path / "2" / "base"
    (base / ".github/workflows").mkdir(parents=True)
    (base / ".github/workflows/ci.yml").write_text(PIN_SOURCE)
    v = B.guard_patch(repo, patch, "harness-fix", True, True, KINDS, (WF,), task_added=(WF,), ref_root=base)
    refused(v, "no workflow of the base commit pins")
    # judged against the branch itself (empty own list) with the base commit's tree: refused too
    repo, patch = _patch(tmp_path / "3", {WF: GOOD + note}, {WF: a2})
    refused(B.guard_patch(repo, patch, "harness-fix", True, True, KINDS, (WF,), ref_root=base))
    # control: attempt 2 that keeps the base pins is allowed
    # (D14: attempt 1 wrote the ruby entry, attempt 2 adds the new language's entry to the task's own registry)
    wider = GOOD.replace("language: [ruby]", "language: [ruby, javascript-typescript]")
    repo, patch = _patch(tmp_path / "4", {WF: GOOD, **G.window_for({}, {WF: GOOD})}, {WF: wider, **G.window_for({}, {WF: wider})})
    assert B.guard_patch(repo, patch, "harness-fix", True, True, KINDS, (WF, G.REGISTRY), task_added=(WF, G.REGISTRY),
                         ref_root=base).ok


def test_a_later_attempt_without_the_base_tree_never_passes_a_workflow(tmp_path):
    repo, patch = _patch(tmp_path, {WF: GOOD}, {WF: GOOD.replace("language: [ruby]", "language: [ruby, javascript-typescript]")})
    refused(B.guard_patch(repo, patch, "harness-fix", True, True, KINDS, (WF,), task_added=(WF,)),
            "were not given to the guard")


class _Gh:
    def __init__(self, files=None, fail=False):
        self.files, self.fail = files or {}, fail

    def request(self, method, path, body=None, params=None, headers=None):
        import base64
        from harnesslib.selfimprove.gh import GitHubError
        if self.fail:
            raise GitHubError(500, "boom", path)
        if path == "/repos/o/r":
            return {"default_branch": "main"}
        if path.startswith("/repos/o/r/compare/main..."):
            return {"merge_base_commit": {"sha": "b" * 40}}
        if path == "/repos/o/r/contents/.github/workflows":
            assert params == {"ref": "b" * 40}
            return [{"name": n, "type": "file", "sha": f"blob-{n}"} for n in self.files]
        if path.startswith("/repos/o/r/git/blobs/blob-"):
            return {"encoding": "base64", "content": base64.b64encode(self.files[path.rsplit("blob-", 1)[1]].encode()).decode()}
        raise AssertionError(path)


def test_runner_reads_the_base_commit_workflows_through_the_api(tmp_path):
    from harnesslib.selfimprove.engines import runner
    gh = _Gh({"ci.yml": PIN_SOURCE})
    assert runner.merge_base(gh, "o/r", "h" * 40) == "b" * 40
    root = runner.base_workflows_tree(gh, "o/r", "b" * 40, tmp_path / "t")
    assert AW.known_pins(root)["github/codeql-action"] == {Q: {"v9"}}
    with pytest.raises(runner.Refusal):
        runner.base_workflows_tree(_Gh(fail=True), "o/r", "b" * 40, tmp_path / "u")
    with pytest.raises(runner.Refusal):
        runner.base_workflows_tree(gh, "o/r", "", tmp_path / "v")
    assert runner.merge_base(_Gh(fail=True), "o/r", "h" * 40) == ""


# ---------------------------------------------------------------- SEC5-3: no language that runs build logic


@pytest.mark.parametrize("lang", ["csharp", "java", "java-kotlin", "kotlin", "rust", "go", "swift", "c-cpp", "cpp"])
def test_compiled_languages_are_not_agent_scannable(tmp_path, lang):
    refused(guard(tmp_path, GOOD.replace("language: [ruby]", f"language: [{lang}]")), "is not allowed")


@pytest.mark.parametrize("lang", ["actions", "javascript-typescript", "python", "ruby"])
def test_interpreted_languages_stay_allowed(tmp_path, lang):
    assert guard(tmp_path, GOOD.replace("language: [ruby]", f"language: [{lang}]")).ok


def test_init_without_languages_autodetects_and_is_refused(tmp_path):
    refused(guard(tmp_path, GOOD.replace("          languages: ${{ matrix.language }}\n", "")), "needs with: languages")


# ---------------------------------------------------------------- SEC5-5: content GitHub would refuse


JOB_HEAD = "    name: Extra scan (${{ matrix.language }})\n"
STEP = f"      - uses: actions/checkout@{C} # v9\n        with:\n          persist-credentials: false\n"
EXTRA_JOB = ("  more:\n    name: More\n{extra}    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n"
             "    permissions:\n      contents: read\n    steps:\n" + STEP)

INVALID = {
    "needs-missing-job": GOOD + EXTRA_JOB.format(extra="    needs: nosuchjob\n"),
    "needs-itself": GOOD + EXTRA_JOB.format(extra="    needs: more\n"),
    "duplicate-step-id": GOOD.replace(STEP, STEP.replace("- uses", "- id: a\n        uses") * 2),
    "broken-if": GOOD.replace(JOB_HEAD, JOB_HEAD + "    if: (((\n"),
    "if-reads-event": GOOD.replace(JOB_HEAD, JOB_HEAD + "    if: github.event.pull_request.user.login == 'x'\n"),
    "impossible-cron": GOOD.replace("'23 5 * * 1'", "'99 99 99 99 99'"),
    "dow-out-of-range": GOOD.replace("'23 5 * * 1'", "'23 5 * * 9'"),
    "unknown-pr-type": GOOD.replace("  pull_request:\n", "  pull_request:\n    types: [nosuchtype]\n"),
    "label-pr-type": GOOD.replace("  pull_request:\n", "  pull_request:\n    types: [labeled]\n"),
    "types-on-push": GOOD.replace("    branches: [main]\n  schedule", "    branches: [main]\n    types: [opened]\n  schedule"),
    "tags-on-pr": GOOD.replace("  pull_request:\n", "  pull_request:\n    tags: [v1]\n"),
    "job-id-case": GOOD + EXTRA_JOB.format(extra="").replace("  more:\n", "  Analyze:\n"),
    "quoted-and-plain-on": GOOD.replace("on:\n  pull_request:\n", "'on':\n  pull_request:\non:\n  pull_request:\n", 1),
}


@pytest.mark.parametrize("form", sorted(INVALID))
def test_a_new_workflow_github_would_refuse_is_refused(tmp_path, form):
    refused(guard(tmp_path, INVALID[form]))


def test_an_extension_github_would_refuse_is_refused(tmp_path):
    refused(guard(tmp_path, GOOD + EXTRA_JOB.format(extra="    needs: nosuchjob\n"), GOOD), "needs nosuchjob")


def test_control_valid_forms_stay_allowed(tmp_path):
    assert guard(tmp_path, GOOD + EXTRA_JOB.format(extra="    needs: analyze\n")).ok
    assert guard(tmp_path / "2", GOOD.replace("'23 5 * * 1'", "'0,30 1-5 */2 1-12 0-6'")).ok
    assert guard(tmp_path / "3", GOOD.replace("  pull_request:\n", "  pull_request:\n    types: [opened, synchronize]\n")).ok
    assert guard(tmp_path / "4", GOOD.replace(JOB_HEAD, JOB_HEAD + "    if: vars.HARNESS_CODE_SECURITY == 'true'\n")).ok


# ---------------------------------------------------------------- SEC5-6: reserved and used check names


@pytest.mark.parametrize("text", [
    GOOD.replace(JOB_HEAD, "    name: Branch verdict\n"),
    GOOD.replace(JOB_HEAD, "    name: HX-BOTPR\n"),
    GOOD.replace(JOB_HEAD, "    name: 'Final  verdict '\n"),
    GOOD.replace("name: Scan more", "name: ci"),                     # the base workflow's name
    GOOD.replace(JOB_HEAD, "    name: build\n"),                    # a base job's check name (its id)
])
def test_reserved_or_used_names_are_refused(tmp_path, text):
    refused(guard(tmp_path, text), "reserved or already used")


# ---------------------------------------------------------------- SEC5-7: the task's own commits


def _commit(**kw):
    c = {"message": "harness-si: attempt 1 for #7\n", "author": {"name": "harness-app[bot]",
         "email": "1000+harness-app[bot]@users.noreply.github.com"}, "committer": {"name": "GitHub", "email": "noreply" + "@" + "github.com"},
         "verification": {"verified": True, "reason": "valid"}}
    c.update(kw)
    return c


def test_own_commit_needs_githubs_signature_and_the_apps_address():
    from harnesslib.selfimprove.engines import runner
    w = {"harness-app[bot]"}
    assert runner._own_commit(_commit(), 7, w)                                      # noqa: SLF001
    # the review's proof: the harness's message and author name, made by a person (not signed by GitHub)
    assert not runner._own_commit(_commit(verification={"verified": False, "reason": "unsigned"}), 7, w)  # noqa: SLF001
    assert not runner._own_commit(_commit(committer={"name": "dev"}), 7, w)          # noqa: SLF001
    assert not runner._own_commit(_commit(author={"name": "harness-app[bot]", "email": "dev@example.invalid"}), 7, w)  # noqa: SLF001
    assert not runner._own_commit(_commit(), 8, w)                                  # noqa: SLF001


# ---------------------------------------------------------------- SEC5-8: a switch that is not a repo variable


def test_reader_token_404_with_a_run_value_says_not_a_repository_variable(monkeypatch):
    from harnesslib.selfimprove import gh as ghmod

    def answer(status):
        def request(self, method, path, body=None, params=None, headers=None):
            if status == 200:
                return {"value": "on"}
            raise ghmod.GitHubError(status, "x", path)
        return request
    env = {ghmod.VARS_TOKEN_ENV: "t", "GITHUB_ACTIONS": "true", "HARNESS_SELF_IMPROVE": "on"}
    monkeypatch.setattr(ghmod.HttpGitHub, "request", answer(404))
    with pytest.raises(ghmod.GitHubError, match="not a repository variable"):
        ghmod.live_variable(None, "o/r", "HARNESS_SELF_IMPROVE", env)
    # no run value: not set, as before (off)
    assert ghmod.live_variable(None, "o/r", "HARNESS_SELF_IMPROVE", {**env, "HARNESS_SELF_IMPROVE": ""}) is None
    monkeypatch.setattr(ghmod.HttpGitHub, "request", answer(200))
    assert ghmod.live_variable(None, "o/r", "HARNESS_SELF_IMPROVE", env) == "on"


# ---------------------------------------------------------------- SEC5-9: WF-02 misses and a false positive


def _wf02(run: str, env: dict | None = None) -> list:
    from harnesslib import guards
    step = {"run": run, **({"env": env} if env else {})}
    return guards.injection_problems("w.yml", {"jobs": {"j": {"steps": [step]}}})


def test_wf02_follows_env_through_two_entries():
    assert _wf02("echo ${{ env.B }}", {"A": "${{ github.event.issue.title }}", "B": "${{ env.A }}"})
    assert not _wf02('echo "$B"', {"A": "${{ github.event.issue.title }}", "B": "${{ env.A }}"})   # the safe form


def test_wf02_a_literal_with_braces_does_not_end_the_expression():
    assert _wf02("echo ${{ format('}}{0}', github.event.issue.title) }}")


def test_wf02_label_release_and_milestone_text():
    for ref in ("github.event.label.name", "github.event.release.body", "github.event.milestone.title"):
        assert _wf02("echo ${{ " + ref + " }}"), ref


def test_wf02_a_comparison_is_only_true_or_false():
    assert not _wf02("test ${{ github.event.issue.title == 'x' }} = true")
    assert _wf02("echo ${{ github.event.issue.title == 'x' || github.event.issue.title }}")


def test_wf02_no_finding_on_the_harness_workflows():
    import glob
    import yaml
    from harnesslib import guards
    root = HARNESS.parent
    for f in sorted(glob.glob(str(root / ".github/workflows/*.yml")) + glob.glob(str(HARNESS / "templates/caller/*.yml"))):
        assert guards.injection_problems(f, yaml.safe_load(Path(f).read_text())) == [], f


def test_run_push_reads_the_merge_base_workflows_on_a_later_attempt_only(tmp_path, monkeypatch):
    import a2_runner_world as W
    from harnesslib.selfimprove import names
    from harnesslib.selfimprove.engines import runner
    from harnesslib.selfimprove.engines.base import EngineRequest
    w = W.World(tmp_path)
    s = W.settings(w.root)
    env = {names.VAR_WRITER_LOGINS: "harness-app[bot]"}
    branch = names.task_branch(w.issue, "Add a test for calc")
    calls = []

    def fake_tree(gh, repo, sha, dest):
        calls.append(sha)
        raise runner.Refusal("patch_refused", ["stub"])
    monkeypatch.setattr(runner, "base_workflows_tree", fake_tree)

    def req(attempt, pr=None):
        return EngineRequest(repo=W.REPO, issue_number=w.issue, category="missing-test", spec=s.role("code"),
                             instructions="x", branch=branch, base_ref="main", attempt=attempt, pr_number=pr)
    eng = runner.RunnerEngine(checkout=w.checkout, provider=W.Coder(W.write("tests/test_more.py", "def test_a():\n    assert 1\n")),
                              settings=s, env=env)
    first = eng.start(w.guarded(s), req(1))
    assert first.started and calls == []
    main = w.head("main")
    eng.provider = W.Coder(W.write(".github/workflows/x.yml", "on: push\n"))
    second = eng.iterate(w.guarded(s), req(2, first.pr_number))
    assert not second.started and calls == [main]          # the merge base of the task branch and main
