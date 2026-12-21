"""3.3.1 K1: WF-01 blocks a pull request whose title, body or commits hold a GitHub skip-CI marker.

A squash merge's message is built from the title, body and commits; with a marker in it GitHub ran
no workflow on the merge commit (16 Dec 2026, caught the next night by GH-GATEPROOF). The markers
below are built from parts so this file's own text never reads as one.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from harnesslib import guards as G
from harnesslib import prcomment as PC
from harnesslib import result as RS

HARNESS = Path(__file__).resolve().parents[1]
L, R = "[", "]"


def mk(*words: str) -> str:
    return L + " ".join(words) + R


MARKERS = [mk("skip", "ci"), mk("ci", "skip"), mk("no", "ci"), mk("skip", "actions"), mk("actions", "skip")]


# --------------------------------------------------------------------------- the matcher


@pytest.mark.parametrize("marker", MARKERS)
def test_every_bracket_form_in_any_case_and_spacing(marker):
    assert G.skip_ci_marker(f"Bump x {marker}") == marker
    assert G.skip_ci_marker(f"Bump x {marker.upper()}") == marker
    assert G.skip_ci_marker("a " + marker.replace(" ", "   ").replace(L, L + " ").replace(R, " " + R)) == marker
    assert G.skip_ci_marker("a " + marker.replace(" ", "-")) == marker
    assert G.skip_ci_marker("a " + marker.replace(" ", "")) == marker


@pytest.mark.parametrize("text", ["fix\n\n\nskip-checks: true", "fix\n\nskip-checks:true", "fix\n\n  Skip-Checks :  TRUE\n"])
def test_skip_checks_trailer(text):
    assert G.skip_ci_marker(text) == "skip-checks: true"


@pytest.mark.parametrize("text", ["do not skip ci here", "skip actions please", "ci skip", "no ci", "", None,
                                  "fix\n\nskip-checks: false", "the skip-checks: true trailer, quoted mid-line",
                                  "[skip]", "[ci]", "[skip cid]"])
def test_unbracketed_mentions_pass(text):
    assert G.skip_ci_marker(text) is None


def test_problems_name_the_place_and_the_plain_marker_only():
    hostile = "x " + mk("skip", "ci") + " <img src=https://evil.example/p> @everyone"
    probs = G.skip_ci_problems(hostile, "body " + mk("ci", "skip"), [("a" * 40, "fine"), ("b" * 40, "x\n\n" + mk("no", "ci"))])
    assert [p.rule for p in probs] == ["wf-skip-ci-marker"] * 3
    text = " | ".join(probs)
    assert "the pull request title contains " + mk("skip", "ci") in text
    assert "the pull request body contains " + mk("ci", "skip") in text
    assert "commit bbbbbbbbbbbb contains " + mk("no", "ci") in text
    assert "evil" not in text and "@everyone" not in text      # untrusted text is never echoed
    assert G.skip_ci_problems("Bump semgrep", "skip ci was quoted without brackets", [("a" * 40, "ok")]) == []


# --------------------------------------------------------------------------- WF-01 wiring


def test_rule_is_a_locked_integrity_rule_with_its_own_reason_and_hints():
    assert "wf-skip-ci-marker" in G.WF_INTEGRITY_RULES and "wf-skip-ci-marker" not in G.WF_HYGIENE_RULES
    o = G.with_problems(G.Outcome("PASS", "ok", 1, 1), G.skip_ci_problems(mk("skip", "ci"), "", []))
    outs = G.split_workflow_outcome(o, baseline={"anything"})
    assert outs["WF-01"].status == "FAIL" and outs["WF-01"].reason == "skip_ci_marker" and outs["WF-01"].new_findings == 1
    assert outs["WF-02"].status == "PASS"
    # Mixed with another integrity problem, the reason stays the general one; both are listed.
    mixed = G.with_problems(o, [G._P("wf-settings-dir", None, "x: passes settings-dir '.other'")])
    w = G.split_workflow_outcome(mixed)["WF-01"]
    assert w.reason == "workflow_integrity" and w.new_findings == 2
    hints = PC.Hints.load(HARNESS / "config" / "fix-hints.yml")
    h = hints.find("WF-01", "skip_ci_marker")
    assert h.level == "reason" and h.what and h.fix
    h = hints.find("WF-01", "workflow_integrity", rule="wf-skip-ci-marker")
    assert h.level == "rule" and h.key == "wf-skip-ci-marker"


def test_policy_job_passes_the_event_file_on_pull_requests_only():
    wf = yaml.safe_load((HARNESS.parent / ".github" / "workflows" / "pr-gate.yml").read_text())
    step = next(s for s in wf["jobs"]["policy"]["steps"] if "wf-guard" in str(s.get("run", "")))
    assert '${PR_BASE:+--base-ref "$PR_BASE" --event-path "$GITHUB_EVENT_PATH"}' in step["run"]
    # The title and body never reach the shell through an expression.
    assert "pull_request.title" not in json.dumps(wf) and "pull_request.body" not in json.dumps(wf)


# --------------------------------------------------------------------------- the command


def _git(repo, *a):
    return subprocess.run(["git", "-C", str(repo), *a], capture_output=True, text=True, check=True).stdout.strip()


@pytest.fixture
def pr(tmp_path):
    repo = tmp_path / "repo"
    settings = repo / ".harness"
    settings.mkdir(parents=True)
    (repo / ".github" / "workflows").mkdir(parents=True)
    (settings / "rollout.yml").write_text(yaml.safe_dump({"default": "block", "gates": {}}))
    _git(repo, "init", "-q")
    commit = lambda msg: (_git(repo, "add", "-A"), _git(repo, "-c", "user.name=t", "-c", "user.email=t@x.invalid",  # noqa: E731
                                                       "commit", "-q", "--allow-empty", "-m", msg))
    commit("base " + mk("skip", "ci"))      # a marker already on the base branch is not this pull request's
    base = _git(repo, "rev-parse", "HEAD")

    def run(title="Bump x", body="", messages=("change",), event: object = "default"):
        _git(repo, "reset", "-q", "--hard", base)
        for m in messages:
            commit(m)
        head = _git(repo, "rev-parse", "HEAD")
        ev = tmp_path / "event.json"
        if event == "default":
            ev.write_text(json.dumps({"pull_request": {"title": title, "body": body, "base": {"sha": base}, "head": {"sha": head}}}))
        elif event is not None:
            ev.write_text(event)
        res = tmp_path / "res"
        env = {k: v for k, v in os.environ.items() if not k.startswith(("GITHUB_", "HARNESS_"))}
        env.update({"PYTHONPATH": str(HARNESS / "lib"), "HARNESS_REPO_ROOT": str(repo), "HARNESS_SETTINGS_DIR": str(settings),
                    "HARNESS_HOME": str(HARNESS), "HARNESS_RESULTS_DIR": str(res), "HARNESS_FINDINGS_DIR": str(tmp_path / "f")})
        p = subprocess.run([sys.executable, "-m", "harnesslib", "wf-guard", "--base-ref", base, "--event-path", str(ev)],
                           capture_output=True, text=True, env=env, cwd=repo)
        assert p.returncode == 0, p.stderr
        r = RS.read(RS.path_for(res, "WF-01"))
        return r.status, r.detail
    return run


def test_cli_blocks_a_marker_in_title_body_or_a_commit(pr):
    # This bare repo has no gate caller, so WF-01 fails anyway; the marker adds its own finding.
    assert "skip-CI" not in pr()[1] and "contains" not in pr()[1]
    st, d = pr(title="Bump x " + mk("skip", "actions"))
    assert st == "FAIL" and "the pull request title contains " + mk("skip", "actions") in d
    st, d = pr(body="notes\n\n" + mk("ci", "skip"))
    assert st == "FAIL" and "the pull request body contains " + mk("ci", "skip") in d
    st, d = pr(messages=("first " + mk("no", "ci"), "second"))
    assert st == "FAIL" and d.count(" contains ") == 1 and "contains " + mk("no", "ci") in d and "commit " in d
    st, d = pr(messages=("first\n\n\nskip-checks:true", "second"))
    assert st == "FAIL" and "contains skip-checks: true" in d
    assert " contains " not in pr(title="Do not skip ci", body="skip actions", messages=("skip ci", "skip-checks: false"))[1]


def test_cli_unreadable_event_is_error_never_pass(pr):
    assert pr(event="{not json")[0] == "ERROR"
    assert pr(event=None)[0] == "ERROR"                       # no file
    assert pr(event=json.dumps({"action": "opened"}))[0] == "ERROR"
    assert pr(event=json.dumps({"pull_request": {"title": "x", "head": {"sha": "f" * 40}, "base": {"sha": "0" * 40}}}))[0] == "ERROR"
