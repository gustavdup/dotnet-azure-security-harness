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


# --------------------------------------------------------------------------- 3.3.1 K4: hidden markers


def _hidden_commit_run(tmp_path, make_commit):
    """A pull request of two commits: the first made by make_commit(repo), the head a plain one."""
    repo = tmp_path / "hrepo"
    settings = repo / ".harness"
    settings.mkdir(parents=True)
    (repo / ".github" / "workflows").mkdir(parents=True)
    (settings / "rollout.yml").write_text(yaml.safe_dump({"default": "block", "gates": {}}))
    _git(repo, "init", "-q")
    ident = ["-c", "user.name=t", "-c", "user.email=t@x.invalid"]
    _git(repo, "add", "-A")
    _git(repo, *ident, "commit", "-q", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD")
    make_commit(repo)
    _git(repo, *ident, "commit", "-q", "--allow-empty", "-m", "head")
    head = _git(repo, "rev-parse", "HEAD")
    ev = tmp_path / "hevent.json"
    ev.write_text(json.dumps({"pull_request": {"title": "Bump x", "body": "", "base": {"sha": base}, "head": {"sha": head}}}))
    res = tmp_path / "hres"
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GITHUB_", "HARNESS_", "GIT_"))}
    env.update({"PYTHONPATH": str(HARNESS / "lib"), "HARNESS_REPO_ROOT": str(repo), "HARNESS_SETTINGS_DIR": str(settings),
                "HARNESS_HOME": str(HARNESS), "HARNESS_RESULTS_DIR": str(res), "HARNESS_FINDINGS_DIR": str(tmp_path / "hf")})
    p = subprocess.run([sys.executable, "-m", "harnesslib", "wf-guard", "--base-ref", base, "--event-path", str(ev)],
                       capture_output=True, text=True, env=env, cwd=repo)
    assert p.returncode == 0, p.stderr
    r = RS.read(RS.path_for(res, "WF-01"))
    return r.status, r.detail


def _raw_commit(repo, raw: bytes):
    """Write a commit object from raw bytes (parent: HEAD) and move the branch to it."""
    sha = subprocess.run(["git", "-C", str(repo), "hash-object", "-t", "commit", "-w", "--stdin", "--literally"],
                         input=raw, capture_output=True, check=True).stdout.decode().strip()
    _git(repo, "update-ref", "HEAD", sha)


def _raw(repo, message: bytes, author: bytes = b"t", extra: bytes = b"") -> bytes:
    tree = _git(repo, "rev-parse", "HEAD^{tree}").encode()
    parent = _git(repo, "rev-parse", "HEAD").encode()
    who = author + b" <t@x.invalid> 1766300000 +0000"
    return b"tree " + tree + b"\nparent " + parent + b"\nauthor " + who + b"\ncommitter t <t@x.invalid> 1766300000 +0000\n" + extra + b"\n" + message


@pytest.mark.parametrize("case", ["record-separator", "author-name", "committer-name", "encoding-header-ascii",
                                  "encoding-header-utf16", "co-authored-by"])
def test_cli_finds_a_marker_hidden_in_the_raw_commit(tmp_path, case):
    marker = mk("no", "ci")
    enc = b"encoding UTF-16LE\n"
    makers = {
        # 0x1E cut the git log record, so the text after it was dropped.
        "record-separator": lambda r: _git(r, "-c", "user.name=t", "-c", "user.email=t@x.invalid", "commit", "-q",
                                           "--allow-empty", "-m", "Fix thing\n\n\x1e" + marker),
        "author-name": lambda r: _raw_commit(r, _raw(r, b"Fix thing\n", author=b"t " + marker.encode())),
        "committer-name": lambda r: _raw_commit(r, _raw(r, b"Fix thing\n").replace(b"committer t ", b"committer " + marker.encode() + b" ")),
        # %B is re-coded by the encoding header: the marker's ASCII bytes came back as an empty message.
        "encoding-header-ascii": lambda r: _raw_commit(r, _raw(r, b"Fix thing " + marker.encode() + b"\n", extra=enc)),
        "encoding-header-utf16": lambda r: _raw_commit(r, _raw(r, ("Fix thing " + marker + "\n").encode("utf-16-le"), extra=enc)),
        "co-authored-by": lambda r: _git(r, "-c", "user.name=t", "-c", "user.email=t@x.invalid", "commit", "-q", "--allow-empty",
                                         "-m", "Fix thing\n\nCo-authored-by: x " + marker + " <x@x.invalid>"),
    }
    st, d = _hidden_commit_run(tmp_path, makers[case])
    assert st == "FAIL" and "commit " in d and " contains " + marker in d
    assert "Fix thing" not in d and "x@x.invalid" not in d       # the commit text is never echoed


def test_cli_a_commit_object_that_cannot_be_read_is_error(tmp_path, monkeypatch):
    # A git on PATH that refuses to print a commit object: the commit is unreadable, so WF-01 is ERROR, never PASS.
    shim = tmp_path / "bin"
    shim.mkdir()
    real = subprocess.run(["sh", "-c", "command -v git"], capture_output=True, text=True, check=True).stdout.strip()
    (shim / "git").write_text(f'#!/bin/sh\ncase " $* " in *" cat-file commit "*) exit 128;; esac\nexec "{real}" "$@"\n')
    (shim / "git").chmod(0o755)
    monkeypatch.setenv("PATH", f"{shim}{os.pathsep}{os.environ['PATH']}")
    st, d = _hidden_commit_run(tmp_path, lambda r: None)
    assert st == "ERROR" and "could not be read" in d


def test_cli_empty_event_path_is_error_never_pass(pr, tmp_path):
    pr()   # build the repo
    repo = tmp_path / "repo"
    base = _git(repo, "rev-list", "--max-parents=0", "HEAD")
    res = tmp_path / "eres"
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GITHUB_", "HARNESS_"))}
    env.update({"PYTHONPATH": str(HARNESS / "lib"), "HARNESS_REPO_ROOT": str(repo), "HARNESS_SETTINGS_DIR": str(repo / ".harness"),
                "HARNESS_HOME": str(HARNESS), "HARNESS_RESULTS_DIR": str(res), "HARNESS_FINDINGS_DIR": str(tmp_path / "ef")})
    p = subprocess.run([sys.executable, "-m", "harnesslib", "wf-guard", "--base-ref", base, "--event-path", ""],
                       capture_output=True, text=True, env=env, cwd=repo)
    assert p.returncode == 0, p.stderr
    r = RS.read(RS.path_for(res, "WF-01"))
    assert r.status == "ERROR" and "event" in r.detail
