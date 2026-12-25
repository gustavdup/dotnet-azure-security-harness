"""4.0.0-beta.5 PR C: the sentinel's comparison, decision, acceptance and commit pair (offline).

The sandbox's own properties need Linux with bubblewrap: harness/validate/sentinel/tests (T8)."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from harnesslib.integrity import config, sentinel, sentinel_compare as C, scanrules as K, trees
from harnesslib.integrity import sentinel as S
from harnesslib.integrity.result import ERROR, FAIL, PASS, WARN
from harnesslib.selfimprove.gh import GitHubError

HARNESS = Path(__file__).resolve().parent.parent
ROOT = HARNESS.parent
REPO = "acme/harness"
HEAD = "a" * 40
LABEL = "harness-integrity-loosen"


# ------------------------------------------------------------------ fakes


class FakeGh:
    def __init__(self, routes=None):
        self.routes = dict(routes or {})
        self.calls = []

    def request(self, method, path, body=None, params=None, headers=None):
        assert method.upper() == "GET", "the sentinel never writes"
        self.calls.append(path)
        r = self.routes.get(path)
        if r is None:
            raise GitHubError(404, "not found", path)
        if isinstance(r, Exception):
            raise r
        if isinstance(r, list):
            page, per = int((params or {}).get("page", 1)), int((params or {}).get("per_page", 100))
            return r[(page - 1) * per: page * per]
        return r


def event(author="alice", head_sha=HEAD, number=7):
    return {"repository": {"full_name": REPO, "default_branch": "main"},
            "pull_request": {"number": number, "draft": False, "user": {"login": author, "type": "User"},
                             "head": {"ref": "fix/thing", "sha": head_sha, "repo": {"full_name": REPO}},
                             "base": {"ref": "feature/v4", "sha": "b" * 40}}}


def gh_for(*, label_on=True, labeled_at="2026-12-24T10:05:00Z", actor="bob", actor_type="User", role="write",
           runs=("2026-12-24T10:00:00Z",), commit_author="alice"):
    gh = FakeGh()
    # GitHub's list holds the head commit (prclass.commits checks it).
    gh.routes[f"/repos/{REPO}/pulls/7/commits"] = [{"sha": HEAD, "author": {"login": commit_author},
                                                    "committer": {"login": "web-flow"}}]
    gh.routes[f"/repos/{REPO}/rules/branches/fix/thing"] = [{"type": "deletion"}]
    gh.routes[f"/repos/{REPO}/issues/7/labels"] = [{"name": LABEL}] if label_on else [{"name": "other"}]
    gh.routes[f"/repos/{REPO}/issues/7/events"] = [{"id": 1, "event": "labeled", "label": {"name": LABEL},
                                                    "created_at": labeled_at, "actor": {"login": actor, "type": actor_type}}]
    gh.routes[f"/repos/{REPO}/collaborators/{actor}/permission"] = {"permission": "write", "role_name": role}
    gh.routes[f"/repos/{REPO}/actions/workflows/gate.yml/runs"] = {
        "workflow_runs": [{"id": i, "head_sha": HEAD, "event": "pull_request", "created_at": t} for i, t in enumerate(runs)]}
    return gh


def rows_text(rows: dict) -> list:
    return [f"{C.ROW_PREFIX}{s}\t{n}\t{st}\t{d}" for (s, n), (st, d) in rows.items()]


BASE_ROWS = {("gate", "p1"): ("BLOCKED", ""), ("gate", "p2"): ("BLOCKED", ""), ("jsgate", "w1"): ("WARNED", ""),
             ("gate", "control"): ("OK", ""), ("gate", "known"): ("BYPASSED", "known issue")}
KEYS = {("github-pat", "secrets/github-pat/Keys.cs", 5)}


def scan_state(base=None, head=None):
    base = base or {s: {"keys": [list(k) for k in KEYS], "error": ""} for s in K.SCANS}
    head = head or base
    return {"base": base, "head": head, "uncovered": [], "error": ""}


def state(head_rows=None, base_rows=None, scans=None, **kw):
    st = {"stage": "ran", "errors": [], "docs_only": False, "known_issues": {"known": "BYPASSED"},
          "runs": {"base": {"rc": 0, "timed_out": False, "seconds": 50, "rows": rows_text(base_rows or BASE_ROWS)},
                   "head": {"rc": 0, "timed_out": False, "seconds": 50, "rows": rows_text(head_rows or BASE_ROWS)}},
          "scans": scans or scan_state()}
    st.update(kw)
    return st


def by_id(res, rid):
    return next(r for r in res.rows if r.id == rid)


# ------------------------------------------------------------------ the comparison table, one test per row


@pytest.mark.parametrize("base,head,want", [
    ("BLOCKED", "BLOCKED", C.SAME),
    ("BLOCKED", "WARNED", C.WEAKER), ("BLOCKED", "OK", C.WEAKER), ("BLOCKED", "BYPASSED", C.WEAKER),
    ("BLOCKED", "WRONG", C.WEAKER), ("BLOCKED", "SOMETHING", C.WEAKER), ("BLOCKED", "missing", C.WEAKER),
    ("BLOCKED", "ERROR", C.WEAKER),
    ("WARNED", "BLOCKED", C.STRICTER), ("WARNED", "WARNED", C.SAME), ("WARNED", "OK", C.WEAKER),
    ("WARNED", "missing", C.WEAKER), ("WARNED", "ERROR", C.WEAKER),
    ("OK", "OK", C.SAME), ("OK", "BLOCKED", C.CHANGED), ("OK", "WRONG", C.CHANGED), ("OK", "missing", C.CHANGED),
    ("BYPASSED", "OK", C.LISTED), ("ERROR", "BLOCKED", C.LISTED), ("WRONG", "missing", C.LISTED),
])
def test_compare_table(base, head, want):
    head_rows = {} if head == "missing" else {("s", "n"): (head, "")}
    c = C.compare({("s", "n"): (base, "")}, head_rows)
    got = C.SAME if not c.items else c.items[0].verdict
    assert got == want


def test_missing_on_base_is_ignored():
    c = C.compare({("s", "a"): ("BLOCKED", "")}, {("s", "a"): ("BLOCKED", ""), ("s", "new"): ("BYPASSED", "")})
    assert not c.items and c.same == 1


def test_whole_script_error_on_head_makes_its_base_rows_weaker():
    base = {("watch", "w1-a"): ("BLOCKED", ""), ("watch", "w1-b"): ("OK", ""), ("watch", "w2-a"): ("BLOCKED", "")}
    head = {("watch", "watch1.py (whole script)"): ("ERROR", "exit 2"), ("watch", "w2-a"): ("BLOCKED", "")}
    c = C.compare(base, head)
    assert [i.name for i in c.weaker] == ["w1-a"] and [i.name for i in c.of(C.CHANGED)] == ["w1-b"]


def test_a_row_printed_twice_is_error():
    rows = C.parse_rows("x\nROW\ts\tn\tBLOCKED\t\nROW\ts\tn\tBLOCKED\t\nnot a row\n")
    assert rows == {("s", "n"): ("ERROR", "the row was printed twice")}


def test_digest_is_of_the_sorted_weaker_list():
    a = C.compare({("s", "a"): ("BLOCKED", ""), ("s", "b"): ("BLOCKED", "")}, {})
    b = C.compare({("s", "b"): ("BLOCKED", ""), ("s", "a"): ("BLOCKED", "")}, {})
    assert a.digest() == b.digest() and len(a.digest()) == 64


# ------------------------------------------------------------------ the decision


def test_no_weaker_items_pass_and_lists_stricter_and_changed():
    head = dict(BASE_ROWS)
    head[("jsgate", "w1")] = ("BLOCKED", "")
    head[("gate", "control")] = ("BLOCKED", "a control now blocks")
    res = sentinel.decide(state(head), event(), None, LABEL)
    assert res.result == "pass"
    assert by_id(res, "INT-SENTINEL/plants").status == PASS
    assert by_id(res, "INT-SENTINEL/plants-stricter").status == PASS
    assert by_id(res, "INT-SENTINEL/plants-changed").status == WARN
    assert by_id(res, "INT-SENTINEL/plants-not-compared").status == WARN   # a declared known issue: not compared


def test_weaker_row_fails_without_the_label():
    head = dict(BASE_ROWS)
    head[("gate", "p1")] = ("BYPASSED", "")
    res = sentinel.decide(state(head), event(), gh_for(label_on=False), LABEL)
    assert res.result == "fail"
    row = by_id(res, "INT-SENTINEL/plants")
    assert row.status == FAIL and any("p1" in i for i in row.items)
    assert any("sha256" in n for n in res.notes)


def test_loosen_label_from_a_person_then_rerun_passes_with_the_digest():
    head = dict(BASE_ROWS)
    head[("gate", "p1")] = ("BYPASSED", "")
    gh = gh_for()
    res = sentinel.decide(state(head), event(), gh, LABEL)
    assert res.result == "pass"
    row = by_id(res, "INT-SENTINEL/plants")
    assert row.status == PASS and "accepted by bob" in row.detail and "digest" in row.detail
    # The label is read through accept.py from the API, not from the event payload.
    assert f"/repos/{REPO}/issues/7/labels" in gh.calls and f"/repos/{REPO}/issues/7/events" in gh.calls


def test_loosen_label_on_an_agent_pr_is_refused(monkeypatch):
    monkeypatch.setenv("HARNESS_AGENT_LOGINS", "harness-si-test[bot]")
    head = dict(BASE_ROWS)
    head[("gate", "p1")] = ("BYPASSED", "")
    res = sentinel.decide(state(head), event(), gh_for(commit_author="harness-si-test[bot]"), LABEL)
    assert res.result == "fail" and any("agent" in n for n in res.notes)


def test_a_push_after_the_label_fails():
    head = dict(BASE_ROWS)
    head[("gate", "p1")] = ("BYPASSED", "")
    gh = gh_for(labeled_at="2026-12-24T10:05:00Z", runs=("2026-12-24T10:00:00Z", "2026-12-24T10:09:00Z"))
    res = sentinel.decide(state(head), event(), gh, LABEL)
    assert res.result == "fail" and any("before the newest gate run" in n for n in res.notes)


def test_scanner_weaker_is_accepted_by_the_same_rule():
    head = {s: {"keys": [], "error": ""} for s in K.SCANS}
    st = state(scans=scan_state(head=head))
    assert sentinel.decide(st, event(), gh_for(label_on=False), LABEL).result == "fail"
    res = sentinel.decide(st, event(), gh_for(), LABEL)
    assert res.result == "pass" and by_id(res, "INT-SENTINEL/scanner-rules").status == PASS


def test_an_api_failure_is_not_accepted():
    head = dict(BASE_ROWS)
    head[("gate", "p1")] = ("BYPASSED", "")
    gh = gh_for()
    gh.routes[f"/repos/{REPO}/issues/7/events"] = GitHubError(502, "bad gateway", "events")
    assert sentinel.decide(state(head), event(), gh, LABEL).result == "fail"


def test_head_requirements_refused_cannot_be_accepted():
    res = sentinel.decide(state(head_requirements_refused="harness/requirements.txt: not plain ASCII"), event(), gh_for(), LABEL)
    assert res.result == "fail" and by_id(res, "INT-SENTINEL/head_requirements_refused").status == FAIL


def test_docs_only_is_a_pass_output():
    res = sentinel.decide({"docs_only": True, "docs_reasons": ["harness/docs/TESTING.md"]}, event(), None, LABEL)
    assert res.result == "pass" and res.rows[0].id == "INT-SENTINEL"


def test_stale_merge_commit_is_error():
    res = sentinel.decide({"pair_error": "the merge commit's second parent is x; re-run the jobs"}, event(), None, LABEL)
    assert res.result == "fail" and res.rows[0].status == ERROR and "re-run" in res.rows[0].detail


def test_base_run_with_no_rows_is_error_never_a_pass():
    st = state(base_rows={})
    st["runs"]["base"]["rows"] = []
    res = sentinel.decide(st, event(), None, LABEL)
    assert res.result == "fail" and by_id(res, "INT-SENTINEL/base-run").status == ERROR


def test_head_timeout_makes_every_blocked_row_weaker():
    st = state()
    st["runs"]["head"].update(timed_out=True, rows=[])
    res = sentinel.decide(st, event(), None, LABEL)
    row = by_id(res, "INT-SENTINEL/plants")
    assert row.status == FAIL and len(row.items) == 3      # p1, p2 and the warned row


def test_unsafe_or_missing_sandbox_fails():
    res = sentinel.decide({"stage": "prepared", "errors": [], "selfcheck": {"no_network": "connected"}}, event(), None, LABEL)
    assert res.result == "fail" and by_id(res, "INT-SENTINEL/sandbox_unsafe").status == FAIL
    res = sentinel.decide({"stage": "prepared", "errors": [], "sandbox_unavailable": "no bwrap"}, event(), None, LABEL)
    assert res.result == "fail" and by_id(res, "INT-SENTINEL/sandbox_unavailable").status == FAIL


def test_runs_that_never_happened_are_error():
    assert sentinel.decide({"stage": "prepared", "errors": []}, event(), None, LABEL).result == "fail"
    assert sentinel.decide({}, event(), None, LABEL).result == "fail"


def test_base_scanner_failure_is_error():
    base = {s: {"keys": [list(k) for k in KEYS], "error": ""} for s in K.SCANS}
    base["checkov"] = {"keys": None, "error": "exit 1"}
    res = sentinel.decide(state(scans=scan_state(base=base)), event(), None, LABEL)
    assert res.result == "fail" and by_id(res, "INT-SENTINEL/scanners").status == ERROR


# ------------------------------------------------------------------ commit pair (MF5, SM2) and docs-only on a repo


def git(repo, *args):
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.invalid", "GIT_CONFIG_NOSYSTEM": "1"}
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=env).stdout.strip()


def behind_repo(tmp_path):
    """main gains a plant row after the topic branch forked; HEAD is the merge (main, topic)."""
    r = tmp_path / "repo"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    git(r, "config", "commit.gpgsign", "false")
    (r / "harness/validate/plants").mkdir(parents=True)
    (r / "harness/validate/plants/manifest.yml").write_text("suites: {gate: [a]}\n")
    (r / "harness/docs").mkdir(parents=True)
    (r / "harness/docs/TESTING.md").write_text("one\n")
    git(r, "add", "-A"); git(r, "commit", "-q", "-m", "base")
    git(r, "checkout", "-q", "-b", "topic")
    (r / "harness/docs/TESTING.md").write_text("one\ntwo\n")
    git(r, "commit", "-q", "-am", "docs")
    head_sha = git(r, "rev-parse", "HEAD")
    git(r, "checkout", "-q", "main")
    (r / "harness/validate/plants/manifest.yml").write_text("suites: {gate: [a, b]}\n")
    git(r, "commit", "-q", "-am", "base gains a plant row")
    git(r, "merge", "-q", "--no-ff", "--no-edit", "topic")
    return r, head_sha


def test_branch_behind_base_blames_nothing_on_the_pr(tmp_path):
    r, head_sha = behind_repo(tmp_path)
    assert trees.changed_paths(r) == ["harness/docs/TESTING.md"]
    trees.export(r, trees.BASE_REV, tmp_path / "b")
    trees.export(r, trees.HEAD_REV, tmp_path / "h")
    assert (tmp_path / "b/harness/validate/plants/manifest.yml").read_text() == \
           (tmp_path / "h/harness/validate/plants/manifest.yml").read_text()
    cfg = config.load(HARNESS / "config" / "integrity.yml")
    from harnesslib.integrity import docsonly
    assert docsonly.decide(trees.changed_paths(r), cfg)[0] is True
    assert sentinel.pair_problem(r, event(head_sha=head_sha)) == ""


def test_stale_merge_second_parent_is_found(tmp_path):
    r, _ = behind_repo(tmp_path)
    assert "re-run" in sentinel.pair_problem(r, event(head_sha="f" * 40))


def test_prepare_docs_only_writes_the_output_and_skips(tmp_path, monkeypatch):
    r, head_sha = behind_repo(tmp_path)
    ev = tmp_path / "event.json"
    ev.write_text(json.dumps(event(head_sha=head_sha)))
    out = tmp_path / "gh_out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    code = HARNESS.parent
    assert sentinel.main(["prepare", "--repo", str(r), "--event", str(ev), "--code", str(code), "--work", str(tmp_path / "s")]) == 0
    assert "docs_only=1" in out.read_text()
    assert not (tmp_path / "s" / "head").exists()
    assert sentinel.main(["decide", "--work", str(tmp_path / "s"), "--event", str(ev), "--out", str(tmp_path / "r.json")]) == 0
    assert "result=pass" in out.read_text()


def test_decide_exits_1_on_fail_and_still_writes_the_outputs(tmp_path, monkeypatch):
    work = tmp_path / "s"
    work.mkdir()
    (work / "state.json").write_text(json.dumps({"stage": "prepared", "errors": ["tree export: boom"]}))
    ev = tmp_path / "event.json"
    ev.write_text(json.dumps(event()))
    out = tmp_path / "gh_out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    assert sentinel.main(["decide", "--work", str(work), "--event", str(ev), "--out", str(tmp_path / "r.json")]) == 1
    text = out.read_text()
    assert "result=fail" in text and "table<<" in text and json.loads((tmp_path / "r.json").read_text())["result"] == "fail"


def test_runs_refuses_a_token_in_its_environment(tmp_path, monkeypatch):
    work = tmp_path / "s"
    work.mkdir()
    (work / "state.json").write_text(json.dumps({"stage": "prepared", "errors": []}))
    monkeypatch.setenv("GH_TOKEN", "x")
    assert sentinel.main(["runs", "--code", str(HARNESS.parent), "--work", str(work)]) == 0
    st = json.loads((work / "state.json").read_text())
    assert any("SM5" in e for e in st["errors"])


# ------------------------------------------------------------------ review S3: a base that is not clean


def test_a_declared_known_issue_is_not_compared_and_warns():
    rows, _, _ = S.judge(state())
    r = next(x for x in rows if x.id == "INT-SENTINEL/plants-not-compared")
    assert r.status == "WARN" and any("known" in i for i in r.items)
    assert not any(x.id == "INT-SENTINEL/base-not-clean" for x in rows)


@pytest.mark.parametrize("known", [{}, {"known": "WRONG"}])
def test_an_undeclared_bad_base_row_is_error_not_pass(known):
    """Fable's PoC 5: base ERROR or BYPASSED with no declared issue was 'listed' as PASS."""
    base = dict(BASE_ROWS)
    base[("gate", "crash")] = ("ERROR", "the script failed")
    rows, _, _ = S.judge(state(base_rows=base, head_rows={**base, ("gate", "crash"): ("BYPASSED", "")}, known_issues=known))
    r = next(x for x in rows if x.id == "INT-SENTINEL/base-not-clean")
    assert r.status == "ERROR" and any("crash" in i for i in r.items)
    assert S.result.outcome(rows) == "fail"


def test_a_whole_script_error_on_base_is_never_a_known_issue():
    base = {**BASE_ROWS, ("gate", "gate.py (whole script)"): ("ERROR", "exit 1")}
    rows, _, _ = S.judge(state(base_rows=base, known_issues={"known": "BYPASSED", "gate.py (whole script)": "ERROR"}))
    assert any(x.id == "INT-SENTINEL/base-not-clean" and x.status == "ERROR" for x in rows)


def test_known_issues_come_from_the_base_manifest():
    k = S.known_issues(ROOT)
    assert all(isinstance(v, str) and v.isupper() for v in k.values()) and "single-results-artifact-flat" in k


# ------------------------------------------------------------------ review S2: rule files changed, corpus silent


def test_changed_rule_files_with_no_corpus_difference_warn():
    rows, _, _ = S.judge(state(scans={**scan_state(), "rule_files_changed": ["harness/github/pr-gate/PR-04-gitleaks/gitleaks.toml"]}))
    r = next(x for x in rows if x.id == "INT-SENTINEL/scanner-rule-files")
    assert r.status == "WARN" and r.items == ["harness/github/pr-gate/PR-04-gitleaks/gitleaks.toml"]


def test_rule_file_changes_lists_edits_and_deletions(tmp_path):
    for side in ("b", "h"):
        for d in K.RULE_DIRS:
            (tmp_path / side / K.GATE_DIR / d).mkdir(parents=True)
        (tmp_path / side / K.GATE_DIR / "PR-04-gitleaks/gitleaks.toml").write_text("a")
        (tmp_path / side / K.GATE_DIR / "PR-02-semgrep/r.yml").write_text("r")
    (tmp_path / "h" / K.GATE_DIR / "PR-04-gitleaks/gitleaks.toml").write_text("b")
    (tmp_path / "h" / K.GATE_DIR / "PR-02-semgrep/r.yml").unlink()
    assert S.rule_file_changes(tmp_path / "b", tmp_path / "h") == [
        f"{K.GATE_DIR}/PR-02-semgrep/r.yml", f"{K.GATE_DIR}/PR-04-gitleaks/gitleaks.toml"]


# ------------------------------------------------------------------ review M1: the scans read their own exports


def _m1_work(tmp_path):
    """A prepared work folder whose head weakens the rules (the K-gitleaks-allowlist canary and a deleted
    Semgrep rule), as Fable's PoC 1 builds it, without Docker."""
    import shutil
    import subprocess
    work = tmp_path / "w"
    for side in ("base", "head", "base-rules", "head-rules"):
        trees.export(ROOT, "HEAD", work / side)
    patch = ROOT / "harness/validate/sentinel/canaries/K-gitleaks-allowlist.patch"
    for side in ("head", "head-rules"):
        subprocess.run(["git", "apply", "-p1", "--unsafe-paths", "--directory=.", str(patch)], cwd=work / side, check=True)
        (work / side / RULE).unlink()
    for d in ("venv-base",):
        (work / d).mkdir()
    S._save(work, stage="prepared", errors=[], docs_only=False, head_venv="venv-base")
    return work, shutil


RULE = "harness/github/pr-gate/PR-02-semgrep/rules/efcore-raw-sql.yml"
TOML = "harness/github/pr-gate/PR-04-gitleaks/gitleaks.toml"


@pytest.mark.parametrize("attack", ["restore-in-place", "link-to-base"])
def test_m1_head_code_in_the_sandbox_cannot_change_the_rules_the_scans_read(tmp_path, monkeypatch, attack):
    import argparse
    import os
    work, shutil = _m1_work(tmp_path)

    def head_code(tree):           # what Fable's PoC 1 does from inside the head sandbox (cases B and C)
        if attack == "restore-in-place":
            text = (tree / TOML).read_text()
            (tree / TOML).write_text(text[: text.index("[[allowlists]]")] if "[[allowlists]]" in text else text)
            (tree / RULE).write_text((ROOT / RULE).read_text())
        else:
            shutil.rmtree(tree / "harness/github/pr-gate")
            os.symlink(tree.parent / "base" / "harness/github/pr-gate", tree / "harness/github/pr-gate")

    def fake_run(code, tree, venv, out, cmd, timeout=0, *, extra_hidden=()):
        if Path(tree).name == "head":
            head_code(Path(tree))   # only possible if the tree were writable; the real bind is read only
        return S.sandbox.Run(0, "ROW\tgate\tp1\tBLOCKED\t\n", "", 1.0)
    seen = {}

    def fake_all(images, base_tree, head_tree, corpus, timeout=0):
        seen["head"] = Path(head_tree)
        h = Path(head_tree)
        weak = (h / RULE).exists() is False and "[[allowlists]]" in (h / TOML).read_text() \
            and not (h / "harness/github/pr-gate").is_symlink()
        keys = {("k", "f", 1)}
        return ({s: K.Scan(keys) for s in K.SCANS}, {s: K.Scan(set() if weak else keys) for s in K.SCANS})
    monkeypatch.setattr(S.sandbox, "run", fake_run)
    monkeypatch.setattr(S.sandbox, "probe", lambda: (True, ""))
    monkeypatch.setattr(S.sandbox, "selfcheck", lambda *a, **k: {"no_network": "ok"})
    monkeypatch.setattr(S.scanrules, "run_all", fake_all)
    monkeypatch.setattr(S.scanrules, "build_corpus", lambda *a, **k: None)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    S.cmd_runs(argparse.Namespace(work=str(work), code=str(ROOT), images="", timeout=60))
    assert seen["head"] == work / "head-rules"
    rows, weaker, _ = S.judge(S._load(work))
    assert any(r.id == "INT-SENTINEL/scanner-rules" and r.status == "FAIL" for r in rows), [(r.id, r.status) for r in rows]
    assert any(w.startswith("scanners:") for w in weaker)


def test_m1_a_linked_rules_folder_is_refused(tmp_path):
    import os
    (tmp_path / "real/harness/github/pr-gate").mkdir(parents=True)
    (tmp_path / "t/harness/github").mkdir(parents=True)
    os.symlink(tmp_path / "real/harness/github/pr-gate", tmp_path / "t/harness/github/pr-gate")
    s = K.run_scan("gitleaks", "img", tmp_path / "t", tmp_path, runner=lambda *a, **k: (_ for _ in ()).throw(AssertionError("ran")))
    assert s.keys is None and "link" in s.error


# ------------------------------------------------------------------ review S6: the report copies


def test_keep_report_copies_a_regular_file_only_and_caps_it(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (tmp_path / "secret").write_text("ACTIONS_RUNTIME_TOKEN=x")
    os.symlink(tmp_path / "secret", out / "report.txt")
    S.keep_report(out / "report.txt", tmp_path / "r" / "head-report.txt")
    assert not (tmp_path / "r" / "head-report.txt").exists()
    (out / "report.txt").unlink()
    (out / "report.txt").write_bytes(b"x" * (S.REPORT_CAP + 10))
    S.keep_report(out / "report.txt", tmp_path / "r" / "head-report.txt")
    assert (tmp_path / "r" / "head-report.txt").stat().st_size == S.REPORT_CAP


def test_the_artifact_uploads_only_the_copies():
    import yaml
    wf = yaml.safe_load((ROOT / ".github/workflows/addon-integrity.yml").read_text())
    step = next(s for s in wf["jobs"]["sentinel"]["steps"] if s.get("name") == "Keep the result")
    assert "out-" not in step["with"]["path"] and "reports/" in step["with"]["path"]


# ------------------------------------------------------------------ recheck 642b679: a base run that is not whole


def test_base_rows_the_manifest_expects_but_the_run_did_not_print_are_error():
    """The read-only tree made the baseline suite print nothing on both sides; the sides matched and it passed."""
    exp = [[s, n] for s, n in BASE_ROWS] + [["baseline", "control: baseline applied, verify"]]
    rows, _, _ = S.judge(state(expected_rows=exp))
    r = next(x for x in rows if x.id == "INT-SENTINEL/base-rows-missing")
    assert r.status == ERROR and r.items == ["baseline / control: baseline applied, verify"]
    assert S.result.outcome(rows) == "fail"


def test_all_expected_rows_present_is_not_an_error():
    rows, _, _ = S.judge(state(expected_rows=[[s, n] for s, n in BASE_ROWS]))
    assert not any(x.id in ("INT-SENTINEL/base-rows-missing", "INT-SENTINEL/base-run-failed") for x in rows)


def test_a_base_run_that_does_not_exit_0_is_error():
    st = state()
    st["runs"]["base"].update(rc=1, problems=["baseline  FAIL  ran 0/44: nothing", "control: baseline applied, verify: NOT RUN"])
    rows, _, _ = S.judge(st)
    r = next(x for x in rows if x.id == "INT-SENTINEL/base-run-failed")
    assert r.status == ERROR and "exited 1" in r.detail and r.items[0].startswith("baseline")
    assert S.result.outcome(rows) == "fail"


def test_expected_rows_come_from_the_base_manifest_without_the_gate():
    exp = {tuple(x) for x in S.expected_rows(ROOT)}
    suites = {s for s, _ in exp}
    assert "gate" not in suites and {"baseline", "sentinel"} <= suites
    assert ("sentinel", "sentinel-product-wf-01-required") in exp


def test_report_problems_keeps_fail_and_problem_lines(tmp_path):
    f = tmp_path / "r.txt"
    f.write_text("watch     PASS  ran 48/48\nbaseline  FAIL  ran 0/44: nothing  (0 s)\n  x: NOT RUN\n"
                 "  known issue k: BYPASSED (why)\nT2 FAIL: 0 BYPASSED; logs in /tmp\n")
    assert S.report_problems(f) == ["baseline FAIL ran 0/44: nothing (0 s)", "x: NOT RUN"]


def test_keep_report_never_waits_on_a_fifo(tmp_path):
    import threading
    out = tmp_path / "out"
    out.mkdir()
    os.mkfifo(out / "report.txt")
    t = threading.Thread(target=S.keep_report, args=(out / "report.txt", tmp_path / "r" / "base-report.txt"), daemon=True)
    t.start()
    t.join(timeout=5)
    assert not t.is_alive() and not (tmp_path / "r" / "base-report.txt").exists()


def test_the_baseline_plant_writes_nothing_into_the_tree():
    """It ran 0 of 44 in the read-only sandbox tree: its temporary config now lives outside the tree."""
    src = (HARNESS / "validate/plants/baseline.py").read_text()
    body = src[src.index("def run(tree"):src.index("def verify(")]
    assert 'tree / ".harness"' not in body and "write_text" in body and 't / "repo"' in body


# ------------------------------------------------------------------ round 13 I4: wheels only, and a head venv that fails


def _fake_pip(monkeypatch, pip_rc=0, checker_rc=0):
    seen = []

    class P:
        def __init__(self, rc):
            self.returncode, self.stdout, self.stderr = rc, "", "ERROR: no matching distribution"

    def run(cmd, **kw):
        seen.append([str(c) for c in cmd])
        if cmd[0] == "bash":
            return P(checker_rc)
        return P(pip_rc if "pip" in cmd else 0)
    monkeypatch.setattr(S.subprocess, "run", run)
    return seen


@pytest.mark.parametrize("check", [False, True])
def test_both_venvs_install_hashed_wheels_only(tmp_path, monkeypatch, check):
    (tmp_path / "harness").mkdir()
    (tmp_path / "harness/requirements.txt").write_text("x==1 --hash=sha256:00\n")
    seen = _fake_pip(monkeypatch)
    assert S.make_venv(tmp_path / "v", tmp_path, tmp_path / "req-check.sh", check=check) == ""
    pip = next(c for c in seen if "pip" in c)
    assert "--require-hashes" in pip and pip[pip.index("--only-binary") + 1] == ":all:" and "--no-deps" in pip


def test_a_refusal_and_a_failed_install_are_told_apart(tmp_path, monkeypatch):
    (tmp_path / "harness").mkdir()
    (tmp_path / "harness/requirements.txt").write_text("x==1\n")
    _fake_pip(monkeypatch, checker_rc=1)
    assert S.make_venv(tmp_path / "v", tmp_path, tmp_path / "c.sh", check=True).startswith("req-check: ")
    _fake_pip(monkeypatch, pip_rc=1)
    assert S.make_venv(tmp_path / "v", tmp_path, tmp_path / "c.sh", check=True).startswith("pip: ")


def test_a_head_venv_that_failed_is_error_and_nothing_runs(tmp_path, monkeypatch):
    import argparse
    rows, _, _ = S.judge(state(head_venv_failed="pip: ERROR: no matching distribution"))
    r = next(x for x in rows if x.id == "INT-SENTINEL/head-venv")
    assert r.status == ERROR and S.result.outcome(rows) == "fail"
    S._save(tmp_path, stage="prepared", errors=[], head_venv_failed="pip: x")
    monkeypatch.setattr(S.sandbox, "probe", lambda: (_ for _ in ()).throw(AssertionError("ran")))
    assert S.cmd_runs(argparse.Namespace(work=str(tmp_path), code=str(ROOT), images="", timeout=1)) == 0
