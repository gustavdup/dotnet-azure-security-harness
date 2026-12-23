"""3.2.1 draft mode: a draft pull request runs the quick checks only and never passes the verdict."""
from datetime import datetime, timezone
from pathlib import Path

import yaml

from harnesslib import aggregate as A
from harnesslib import policy as P
from harnesslib import prcomment as PC
from harnesslib import result as R

from test_aggregate import PR_IDS, run

ROOT = Path(__file__).resolve().parents[2]
WF = ROOT / ".github" / "workflows"
# 3.4.0: the mode job decides light (a draft, or a base branch outside HARNESS_GATE_BRANCHES) or full.
NOT_DRAFT = "needs.mode.outputs.light == 'false'"


def _quick_only(tmp_path, config_dir, status="PASS"):
    owners = P.load_registry(config_dir / "checks.yml").owners("pr-gate")
    for cid in PR_IDS:
        if owners[cid] in A.DRAFT_JOBS:
            R.finish(tmp_path / "res", cid, status if cid == "PR-04" else "PASS", "ok" if status == "PASS" else "new_findings", 1, 1)
    return owners


def test_a_draft_with_clean_quick_checks_is_never_a_pass(tmp_path, config_dir):
    owners = _quick_only(tmp_path, config_dir)
    v = A.aggregate(tmp_path / "res", config_dir, "pr-gate", "pull_request", {}, now=datetime(2026, 12, 14, tzinfo=timezone.utc),
                    repo_root=__import__("test_aggregate")._baselines(config_dir), draft=True)
    assert (v.overall, v.exit_code) == ("DRAFT", A.EXIT_DRAFT) and v.exit_code != 0
    skipped = {r.check_id for r in v.rows if r.outcome == "NOT_RUN"}
    assert skipped == {c for c in PR_IDS if owners[c] not in A.DRAFT_JOBS} and "PR-01" in skipped and "PR-06-SEC" in skipped
    assert all(r.reason == "draft" for r in v.rows if r.outcome == "NOT_RUN")
    assert {r.check_id for r in v.rows if r.outcome == "PASS"} == {c for c in PR_IDS if owners[c] in A.DRAFT_JOBS} | {"HX-POLICY"}


def test_a_quick_check_failure_still_blocks_a_draft(tmp_path, config_dir):
    _quick_only(tmp_path, config_dir, status="FAIL")
    v = A.aggregate(tmp_path / "res", config_dir, "pr-gate", "pull_request", {}, repo_root=__import__("test_aggregate")._baselines(config_dir),
                    draft=True)
    assert (v.overall, v.exit_code) == ("FAIL", 1)
    assert next(r for r in v.rows if r.check_id == "PR-04").outcome == "BLOCK"


def test_without_the_draft_flag_missing_heavy_checks_block(tmp_path, config_dir):
    _quick_only(tmp_path, config_dir)
    v = run(tmp_path, config_dir)
    assert v.exit_code == 1 and not any(r.outcome == "NOT_RUN" for r in v.rows)
    assert next(r for r in v.rows if r.check_id == "PR-01").reason == "missing_result"


def test_a_draft_quick_check_job_that_did_not_finish_blocks(tmp_path, config_dir):
    # A quick-check job skipped or cancelled in a draft is missing, not "not run: draft".
    _quick_only(tmp_path, config_dir)
    (tmp_path / "res" / "PR-04.result").unlink()
    v = A.aggregate(tmp_path / "res", config_dir, "pr-gate", "pull_request", {}, repo_root=__import__("test_aggregate")._baselines(config_dir),
                    draft=True)
    assert v.exit_code == 1 and next(r for r in v.rows if r.check_id == "PR-04").reason == "missing_result"


def test_the_draft_flag_comes_from_the_event_payload_only():
    wf = yaml.safe_load((WF / "pr-gate.yml").read_text())
    on = wf.get("on") or wf[True]
    assert on["workflow_call"]["inputs"]["draft-quick-checks"]["default"] is False
    jobs = wf["jobs"]
    for name in ("build-test", "security-tests", "iac", "selftest", "selftest-added", "dependency-review"):
        want = ["mode", "selftest-added"] if name == "selftest" else ["mode"]     # SEC5-4
        assert NOT_DRAFT in str(jobs[name]["if"]) and jobs[name]["needs"] == want, name
    for name in ("secrets", "semgrep", "policy", "verdict", "comment"):
        assert "draft" not in str(jobs[name].get("if", "")) and "mode" not in str(jobs[name].get("if", "")), name
    for name in ("secrets", "semgrep", "policy"):
        assert "needs" not in jobs[name], name      # the quick checks never wait for the mode job
    assert set(A.DRAFT_JOBS) == {"secrets", "semgrep", "policy"}
    agg = next(s for s in jobs["verdict"]["steps"] if s.get("name") == "Aggregate")
    assert agg["env"]["DRAFT"] == "${{ needs.mode.result == 'success' && needs.mode.outputs.light == 'true' }}"
    assert '[ "$DRAFT" = "true" ] && draft=(--draft)' in agg["run"] and '"${draft[@]}"' in agg["run"]
    final = next(s for s in jobs["verdict"]["steps"] if s.get("id") == "final")
    assert 'if [ "${VERDICT_EXIT:-3}" = "0" ]; then echo "result=pass"' in final["run"]


def test_callers_run_the_full_gate_when_marked_ready():
    for f in (ROOT / "harness/templates/caller/pr-gate.yml", ROOT / "harness/templates/caller/codeql.yml", WF / "gate.yml"):
        doc = yaml.safe_load(f.read_text())
        on = doc.get("on") or doc[True]
        assert on["pull_request"]["types"] == ["opened", "synchronize", "reopened", "ready_for_review"], f
    caller = yaml.safe_load((ROOT / "harness/templates/caller/pr-gate.yml").read_text())
    assert caller["jobs"]["harness"]["with"]["draft-quick-checks"] is True
    gate = yaml.safe_load((WF / "gate.yml").read_text())
    assert gate["jobs"]["harness"]["with"]["draft-quick-checks"] is True
    codeql = yaml.safe_load((ROOT / "harness/templates/caller/codeql.yml").read_text())
    assert codeql["jobs"]["harness"]["if"] == "github.event_name != 'pull_request' || !github.event.pull_request.draft"


def _verdict(overall, rows):
    return {"overall": overall, "rows": rows, "commit": "a" * 40}


def test_comment_and_check_output_say_draft(tmp_path):
    rows = [{"check_id": "PR-04", "outcome": "PASS", "name": "Secrets"},
            {"check_id": "PR-01", "outcome": "NOT_RUN", "reason": "draft", "name": "NuGet Audit"}]
    body = PC.render(_verdict("DRAFT", rows), PC.Hints(), PC.Context())
    assert "### Security harness: Draft: quick checks passed" in body and "run when you mark this pull request ready for review" in body
    assert "Not run in a draft: PR-01 NuGet Audit" in body
    vp = tmp_path / "v.json"
    vp.write_text(__import__("json").dumps(_verdict("DRAFT", rows)))
    md, notes = PC.check_output(vp, tmp_path / "none.yml", env={}, api=lambda *a: (0, None))
    assert any(n.startswith("::notice ") and "Draft" in n for n in notes)


def test_a_light_run_on_a_ready_pull_request_never_says_mark_it_ready(tmp_path):
    """3.4.0 round 2 S2: a pull request into a base outside HARNESS_GATE_BRANCHES runs the light check.
    Its comment, check notice and report say "light" and name the variable, never "mark ready"."""
    rows = [{"check_id": "PR-04", "outcome": "PASS", "name": "Secrets"},
            {"check_id": "PR-01", "outcome": "NOT_RUN", "reason": A.LIGHT_REASON, "name": "NuGet Audit"}]
    body = PC.render(_verdict("DRAFT", rows), PC.Hints(), PC.Context())
    assert "### Security harness: Light check (base branch not in HARNESS_GATE_BRANCHES): quick checks passed" in body
    assert "HARNESS_GATE_BRANCHES" in body and "Not run: light: PR-01 NuGet Audit" in body
    assert "ready for review" not in body and "gh pr ready" not in body and "Not run in a draft" not in body
    assert "Not run: light" in PC._result_text(rows[1])
    vp = tmp_path / "v.json"
    vp.write_text(__import__("json").dumps(_verdict("DRAFT", rows)))
    md, notes = PC.check_output(vp, tmp_path / "none.yml", env={}, api=lambda *a: (0, None))
    notice = [n for n in notes if n.startswith("::notice ")]
    assert notice and all("ready for review" not in n and "HARNESS_GATE_BRANCHES" in n for n in notice)
    from harnesslib import report as REP
    def row(cid, outcome, reason):
        return A.Row(cid, cid, "secrets", "", outcome, outcome, reason, "gate")
    rep = REP.markdown(A.Verdict("pr-gate", "pull_request", "2026-12-22", A.EXIT_DRAFT, "DRAFT",
                                 rows=[row("PR-04", "PASS", "ok"), row("PR-01", "NOT_RUN", A.LIGHT_REASON)]))
    assert "Light check: quick checks passed" in rep and "not run: light" in rep and "ready for review" not in rep


def test_nudge_after_three_runs_in_an_hour_and_never_on_a_draft():
    v = _verdict("FAIL", [{"check_id": "PR-04", "outcome": "BLOCK", "name": "Secrets", "reason": "new_findings"}])
    ctx = PC.Context(recent_runs=3)
    assert "convert it to a draft" in PC.render(v, PC.Hints(), ctx)
    assert "convert it to a draft" not in PC.render(v, PC.Hints(), PC.Context(recent_runs=2))
    assert "convert it to a draft" not in PC.render(_verdict("DRAFT", []), PC.Hints(), ctx)
    calls, events = [], []

    def api(method, path, body=None):
        calls.append(path)
        if path == "/repos/o/r/issues/5/events?per_page=100":
            return 200, events
        if path == "/repos/o/r/actions/runs/9":
            return 200, {"workflow_id": 77}
        if path.startswith("/repos/o/r/actions/workflows/77/runs?"):
            return 200, {"total_count": 4}
        return 404, None
    now = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)
    assert PC.recent_runs(api, "o/r", "9", "feat/x y", now, pr=5) == 4
    q = next(c for c in calls if "/workflows/77/runs?" in c)
    assert "branch=feat%2Fx%20y" in q and "created=%3E%3D2026-12-15T11:00:00Z" in q
    # Draft runs before the pull request was marked ready do not count.
    calls.clear()
    events.append({"event": "ready_for_review", "created_at": "2026-12-15T11:40:00Z"})
    PC.recent_runs(api, "o/r", "9", "b", now, pr=5)
    assert "created=%3E%3D2026-12-15T11:40:00Z" in next(c for c in calls if "/workflows/77/runs?" in c)
    # The ready_for_review run itself never nudges; unreadable events: no nudge.
    assert PC.recent_runs(api, "o/r", "9", "b", now, pr=5, action="ready_for_review") is None
    assert PC.recent_runs(lambda *a: (500, None), "o/r", "9", "b", pr=5) is None
    assert PC.recent_runs(api, "o/r", "9", "", pr=5) is None


def test_a_draft_comment_shows_quick_check_fixes_and_what_did_not_run():
    """Coding agents read the comment: on a draft it is updated in place with the draft headline,
    the blocking quick checks with their fix text, and the heavy checks as not run."""
    hints = PC.Hints.load(ROOT / "harness/config/fix-hints.yml")
    rows = [{"check_id": "PR-04", "outcome": "BLOCK", "reason": "secrets_found", "name": "Gitleaks",
             "findings": [{"file": "src/Token.cs", "line": 2, "rule": "github-pat", "message": "secret (github-pat)"}]},
            {"check_id": "PR-06", "outcome": "NOT_RUN", "reason": "draft", "name": "Unit tests"}]
    body = PC.render({"overall": "FAIL", "rows": rows, "commit": "a" * 40}, hints, PC.Context())
    assert body.startswith(PC.MARKER)                       # the same sticky comment, edited in place
    assert "run when you mark this pull request ready for review" in body
    assert "| PR-04" in body or "PR-04" in body.split("**Blocking**")[1]
    blocking = body.split("**Blocking**")[1]
    assert "src/Token.cs:2" in blocking and hints.find("PR-04", "secrets_found", rule="github-pat").fix[:20] in blocking
    assert "Not run in a draft: PR-06 Unit tests" in body
