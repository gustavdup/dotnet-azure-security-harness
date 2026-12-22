"""The verdict job's artifact layout (3.3.0): one folder per job for results and findings, whatever
the number of artifacts. A `pattern:` download puts a single matching artifact flat into the path,
so the workflow downloads each job's artifact by name; the verdict refuses a flat results layout
when it has the job seals, and never attributes a findings file by a name a job chose."""
import json
from datetime import datetime, timezone
from pathlib import Path

import yaml

from harnesslib import aggregate as A
from harnesslib import policy as P
from harnesslib import result as R

NOW = datetime(2026, 12, 14, 10, 0, tzinfo=timezone.utc)
ROOT = Path(__file__).resolve().parents[2]
SECRETS = ["PR-04", "PR-04-KEYS"]


def _root(config_dir):
    root = config_dir.parent.parent
    rollout = yaml.safe_load((config_dir / "rollout.yml").read_text()) or {}
    for b in (rollout.get("baselines") or {}).values():
        (root / b["file"]).parent.mkdir(parents=True, exist_ok=True)
        (root / b["file"]).write_text("{}")
    return root


def _secrets_job(folder: Path, fail=False):
    for cid in SECRETS:
        if fail and cid == "PR-04":
            R.finish(folder, cid, "FAIL", "new_findings", 0, 1, new_findings=1)
        else:
            R.finish(folder, cid, "PASS", "ok", 1, 1)


def _agg(res, config_dir, digests, findings=None, draft=True):
    return A.aggregate(res, config_dir, "pr-gate", "pull_request", {}, now=NOW, repo_root=_root(config_dir),
                       digests=digests, findings_dir=findings, draft=draft)


def _row(v, cid):
    return next((r for r in v.rows if r.check_id == cid), None)


def test_single_job_per_job_layout_is_read_without_a_layout_error(tmp_path, config_dir):
    """A draft whose only artifact is the secrets job's: downloaded by name into its folder, it is
    read and sealed like any other; no HX-RESULTS row for the layout."""
    res = tmp_path / "res"
    _secrets_job(res / "harness-results-secrets")
    v = _agg(res, config_dir, {"secrets": R.results_digest(res / "harness-results-secrets")})
    assert not any("one folder per job" in e for e in v.errors), v.errors
    assert _row(v, "PR-04").outcome == "PASS" and _row(v, "PR-04-KEYS").outcome == "PASS"


def test_flat_results_with_seals_are_refused_never_read(tmp_path, config_dir):
    """The 3.2.1 pattern download of a single artifact: files flat in results/. With the job seals
    passed, nothing is read (ownership and seals cannot be checked) and HX-RESULTS blocks."""
    res = tmp_path / "res"
    _secrets_job(res)                                    # flat: res/PR-04.result
    v = _agg(res, config_dir, {"secrets": R.results_digest(res)})
    assert v.overall == "FAIL" and v.exit_code == A.EXIT_FAIL
    assert _row(v, "HX-RESULTS").outcome == "BLOCK"
    assert any("not in one folder per job" in e for e in v.errors)
    assert _row(v, "PR-04").outcome == "BLOCK" and _row(v, "PR-04").reason == "missing_result"


def test_forged_flat_layout_cannot_pass_other_jobs_checks(tmp_path, config_dir):
    """A flat folder holding PASS results for every pull request check, with seals passed: refused."""
    owners = P.load_registry(config_dir / "checks.yml").owners("pr-gate")
    res = tmp_path / "res"
    for cid in owners:
        R.finish(res, cid, "PASS", "ok", 1, 1)
    v = _agg(res, config_dir, {j: R.results_digest(res) for j in set(owners.values())}, draft=False)
    assert v.overall == "FAIL" and _row(v, "HX-RESULTS").outcome == "BLOCK"
    assert all(r.outcome != "PASS" for r in v.rows if r.check_id in owners)


def test_flat_results_without_seals_still_read_for_local_runs(tmp_path, config_dir):
    """Job-status and local runs pass no seals and use a flat folder: unchanged."""
    res = tmp_path / "res"
    _secrets_job(res)
    v = _agg(res, config_dir, None)
    assert _row(v, "PR-04").outcome == "PASS" and not v.errors


def test_findings_in_the_job_folder_reach_the_row(tmp_path, config_dir):
    res, fnd = tmp_path / "res", tmp_path / "findings"
    _secrets_job(res / "harness-results-secrets", fail=True)
    (fnd / "harness-findings-secrets").mkdir(parents=True)
    (fnd / "harness-findings-secrets" / "PR-04.json").write_text(json.dumps(
        [{"file": "src/App/Settings.cs", "line": 12, "message": "github-pat", "rule": "github-pat"}]))
    v = _agg(res, config_dir, {"secrets": R.results_digest(res / "harness-results-secrets")}, fnd)
    row = _row(v, "PR-04")
    assert row.outcome == "BLOCK" and row.findings and row.findings[0]["file"] == "src/App/Settings.cs"
    assert not v.errors


def test_flat_findings_are_an_error_not_guessed(tmp_path, config_dir):
    """findings/PR-04.json (the flat single-artifact layout): not attributed to any job by its name."""
    res, fnd = tmp_path / "res", tmp_path / "findings"
    _secrets_job(res / "harness-results-secrets", fail=True)
    fnd.mkdir()
    (fnd / "PR-04.json").write_text(json.dumps([{"file": "x.cs", "line": 1, "message": "m"}]))
    v = _agg(res, config_dir, {"secrets": R.results_digest(res / "harness-results-secrets")}, fnd)
    assert _row(v, "PR-04").findings == []
    assert any("cannot be attributed" in e and "PR-04.json" in e for e in v.errors)
    assert _row(v, "HX-RESULTS").outcome == "BLOCK"


def test_findings_of_another_job_folder_go_only_to_that_job(tmp_path, config_dir):
    """A job can only fill its own folder: the security tests job's artifact holding PR-04.json is
    never shown on the secrets row."""
    res, fnd = tmp_path / "res", tmp_path / "findings"
    _secrets_job(res / "harness-results-secrets", fail=True)
    (fnd / "harness-findings-security-tests").mkdir(parents=True)
    (fnd / "harness-findings-security-tests" / "PR-04.json").write_text(json.dumps([{"file": "forged.cs", "line": 1, "message": "m"}]))
    v = _agg(res, config_dir, {"secrets": R.results_digest(res / "harness-results-secrets")}, fnd)
    assert _row(v, "PR-04").findings == []


def test_pr_gate_downloads_each_job_artifact_by_name_into_its_folder():
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "pr-gate.yml").read_text())
    verdict = wf["jobs"]["verdict"]
    jobs = verdict["needs"]
    steps = [s for s in verdict["steps"] if "download-artifact" in str(s.get("uses", ""))]
    assert not any("pattern" in (s.get("with") or {}) for s in steps), "a pattern download flattens a single artifact"
    got = {(s["with"]["name"], s["with"]["path"]) for s in steps}
    for kind in ("results", "findings"):
        for j in (j for j in jobs if j != "mode"):     # 3.4.0: the gate mode job reports no checks
            assert (f"harness-{kind}-{j}", f"harness-out/{kind}/harness-{kind}-{j}") in got, (kind, j)
    for s in steps:
        job = s["with"]["name"].split("-", 2)[2]
        assert s["if"] == f"always() && needs.{job}.result != 'skipped'" and s["continue-on-error"] is True
    # Every job that reports checks is downloaded (checks.yml `job`).
    reg = P.load_registry(ROOT / "harness" / "config" / "checks.yml")
    planned = set(reg.planned())   # 4.0.0: their jobs land with the wiring (group W2)
    owners = {k: v for k, v in reg.owners("pr-gate").items() if k not in planned}
    assert set(owners.values()) <= set(jobs)
