"""The Full security scan (.github/workflows/full-scan.yml, harnesslib/fullscan.py,
harness/README.md#full-security-scan): history grouping, the report, and that the workflow keeps
calling the gate's commands the way the harnesslib CLI accepts them.

Secret values in these tests are built at run time, so this file holds none (PR-04 scans it)."""
from __future__ import annotations

import contextlib
import csv
import io
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from harnesslib import fullscan as F
from harnesslib import guards as G
from harnesslib import result

ROOT = Path(__file__).resolve().parents[2]
WF = ROOT / ".github" / "workflows" / "full-scan.yml"
SELF = ROOT / ".github" / "workflows" / "full-scan-harness.yml"
CALLER = ROOT / "harness" / "templates" / "caller" / "full-scan.yml"
V1 = "abcDEF" + "1234567890" + "xyzSECRET"
V2 = "QWErty" + "0987654321" + "zxcSECRET"


def _leak(secret, rule, file, line, commit, date, desc="a secret"):
    return {"RuleID": rule, "Description": desc, "File": file, "StartLine": line, "Commit": commit, "Date": date,
            "Secret": secret, "Match": f'"k": "{secret}"', "Fingerprint": f"{commit}:{file}:{rule}:{line}",
            "Author": "someone", "Email": "someone@example.invalid"}


C1, C2, C3 = "a" * 40, "b" * 40, "c" * 40
HISTORY = [
    _leak(V1, "abp-jwt-security-key", "appsettings.json", 2, C1, "2025-03-01T10:00:00Z", "ABP-01: signing key"),
    _leak(V1, "abp-jwt-security-key", "old.json", 2, C3, "2025-05-01T10:00:00Z", "ABP-01: signing key"),
    _leak(V2, "abp-json-password-value", "appsettings.Production.json", 3, C2, "2025-04-01T10:00:00Z", "ABP-06: password"),
]
HEAD = [{"RuleID": "abp-json-password-value", "Description": "ABP-06: password", "File": "/repo/appsettings.Production.json",
         "StartLine": 3, "Secret": V2, "Match": V2, "Fingerprint": "appsettings.Production.json:abp-json-password-value:3"}]
REFS = {C1: (["main", "release/1"], ["v1.0"]), C2: (["main"], []), C3: (["feature/x"], [])}


def _groups(baseline=None):
    return F.group_findings(HISTORY, HEAD, baseline=baseline, ref_lookup=lambda c: REFS.get(c, ([], [])))


# --------------------------------------------------------------------------- secrets in history


def test_history_is_grouped_by_secret_with_first_commit_refs_and_current_code():
    data = _groups()
    assert data["history_findings"] == 3 and len(data["groups"]) == 2
    now, old = data["groups"]                      # still in the current code first
    assert now["in_head"] and now["action"] == F.ROTATE_NOW and now["severity"] == "critical"
    assert now["file"] == "appsettings.Production.json" and now["head_locations"] == ["appsettings.Production.json:3"]
    assert not old["in_head"] and old["action"] == F.ROTATE_IF_VALID and old["severity"] == "high"
    assert old["first_commit"] == C1[:7] and old["first_date"] == "2025-03-01" and old["commits"] == 2
    assert old["files"] == ["appsettings.json", "old.json"]
    assert old["branches"] == ["feature/x", "main", "release/1"] and old["tags"] == ["v1.0"]
    assert old["id"] == f"{C1}:appsettings.json:abp-jwt-security-key:2"


def test_no_secret_value_hash_or_author_leaves_the_grouping():
    text = json.dumps(_groups())
    for v in (V1, V2, "someone"):
        assert v not in text
    import hashlib
    for v in (V1, V2):
        assert hashlib.sha256(v.encode()).hexdigest()[:12] not in text


def test_the_history_baseline_hides_reviewed_old_secrets_but_never_one_still_in_the_code():
    base = F.history_baseline(_groups())
    data = _groups(set(base["fingerprints"]))
    assert data["hidden_by_baseline"] == 1
    assert len(data["groups"]) == 1 and data["groups"][0]["in_head"] and data["groups"][0]["baselined"]
    # One occurrence's fingerprint is enough (the same secret found again in another commit stays hidden).
    data = _groups({f"{C3}:old.json:abp-jwt-security-key:2"})
    assert data["hidden_by_baseline"] == 1


def test_a_secret_only_in_the_current_tree_is_reported(tmp_path):
    data = F.group_findings([], HEAD, ref_lookup=lambda c: ([], []))
    (g,) = data["groups"]
    assert g["in_head"] and g["first_commit"] == "" and g["id"].startswith("HEAD:appsettings.Production.json:")


def test_secrets_command_reads_reports_and_writes_no_value(tmp_path):
    (tmp_path / "h.json").write_text(json.dumps(HISTORY))
    (tmp_path / "d.json").write_text(json.dumps(HEAD))
    subprocess.run(["git", "init", "-q", str(tmp_path / "r")], check=True)
    out = tmp_path / "secrets.json"
    # 4.0.0-beta.5 FR10-1: the scan-prep manifest is required (no manifest: not scanned, exit 3).
    assert F.main(["secrets", "--history", str(tmp_path / "h.json"), "--head", str(tmp_path / "d.json"),
                   "--repo", str(tmp_path / "r"), "--out", str(out)]) == 3
    prep = tmp_path / "prep.json"
    prep.write_text(json.dumps({"version": 1, "attributes_neutralised": True, "encoded": {}, "blocking_unreadable": []}))
    assert F.main(["secrets", "--prep", str(prep), "--history", str(tmp_path / "h.json"), "--head", str(tmp_path / "d.json"),
                   "--repo", str(tmp_path / "r"), "--out", str(out)]) == 0
    data = json.loads(out.read_text())
    assert len(data["groups"]) == 2 and V1 not in out.read_text() and V2 not in out.read_text()
    (tmp_path / "bad.json").write_text("{not json")
    assert F.main(["secrets", "--prep", str(prep), "--history", str(tmp_path / "bad.json"), "--out", str(out)]) == 3
    assert "error" in json.loads(out.read_text())


def test_history_baseline_command_merges(tmp_path):
    s = tmp_path / "secrets.json"
    s.write_text(json.dumps(_groups()))
    out = tmp_path / ".harness" / "baselines" / "history-secrets.baseline.json"
    out.parent.mkdir(parents=True)
    out.write_text(json.dumps({"fingerprints": ["x:y:z:1"]}))
    assert F.main(["history-baseline", "--secrets", str(s), "--out", str(out), "--merge"]) == 0
    fps = json.loads(out.read_text())["fingerprints"]
    assert "x:y:z:1" in fps and f"{C1}:appsettings.json:abp-jwt-security-key:2" in fps


# --------------------------------------------------------------------------- the report


def _scan_dirs(tmp_path: Path, infra: str = ""):
    res, fnd, raw = tmp_path / "results", tmp_path / "findings", tmp_path / "raw"
    for c in F.EXPECTED:
        if c not in F.CENTRAL_ONLY:          # a product repo's scan: the harness repo's own checks do not run
            result.start(res, c)
    result.finish(res, "PR-02", "FAIL", "new_findings", 0, 1, new_findings=2, backlog_findings=1)
    result.write_findings(fnd, "PR-02", [
        {"file": "src/A.cs", "line": 10, "rule": "csharp-weak-hash", "message": "csharp-weak-hash"},
        {"file": "src/B.cs", "line": 11, "rule": "csharp-weak-hash", "message": "csharp-weak-hash"},
        {"file": "src/C.cs", "line": 12, "rule": "info-rule", "message": "(backlog) info-rule"}])
    result.finish(res, "PR-02-HX", "FAIL", "new_findings", 0, 1, new_findings=1)
    result.write_findings(fnd, "PR-02-HX", [{"file": "src/Repo.cs", "line": 28, "rule": "harness-efcore-raw-sql-concatenation",
                                             "message": "harness-efcore-raw-sql-concatenation"}])
    result.finish(res, "PR-01", "FAIL", "vulnerable_packages", 0, 1, new_findings=1)
    result.write_findings(fnd, "PR-01", [{"file": "src/A/A.csproj", "line": None, "rule": "NU1903", "package": "System.Data.SqlClient",
                                          "version": "4.8.5", "severity": "High", "advisory": "https://github.com/advisories/GHSA-x",
                                          "message": "NU1903 System.Data.SqlClient 4.8.5"}])
    result.finish(res, "PR-06-SEC", "FAIL", "no_security_tests_found", 0, 1, new_findings=1, detail="no security test project")
    for c in ("PR-01-MED", "PR-01-CA", "PR-04-KEYS", "PR-05", "WF-01", "HX-SUPPRESS", "PR-09", "PR-07-BASICAUTH", "PR-07-DOCKER"):
        result.finish(res, c, "PASS", "ok", 1, 1)
    if infra:
        result.finish(res, "PR-07", "ERROR", infra, 0, 1, detail="checkov canary failed")
    else:
        result.not_configured(res, "PR-07", "infra_dir: none")
    raw.mkdir()
    (raw / "semgrep.json").write_text(json.dumps({"results": [
        {"check_id": "p.csharp.csharp-weak-hash", "extra": {"severity": "ERROR"}},
        {"check_id": "x.info-rule", "extra": {"severity": "INFO"}}]}))
    return res, fnd, raw


def _report(tmp_path, secrets, infra=""):
    res, fnd, raw = _scan_dirs(tmp_path, infra)
    hints = F.Hints(ROOT / "harness" / "config" / "fix-hints.yml")
    names = F._check_names(ROOT / "harness" / "config")
    modes = F._gate_modes(ROOT / "harness" / "templates" / "settings", ROOT / "harness" / "config")
    rows, statuses = F.collect_findings(res, fnd, raw, hints, names, modes)
    meta = {"repo": "example-owner/app", "ref": "main", "sha": "0123456789abcdef", "date": "2026-12-15 10:00 UTC"}
    return (rows, statuses) + F.render(secrets, rows, statuses, meta, names, modes)


def test_summary_starts_with_one_headline_then_what_to_do_first(tmp_path):
    rows, statuses, summary, report = _report(tmp_path, _groups())
    lines = summary.splitlines()
    assert lines[0].startswith("## Full security scan: example-owner/app at `main`")
    assert lines[2] == ("**2 secrets in history: 1 still in current code (urgent); "
                        "6 code findings: 5 high, 1 low.**")
    first = summary.split("### Do this first", 1)[1].split("###", 1)[0]
    items = [ln for ln in first.splitlines() if re.match(r"^\d+\. ", ln)]
    assert "Rotate the abp-json-password-value secret" in items[0] and "still in the current code" in items[0]
    assert any("harness-efcore-raw-sql-concatenation" in i and "FromSqlInterpolated" in i for i in items)
    assert any("rollout.yml" in i for i in items)
    assert summary.index("### Secrets in history") < summary.index("### Code findings by severity") < summary.index("### By area")
    assert "<details>" in summary and "#### High (5)" in summary


def test_severity_comes_from_the_scanner_where_it_has_one(tmp_path):
    rows, *_ = _report(tmp_path, _groups())
    sev = {(r["check"], r["rule"]): r["severity"] for r in rows}
    assert sev[("PR-02", "csharp-weak-hash")] == "high"        # Semgrep ERROR
    assert sev[("PR-02", "info-rule")] == "low"                # Semgrep INFO
    assert sev[("PR-02-HX", "harness-efcore-raw-sql-concatenation")] == "high"
    assert sev[("PR-01", "NU1903")] == "high"
    assert [r["in_baseline"] for r in rows if r["rule"] == "info-rule"] == [True]
    assert any(r["check"] == "PR-06-SEC" and "no security test project" in r["message"] for r in rows)


def test_secret_values_never_reach_the_summary_report_csv_or_baseline(tmp_path):
    secrets = _groups()
    rows, statuses, summary, report = _report(tmp_path, secrets)
    out = F.findings_csv(secrets, rows) + json.dumps(F.history_baseline(secrets))
    for text in (summary, report, out):
        assert V1 not in text and V2 not in text


def test_csv_has_one_row_per_secret_and_finding(tmp_path):
    secrets = _groups()
    rows, *_ = _report(tmp_path, secrets)
    data = list(csv.DictReader(io.StringIO(F.findings_csv(secrets, rows))))
    assert len(data) == 2 + len(rows)
    hist = [d for d in data if d["kind"] == "secret-history"]
    assert {d["in_current_code"] for d in hist} == {"True", "False"}
    assert all(d["what_to_do"] for d in data)


def test_a_scan_that_could_not_run_is_named_and_fails_the_report_job(tmp_path, monkeypatch):
    rows, statuses, summary, report = _report(tmp_path, _groups(), infra="checkov_canary_failed")
    assert statuses["PR-07"]["status"] == "ERROR"
    assert "1 scan could not run (PR-07)" in summary.splitlines()[2]
    assert "### Not checked" in summary and "**PR-07** could not run" in summary
    # The command: exit 1 on ERROR, 0 otherwise (findings never fail it).
    res, fnd, raw = tmp_path / "results", tmp_path / "findings", tmp_path / "raw"
    s = tmp_path / "secrets.json"
    s.write_text(json.dumps(_groups()))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "step.md"))
    args = ["report", "--results", str(res), "--findings", str(fnd), "--raw", str(raw), "--secrets", str(s), "--out", str(tmp_path / "out")]
    assert F.main(args) == 1
    result.not_configured(res, "PR-07", "infra_dir: none")
    assert F.main(args) == 0
    for f in ("report.md", "findings.csv", "history-secrets.baseline.json"):
        assert (tmp_path / "out" / f).is_file(), f
    assert (tmp_path / "step.md").read_text().startswith("## Full security scan")
    no_history = ["report", "--results", str(res), "--findings", str(fnd), "--raw", str(raw), "--out", str(tmp_path / "out2")]
    assert F.main(no_history) == 1       # no secrets.json: history not scanned


def test_missing_job_results_count_as_not_run(tmp_path):
    hints = F.Hints(ROOT / "harness" / "config" / "fix-hints.yml")
    rows, statuses = F.collect_findings(tmp_path / "none", tmp_path / "none", tmp_path / "none", hints, {}, {})
    assert rows == [] and all(s["status"] == "ERROR" for s in statuses.values())
    assert F.headline({"groups": []}, [], list(statuses)).startswith(f"No secrets in history; no code findings; {len(F.EXPECTED) - len(F.CENTRAL_ONLY)} scans could not run")


def test_long_reports_stay_under_the_summary_limit(tmp_path):
    secrets = _groups()
    rows = [{"area": "Code", "check": "PR-02", "check_name": "Semgrep", "severity": "medium", "file": f"src/F{i}.cs", "line": i,
             "rule": f"rule-{i % 40}", "package": "", "version": "", "message": "m" * 150, "in_baseline": False,
             "gate_mode": "block", "what_to_do": "fix it"} for i in range(20000)]
    statuses = {c: {"status": "PASS", "reason": "ok"} for c in F.EXPECTED}
    summary, report = F.render(secrets, rows, statuses, {}, {}, {})
    assert len(summary.encode()) <= F.SUMMARY_LIMIT and "20000 code findings" in summary
    assert report.count("| medium | PR-02 |") == 20000


def test_the_passthrough_keeps_every_finding(tmp_path):
    """`fullscan cmd` runs the gate's own command with the findings list uncapped (the gate keeps 200)."""
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    for i in range(result.MAX_FINDINGS + 30):
        (repo / f"k{i}.pfx").write_bytes(b"x")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    env = {**{k: v for k, v in os.environ.items() if not k.startswith("HARNESS_")},
           "PYTHONPATH": str(ROOT / "harness" / "lib"), "HARNESS_REPO_ROOT": str(repo),
           "HARNESS_RESULTS_DIR": str(tmp_path / "res"), "HARNESS_FINDINGS_DIR": str(tmp_path / "fnd")}
    p = subprocess.run([sys.executable, "-m", "harnesslib.fullscan", "cmd", "keyfiles"], env=env, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    assert len(json.loads((tmp_path / "fnd" / "PR-04-KEYS.json").read_text())) == result.MAX_FINDINGS + 30


# --------------------------------------------------------------------------- the workflow and the callers


def _doc(p: Path) -> dict:
    return yaml.safe_load(p.read_text())


def _on(doc):
    return doc.get("on", doc.get(True))


def test_full_scan_is_called_by_hand_only_and_never_scheduled():
    assert set(_on(_doc(WF))) == {"workflow_call"}
    for caller in (CALLER, SELF):
        assert set(_on(_doc(caller))) == {"workflow_dispatch"}, caller


def test_full_scan_jobs_are_read_only_hardened_and_pin_the_image_on_one_marked_line():
    text = WF.read_text()
    doc = _doc(WF)
    assert text.count("# harness-image\n") == 1 and doc["permissions"] == {}
    for name, job in doc["jobs"].items():
        assert job["permissions"] == {"contents": "read", "packages": "read"}, name
        assert "timeout-minutes" in job and job["runs-on"] == "ubuntu-24.04", name
    assert not re.search(r"\$\{\{\s*secrets\.", text) and "id-token" not in text
    o = G.workflow_hardening({".github/workflows/full-scan.yml": text, ".github/workflows/full-scan-harness.yml": SELF.read_text()})
    assert o.status == "PASS", o.detail
    # Unredacted Gitleaks reports stay in RUNNER_TEMP, are deleted, and are never uploaded or printed.
    hist = yaml.safe_dump(doc["jobs"]["history"])
    assert "$RUNNER_TEMP/full-scan-raw" in hist and "Delete the unredacted reports" in hist
    scan = [st["run"] for st in doc["jobs"]["history"]["steps"] if "gitleaks" in str(st.get("run", "")).lower()][0]
    code = [ln for ln in scan.splitlines() if not ln.strip().startswith("#")]
    assert code and not any("--verbose" in ln or re.search(r"\s-v\s(?!\")", ln) for ln in code)
    upload = [s for s in doc["jobs"]["history"]["steps"] if "upload-artifact" in str(s.get("uses", ""))][0]
    assert "full-scan-raw" not in upload["with"]["path"]
    assert '--log-opts="--all"' in text and "fetch-depth: 0" in text


def test_the_caller_template_inputs_match_and_pass_wf01_as_a_product_repo():
    call = _on(_doc(WF))["workflow_call"]
    job = _doc(CALLER)["jobs"]["harness"]
    assert job["uses"].startswith("OWNER/HARNESS/.github/workflows/full-scan.yml@CHANGE-ME-40-char-commit-sha")
    assert "# vX.Y.Z" in CALLER.read_text()
    assert set(job.get("with") or {}) <= set(call.get("inputs") or {})
    assert _doc(SELF)["jobs"]["harness"]["uses"] == "./.github/workflows/full-scan.yml"


def test_pin_image_would_pin_the_full_scan_workflow():
    assert re.search(r"^  HARNESS_IMAGE: .* # harness-image$", WF.read_text(), re.M)


def _harnesslib_calls(text: str):
    """(subcommand, [--flags]) for each `python -m harnesslib[.fullscan cmd] <subcommand> ...` in the workflow."""
    out = []
    for m in re.finditer(r"python -m harnesslib(?:\.fullscan cmd)? ([a-z][a-z-]+)((?:(?!python -m)[^\n|;&)])*)", text):
        out.append((m.group(1), re.findall(r"(--[a-z][a-z-]+)", m.group(2))))
    return out


def test_every_harnesslib_command_the_workflow_runs_still_exists_with_those_flags():
    """The scan reuses the gate's commands; this fails when one is renamed or loses a flag."""
    from harnesslib import __main__ as cli
    calls = _harnesslib_calls(WF.read_text())
    assert {c for c, _ in calls} >= {"start", "parse-semgrep", "parse-dotnet", "parse-trx", "parse-checkov", "keyfiles",
                                      "wf-guard", "suppression-audit", "currency", "bicep-guard", "test-projects", "path"}
    for cmd, flags in calls:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), pytest.raises(SystemExit) as exc:
            cli.main([cmd, "--help"])
        assert exc.value.code == 0, cmd
        for flag in flags:
            assert flag in buf.getvalue(), (cmd, flag)


def test_the_fullscan_commands_the_workflow_runs_exist():
    text = WF.read_text()
    for sub in re.findall(r"python -m harnesslib\.fullscan (?!cmd )([a-z-]+)", text):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), pytest.raises(SystemExit) as exc:
            F.main([sub, "--help"])
        assert exc.value.code == 0, sub
