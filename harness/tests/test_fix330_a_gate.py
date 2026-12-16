"""3.3.0 fix bucket A: gate execution safety (I1, I2, I3, M1, M4, M7)."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from harnesslib import guards as G
from harnesslib import policy as P

ROOT = Path(__file__).resolve().parents[2]
HARNESS = ROOT / "harness"
WORKFLOWS = ROOT / ".github" / "workflows"
PRGATE = WORKFLOWS / "pr-gate.yml"


def _wf(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------- I1: the draft Verdict step

def _draft_step() -> str:
    return next(s for s in _wf(PRGATE)["jobs"]["verdict"]["steps"] if s.get("id") == "final")["run"]


def _run_draft_step(tmp_path: Path, helper_prints: str, helper_exit: int = 0) -> tuple[int, dict, str]:
    """The Verdict step's own script, draft branch, with a draftstatus stub that prints `helper_prints`."""
    lib = tmp_path / "lib" / "harnesslib"
    lib.mkdir(parents=True)
    (lib / "__init__.py").write_text("")
    (lib / "draftstatus.py").write_text(f"import sys\nsys.stdout.write({helper_prints!r})\nsys.exit({helper_exit})\n")
    out = tmp_path / "out.txt"
    out.write_text("")
    env = {"PATH": os.environ["PATH"], "PYTHONPATH": str(tmp_path / "lib"), "DRAFT": "true", "GITHUB_OUTPUT": str(out),
           "GITHUB_WORKSPACE": str(tmp_path), "VERDICT_EXIT": "0", "PYTHONSAFEPATH": "1"}
    run = _draft_step().replace("python -m", f"{sys.executable} -m")
    rc = subprocess.run(["bash", "-e", "-c", run], env=env, cwd=tmp_path, capture_output=True).returncode
    text = out.read_text()
    return rc, dict(line.split("=", 1) for line in text.splitlines() if "=" in line), text


@pytest.mark.parametrize("printed", [
    "result=pass\n",
    "result=pass\nproblems=0\nmessage=ok\n",
    "message=fine\nresult=pass\n",
    "result=draft-fail\nresult=pass\n",
    "result= pass\n",
    "result=PASS\n",
    "",
    "garbage\n",
])
def test_draft_step_never_outputs_a_value_the_helper_chose(tmp_path, printed):
    rc, outputs, text = _run_draft_step(tmp_path, printed)
    lines = [l for l in text.splitlines() if l.startswith("result")]
    assert lines == ["result=draft-fail"], text
    assert rc != 0


def test_draft_step_passes_only_on_exact_draft_pass(tmp_path):
    rc, outputs, text = _run_draft_step(tmp_path, "result=draft-pass\nproblems=0\nmessage=Draft: quick checks passed.\n")
    assert rc == 0 and outputs == {"result": "draft-pass", "problems": "0", "message": "Draft: quick checks passed."}


def test_draft_step_message_and_problems_are_one_line_each(tmp_path):
    rc, outputs, text = _run_draft_step(tmp_path, "result=draft-fail\nproblems=2; result=pass\nmessage=a\nmessage=b\n")
    assert "problems" not in outputs            # not a plain number: dropped
    assert outputs["message"] == "a" and text.count("message=") == 1
    assert [l for l in text.splitlines() if l.startswith("result")] == ["result=draft-fail"]


# ---------------------------------------------------------------- M1: tier switches read one way

@pytest.mark.parametrize("value,on", [("true", True), ("TRUE", True), ("True", True), ("1", False), ("yes", False),
                                      ("on", False), ("", False), ("false", False), (" true", False)])
def test_tier_switch_is_read_as_the_workflow_reads_it(value, on):
    t = P.tiers_from_env({"HARNESS_CODE_SECURITY": value, "HARNESS_SECRET_PROTECTION": value})
    assert t["code_security"] is on and t["secret_protection"] is on


def test_workflows_test_tier_switches_only_against_true():
    for f in WORKFLOWS.glob("*.yml"):
        for m in re.finditer(r"vars\.HARNESS_(CODE_SECURITY|SECRET_PROTECTION)\s*(==|!=)\s*'([^']*)'", f.read_text()):
            assert m.group(3) == "true", f"{f.name}: {m.group(0)}"


# ---------------------------------------------------------------- I2: no job may write checks or statuses

_WF = """name: other
on: [pull_request]
permissions: {{}}
jobs:
  poster:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
{perms}    steps:
      - run: echo hi
"""


@pytest.mark.parametrize("perms", [
    "    permissions:\n      checks: write\n",
    "    permissions:\n      statuses: write\n",
    "    permissions:\n      contents: read\n      checks: WRITE\n",
    "    permissions: write-all\n",
])
def test_wf01_refuses_a_job_that_can_post_a_check(perms):
    out = G.workflow_hardening({".github/workflows/other.yml": _WF.format(perms=perms)})
    assert out.status == "FAIL"
    assert any(f.get("rule") == "wf-check-write" for f in out.findings), out.detail
    assert "wf-check-write" in G.WF_INTEGRITY_RULES     # WF-01 (locked), never WF-02 hygiene


def test_wf01_refuses_check_write_granted_to_a_reusable_call():
    text = ("name: x\non: [pull_request]\npermissions: {}\njobs:\n  call:\n    permissions:\n      checks: write\n"
            "    uses: ./.github/workflows/y.yml\n")
    out = G.workflow_hardening({".github/workflows/x.yml": text})
    assert any(f.get("rule") == "wf-check-write" for f in out.findings)


@pytest.mark.parametrize("perms", ["", "    permissions:\n      checks: read\n      contents: read\n",
                                   "    permissions: read-all\n", "    permissions:\n      pull-requests: write\n"])
def test_wf01_accepts_jobs_without_check_write(perms):
    out = G.workflow_hardening({".github/workflows/other.yml": _WF.format(perms=perms)})
    assert not any(f.get("rule") == "wf-check-write" for f in out.findings)


def test_wf01_check_write_has_a_fix_hint():
    hints = yaml.safe_load((HARNESS / "config" / "fix-hints.yml").read_text())
    assert "wf-check-write" in json.dumps(hints)


# ---------------------------------------------------------------- I3: no report or state from the checkout

def _setup_job(tmp_path: Path, plant: str | None):
    ws = tmp_path / "ws"
    ws.mkdir()
    if plant:
        (ws / plant).mkdir(parents=True)
        (ws / plant / "semgrep.json").write_text('{"results": []}')
    genv = tmp_path / "env"
    genv.write_text("")
    env = {"PATH": os.environ["PATH"], "HARNESS_HOME": str(HARNESS), "GITHUB_ENV": str(genv), "GITHUB_WORKSPACE": str(ws),
           "HARNESS_SETTINGS_DIR": "", "HOME": str(tmp_path)}
    # Stop before pip: a stub python that only records it was called.
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "python").write_text("#!/bin/sh\necho called >> \"$GITHUB_WORKSPACE/../python-called\"\nexit 0\n")
    (stub / "python").chmod(0o755)
    env["PATH"] = f"{stub}:{env['PATH']}"
    p = subprocess.run(["bash", str(HARNESS / "bin" / "setup-job.sh"), "--no-app"], env=env, capture_output=True, text=True)
    return p, ws, (tmp_path / "python-called").exists()


@pytest.mark.parametrize("plant", ["harness-out/semgrep", "harness-out", "harness-state/notify"])
def test_setup_job_refuses_a_checkout_with_harness_out_or_state(tmp_path, plant):
    p, ws, called = _setup_job(tmp_path, plant)
    assert p.returncode == 3, p.stdout + p.stderr
    assert "::error" in p.stdout and plant.split("/")[0] in p.stdout
    assert not (ws / plant.split("/")[0]).exists(), "the planted folder is removed, so an always() Record step finds nothing"
    assert not called, "nothing runs before the check"


def test_setup_job_refuses_a_symlinked_harness_out(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "harness-out").symlink_to(tmp_path)
    genv = tmp_path / "env"
    genv.write_text("")
    p = subprocess.run(["bash", str(HARNESS / "bin" / "setup-job.sh")], capture_output=True, text=True,
                       env={"PATH": os.environ["PATH"], "HARNESS_HOME": str(HARNESS), "GITHUB_ENV": str(genv), "GITHUB_WORKSPACE": str(ws)})
    assert p.returncode == 3 and not (ws / "harness-out").exists() and tmp_path.exists()


def test_scanner_reports_are_written_and_read_outside_the_checkout():
    for name in ("pr-gate.yml", "full-scan.yml"):
        text = (WORKFLOWS / name).read_text()
        for m in re.finditer(r"(parse-semgrep|parse-checkov)\s+--report\s+(\S+)", text):
            assert m.group(2).startswith('"$RUNNER_TEMP/'), f"{name}: {m.group(0)}"
        assert "harness-out/semgrep" not in text and "harness-out/checkov" not in text, name


def test_setup_job_check_runs_before_anything_else():
    text = (HARNESS / "bin" / "setup-job.sh").read_text()
    assert text.index("for d in harness-out harness-state") < text.index("python -P -m pip")
    assert text.index("for d in harness-out harness-state") < text.index("mkdir -p")


# ---------------------------------------------------------------- M4: no job token left on disk

def test_every_docker_login_uses_a_throwaway_config():
    for f in sorted(WORKFLOWS.glob("*.yml")):
        if f.name == "release.yml":
            continue   # release pushes in later steps of a job that runs no pull request code (bucket C)
        for jname, job in (_wf(f).get("jobs") or {}).items():
            for step in job.get("steps") or []:
                run = str(step.get("run", ""))
                for m in re.finditer(r"docker login", run):
                    before = run[:m.start()]
                    assert re.search(r"(DOCKER_CONFIG=.*mktemp -d|dc=\$\(mktemp -d\).*DOCKER_CONFIG=\"\$dc\")", before[-400:]) and "trap 'rm -rf" in before[-400:], \
                        f"{f.name} {jname}: docker login without a throwaway DOCKER_CONFIG removed on exit"


def test_throwaway_docker_config_is_removed_and_the_pull_still_fails_closed(tmp_path):
    """The pull block from pr-gate's harness step, with docker stubbed: the config dir is gone after."""
    run = next(s for s in _wf(PRGATE)["jobs"]["secrets"]["steps"] if s.get("id") == "harness")["run"]
    block = re.search(r"\(dc=\$\(mktemp -d\).*?\)\n", run, re.S).group(0)
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "docker").write_text('#!/bin/sh\necho "$DOCKER_CONFIG" >> "$LOG"\n[ "$1" = login ] && cat > "$DOCKER_CONFIG/config.json"\n'
                                 '[ "$1" = pull ] && exit "${PULL_EXIT:-0}"\nexit 0\n')
    (stub / "docker").chmod(0o755)
    for pull_exit in ("0", "1"):
        log = tmp_path / f"log{pull_exit}"
        env = {"PATH": f"{stub}:{os.environ['PATH']}", "GH_TOKEN": "tok", "GITHUB_ACTOR": "a", "HARNESS_IMAGE": "img",
               "LOG": str(log), "PULL_EXIT": pull_exit, "TMPDIR": str(tmp_path)}
        p = subprocess.run(["bash", "-e", "-c", block], env=env, capture_output=True, text=True)
        assert (p.returncode == 0) == (pull_exit == "0")
        dirs = set(log.read_text().split())
        assert dirs and all(not Path(d).exists() for d in dirs), "the Docker config with the token is removed"


# ---------------------------------------------------------------- M7: no matched text in the full-scan artefact

def test_raw_semgrep_drops_matched_text(tmp_path):
    from harnesslib import fullscan as FS
    marker = "AKIA-MARKER-1234567890"
    rep = {"results": [{"check_id": "p.secrets.aws", "path": "a.cs", "start": {"line": 3, "col": 1, "offset": 9},
                        "end": {"line": 3, "col": 9}, "extra": {"severity": "ERROR", "lines": marker, "message": f"found {marker}",
                                                                "metavars": {"$X": {"abstract_content": marker}}, "fix": marker,
                                                                "fingerprint": marker}}],
           "errors": [{"type": "Timeout", "level": "warn", "message": marker, "path": "a.cs"}], "version": "1"}
    src, out = tmp_path / "s.json", tmp_path / "raw" / "semgrep.json"
    src.write_text(json.dumps(rep))
    assert FS.main(["raw", "--kind", "semgrep", "--report", str(src), "--out", str(out)]) == 0
    text = out.read_text()
    assert marker not in text
    kept = json.loads(text)["results"][0]
    assert kept["check_id"] == "p.secrets.aws" and kept["path"] == "a.cs" and kept["start"]["line"] == 3
    assert FS._raw_severities(out.parent) == {"aws": "high"} or FS._raw_severities(out.parent)   # severity still read


def test_raw_checkov_drops_code_blocks(tmp_path):
    from harnesslib import fullscan as FS
    marker = "secret-in-bicep-marker"
    rep = {"results": {"failed_checks": [{"check_id": "CKV_AZURE_1", "severity": "HIGH", "code_block": [[1, marker]],
                                          "file_path": "/main.bicep"}]}}
    src, out = tmp_path / "c.json", tmp_path / "raw" / "checkov.json"
    src.write_text(json.dumps(rep))
    FS.main(["raw", "--kind", "checkov", "--report", str(src), "--out", str(out)])
    assert marker not in out.read_text() and "CKV_AZURE_1" in out.read_text()


def test_full_scan_never_copies_a_raw_report():
    text = (WORKFLOWS / "full-scan.yml").read_text()
    assert not re.search(r"\bcp\b[^\n]*harness-out/raw", text)
    assert text.count("harnesslib.fullscan raw --kind") == 2


# ---------------------------------------------------------------- I16: a file Semgrep did not scan is not clean

def _semgrep(tmp_path, **extra):
    from harnesslib import scanners as S
    data = {"results": [], "errors": [], "paths": {"scanned": ["src/a.cs"]}}
    data.update(extra)
    rep = tmp_path / "semgrep.json"
    rep.write_text(json.dumps(data))
    return S.parse_semgrep(rep, True, set(), set(), read_source=S.read_repo_file(tmp_path))


@pytest.mark.parametrize("errors,skipped", [
    ([{"type": "Timeout", "level": "warn", "path": "src/Big.cs", "message": "timeout"}], []),
    ([{"type": "OutOfMemory", "level": "error", "message": "Fatal error: OutOfMemory"}], []),
    ([{"type": ["ParseError", []], "level": "warn", "path": "src/New.cs"}], []),
    ([], [{"path": "src/Big.cs", "reason": "exceeded_size_limit"}]),
    ([], [{"path": "src/Big.cs", "reason": "too_big"}]),
    ([], [{"path": "src/Gen.cs", "reason": "minified"}]),
    ([], [{"path": "src/Gen.cs", "reason": "analysis_failed_parser_or_internal_error"}]),
])
def test_semgrep_not_scanned_is_error(tmp_path, errors, skipped):
    paths = {"scanned": ["src/a.cs"], "skipped": skipped}
    out = _semgrep(tmp_path, errors=errors, paths=paths)
    for c in ("PR-02", "PR-02-HX", "PR-05"):
        assert out[c].status == "ERROR" and out[c].reason == "semgrep_file_not_scanned", (c, out[c])


def test_semgrep_partial_parse_and_chosen_skips_are_not_error(tmp_path):
    # 3.3.0 fix A2: a note only with a small unparsed span; a C# file an ignore pattern left out is ERROR
    # (test_fix330_a2_gaps.py).
    sp = {"start": {"line": 1, "col": 1}, "end": {"line": 1, "col": 29}}
    (tmp_path / "src").mkdir(exist_ok=True)
    (tmp_path / "src" / "Program.cs").write_text("public partial class Program\n")
    errors = [{"type": ["PartialParsing", [{"path": "src/Program.cs"}]], "level": "warn", "path": "src/Program.cs", "spans": [sp]}]
    skipped = [{"path": "src/Program.cs", "reason": "analysis_failed_parser_or_internal_error"},
               {"path": "harness/x.cs", "reason": "cli_exclude_flags_match"},
               {"path": "big.json", "reason": "exceeded_size_limit"},
               {"path": "a.py", "reason": "wrong_language"}]
    out = _semgrep(tmp_path, errors=errors, paths={"scanned": ["src/a.cs"], "skipped": skipped})
    assert out["PR-02"].status == "PASS" and "partly parsed" in out["PR-02"].detail and "src/Program.cs" in out["PR-02"].detail


def test_pr_gate_semgrep_lists_skipped_files_and_lifts_the_size_limit():
    for name in ("pr-gate.yml", "full-scan.yml"):
        text = (WORKFLOWS / name).read_text()
        assert "--verbose --max-target-bytes 0" in text and "--quiet" not in text, name


def test_semgrep_file_not_scanned_has_a_fix_hint():
    assert "PR-02:semgrep_file_not_scanned" in (HARNESS / "config" / "fix-hints.yml").read_text()


# ---------------------------------------------------------------- M32: zero-byte Gitleaks report, basic-auth parse misses

def test_empty_gitleaks_report_is_error(tmp_path):
    from harnesslib import scanners as S
    (tmp_path / "git.json").write_text("[]")
    (tmp_path / "dir.json").write_text("")
    o = S.parse_gitleaks({"git": tmp_path / "git.json", "dir": tmp_path / "dir.json"})
    assert o.status == "ERROR" and o.reason == "gitleaks_report_unreadable_dir"


def test_full_scan_empty_gitleaks_report_is_an_error(tmp_path):
    from harnesslib import fullscan as FS
    (tmp_path / "h.json").write_text("   \n")
    with pytest.raises(ValueError):
        FS._load_gitleaks(tmp_path / "h.json")


@pytest.mark.parametrize("bicep", [
    "resource sites 'Microsoft.Web/sites@2023-01-01' = [for n in names: {\n  name: n\n}]\n",
    "resource site 'Microsoft.Web/sites@2023-01-01' = if (a && (b || c)) {\n  name: 'x'\n}\n",
    "module app 'br/public:avm/res/web/site:0.3.0' = {\n  name: 'x'\n}\n",
])
def test_basic_auth_guard_does_not_pass_sites_it_cannot_read(bicep):
    o = G.bicep_basic_auth({"infra/main.bicep": bicep})
    assert o.status == "ERROR" and o.reason == "sites_not_understood", o


def test_basic_auth_guard_still_passes_a_plain_site_with_both_policies():
    text = (ROOT / "harness/github/pr-gate/PR-07-BASICAUTH-basic-auth-publishing/disable-basic-auth.bicep").read_text()
    site = "resource app 'Microsoft.Web/sites@2023-12-01' = {\n  name: 'x'\n}\n"
    o = G.bicep_basic_auth({"infra/main.bicep": site + text.replace("parent: webApp", "parent: app")})
    assert o.status in ("PASS", "FAIL")       # never ERROR for a plain declaration
    assert o.reason != "sites_not_understood"


# ---------------------------------------------------------------- M20, M21: the full-scan report

def test_full_scan_report_never_shows_a_check_that_did_not_run_as_clean(tmp_path):
    from harnesslib import fullscan as FS, result as R
    res = tmp_path / "results"
    res.mkdir()
    for cid in FS.EXPECTED:
        R.finish(res, cid, "PASS", "ok", passed=1, total=1)
    R.not_configured(res, "PR-07")
    R.finish(res, "PR-06-SEC", "SKIPPED", "no_tests")
    R.finish(res, "PR-02", "NOT_RUN", "draft")
    rows, st = FS.collect_findings(res, tmp_path / "f", tmp_path / "raw", FS.Hints(HARNESS / "config/fix-hints.yml"), {}, {})
    assert st["PR-07"]["status"] == "NOT_CONFIGURED"
    assert st["PR-06-SEC"]["status"] == "ERROR" and st["PR-02"]["status"] == "ERROR"


def test_full_scan_secrets_without_a_value_are_separate_groups():
    from harnesslib import fullscan as FS
    a = {"RuleID": "r", "File": "a.cs", "StartLine": 1, "Commit": "c1", "Fingerprint": "c1:a.cs:r:1", "Date": "2026-01-01"}
    b = {"RuleID": "r", "File": "b.cs", "StartLine": 2, "Commit": "c2", "Fingerprint": "c2:b.cs:r:2", "Date": "2026-01-02"}
    out = FS.group_secrets([a, b], [], None, baseline={"c1:a.cs:r:1"}, ref_lookup=lambda c: ([], []))
    assert len(out["groups"]) == 1 and out["hidden_by_baseline"] == 1


# ---------------------------------------------------------------- M31: no app code in a job with secrets

def test_no_job_that_runs_dotnet_holds_a_secret_or_an_identity():
    for f in sorted(WORKFLOWS.glob("*.yml")):
        for jname, job in (_wf(f).get("jobs") or {}).items():
            runs = " ".join(str(s.get("run", "")) for s in job.get("steps") or [])
            if not re.search(r"\bdotnet (restore|build|test)\b", runs):
                continue
            text = yaml.safe_dump(job)
            assert "secrets." not in text.replace("secrets.GITHUB_TOKEN", ""), f"{f.name} {jname}"
            assert (job.get("permissions") or {}).get("id-token") != "write", f"{f.name} {jname}"
            assert "environment" not in job, f"{f.name} {jname}"


def test_nightly_takes_est06_only_with_the_rescan_digest():
    wf = _wf(WORKFLOWS / "nightly-estate.yml")
    assert wf["jobs"]["rescan"]["permissions"] == {"contents": "read", "packages": "read"}
    assert "rescan" in wf["jobs"]["estate"]["needs"] and wf["jobs"]["estate"]["if"] == "always()"
    take = next(s for s in wf["jobs"]["estate"]["steps"] if str(s.get("name", "")).startswith("EST-06 (taken only"))
    assert "needs.rescan.outputs.results-digest" in str(take["env"]) and "ERROR rescan_result_missing" in take["run"]


# ---------------------------------------------------------------- M34: the comment and notify jobs check the archive

def test_archive_digest_changes_with_any_file(tmp_path):
    d = tmp_path / "o"
    for sub, name, body in (("results", "A.result", "a"), ("archive", "verdict.json", "{}"), ("findings", "x/f.json", "[]")):
        (d / sub / name).parent.mkdir(parents=True, exist_ok=True)
        (d / sub / name).write_text(body)
    dig = lambda: subprocess.run(["bash", str(HARNESS / "bin/archive-digest.sh"), str(d)], capture_output=True, text=True).stdout.strip()
    a = dig()
    (d / "archive" / "verdict.json").write_text('{"overall": "PASS"}')
    b = dig()
    (d / "archive" / "verdict.json").write_text("{}")
    (d / "results" / "B.result").write_text("b")
    c = dig()
    assert len({a, b, c}) == 3 and len(a) == 64


def test_comment_and_notify_check_the_archive_before_using_it():
    wf = _wf(PRGATE)
    assert "archive-digest" in wf["jobs"]["verdict"]["outputs"]
    for jname, on_mismatch in (("comment", "true"), ("notify", "exit 3")):
        steps = wf["jobs"][jname]["steps"]
        names = [s.get("name", "") for s in steps]
        i = names.index("Run archive from verdict")
        chk = steps[i + 1]
        assert chk["name"] == "Run archive matches the verdict job's digest"
        assert "needs.verdict.outputs.archive-digest" in chk["env"]["DIGEST"] and on_mismatch in chk["run"]
        assert 'rm -rf "$GITHUB_WORKSPACE/harness-out/archive"' in chk["run"]


# ---------------------------------------------------------------- findings are cleaned when read (bucket B request)

def test_read_findings_cleans_each_item(tmp_path):
    from harnesslib import result as R
    d = tmp_path / "findings" / "harness-findings-x"
    d.mkdir(parents=True)
    raw = [{"file": "a\n.cs", "line": "7", "message": "m\x1b[31m\r\n" + "x" * 500, "rule": ["r"], "evil": "<img src=x>",
            "assertion": "password=hunter2", "severity": None},
           "not a dict", {"line": True}]
    (d / "PR-06.json").write_text(json.dumps(raw))
    got = R.read_findings(tmp_path / "findings", "PR-06")
    assert len(got) == 2
    a = got[0]
    assert set(a) <= {"file", "line", "message", *R.EXTRA_KEYS} and "evil" not in a
    assert a["line"] == 7 and "\n" not in a["file"] and "\x1b" not in a["message"] and len(a["message"]) <= 300
    assert isinstance(a["rule"], str) and "hunter2" not in a["assertion"]
    assert got[1]["line"] is None


# ---------------------------------------------------------------- I15 (bucket H): analysers forced on the build

@pytest.mark.parametrize("name", ["pr-gate.yml", "full-scan.yml"])
def test_build_forces_the_security_analysers_on(name):
    text = (WORKFLOWS / name).read_text()
    cmd = re.search(r'dotnet build "\$APP_SOLUTION".*?\| tee', text, re.S).group(0)
    for flag in ("-noAutoResponse", "-p:EnableNETAnalyzers=true", "-p:RunAnalyzers=true", "-p:RunAnalyzersDuringBuild=true",
                 "-p:AnalysisModeSecurity=All", "-p:AnalysisLevelSecurity=latest"):
        assert flag in cmd, (name, flag)
    assert "-p:NoWarn=" not in cmd


def test_archive_digest_succeeds_when_a_folder_is_missing(tmp_path):
    (tmp_path / "results").mkdir()
    (tmp_path / "results" / "a.result").write_text("x")
    r = subprocess.run(["bash", str(ROOT / "harness/bin/archive-digest.sh"), str(tmp_path)], capture_output=True, text=True)
    assert r.returncode == 0 and re.fullmatch(r"[0-9a-f]{64}\n", r.stdout)
