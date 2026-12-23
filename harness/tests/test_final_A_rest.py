"""3.3.0 final fix bucket A, PR 2: the rest of verdict integrity.

A-05 (R1-I5, R3-3, F4-7): HX-POLICY loads alert-routes.yml (both loaders), advisory-decisions.yml and
     the stack manifest on every run, so a file notify or the watch cannot load blocks the pull request.
A-06 (R3-7): a raw PASS under any outcome but PASS is sent as ERROR.
A-07 (R1-M2): a key_file_allowlist line counts only with an active PR-04-KEYS suppression.
A-08 (R1-M3): a vulnerable listing with problems is not "none vulnerable"; an invalid suppression is
     never active.
A-09 (P4-A5): a product repo without its own stack manifest is an error, not the example stack.
A-10 (P4-E1): every job that pulls the harness image asks for packages: read.
A-11 (P4-E2): both suppressions headers name every check policy.APPLIED takes.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from harnesslib import __main__ as M
from harnesslib import aggregate as A
from harnesslib import policy as P
from harnesslib import result as R
from harnesslib import scanners as S

ROOT = Path(__file__).resolve().parents[2]
HARNESS = ROOT / "harness"
WORKFLOWS = ROOT / ".github" / "workflows"
NOW = datetime(2026, 12, 14, 10, 0, tzinfo=timezone.utc)
TEMPLATES = HARNESS / "templates" / "settings"


# ---------------------------------------------------------------- A-05: HX-POLICY reads every settings file

def _product_settings(tmp_path: Path, today: date | None = None) -> Path:
    """A product settings folder copied from the templates (as SETUP-GUIDE installs it). As SETUP-GUIDE
    1.6 says, the team sets the baselines' expires: here 30 days after `today` (default NOW, the day the
    tests judge by; the real date for a test whose verdict reads the real clock), never the template's own
    example date (FIX10-1)."""
    root = tmp_path / "repo"
    d = root / ".harness"
    shutil.copytree(TEMPLATES, d)
    for b in ((yaml.safe_load((d / "rollout.yml").read_text()) or {}).get("baselines") or {}).values():
        (root / b["file"]).parent.mkdir(parents=True, exist_ok=True)
        (root / b["file"]).write_text("{}")
    expires = ((today or NOW.date()) + timedelta(days=30)).isoformat()
    f = d / "rollout.yml"
    f.write_text(re.sub(r"(?m)^(\s+expires:\s*)\d{4}-\d{2}-\d{2}", lambda m: m.group(1) + expires, f.read_text()))
    return d


def _policy_row(tmp_path: Path, settings: Path, monkeypatch, central: str = "0") -> dict:
    monkeypatch.setenv("HARNESS_CENTRAL", central)
    v = A.aggregate(tmp_path / "res", settings, "pr-gate", "pull_request", {}, now=NOW, repo_root=settings.parent,
                    central_dir=HARNESS / "config")
    assert not v.errors or all("missing" in e or "result" in e for e in v.errors), v.errors
    return next(r for r in v.rows if r.check_id == "HX-POLICY")


def test_the_template_settings_pass_hx_policy(tmp_path, monkeypatch):
    row = _policy_row(tmp_path, _product_settings(tmp_path), monkeypatch)
    assert row.outcome == "PASS", row.reason


@pytest.mark.parametrize("edit, expect", [
    (lambda t: t.replace("error_route:", "infra_route:"), "infra_route was renamed"),
    (lambda t: t.replace("github:\n", "github:\n  notify_escalation: {}\n", 1), "notify_escalation"),
    (lambda t: t[:t.index("advisory_watch:")] if "advisory_watch:" in t else t + "\nbroken", "advisory_watch"),
    (lambda t: t.replace("    critical: teams", "    critical: pager", 1), "unknown route"),
])
def test_a_3_2_alert_routes_file_blocks_the_pull_request(tmp_path, monkeypatch, edit, expect):
    d = _product_settings(tmp_path)
    f = d / "alert-routes.yml"
    f.write_text(edit(f.read_text()))
    row = _policy_row(tmp_path, d, monkeypatch)
    assert row.outcome == "BLOCK" and expect in row.reason, row.reason


def test_the_old_paging_rules_file_blocks(tmp_path, monkeypatch):
    d = _product_settings(tmp_path)
    (d / "paging-rules.yml").write_text("page_when: []\n")
    row = _policy_row(tmp_path, d, monkeypatch)
    assert row.outcome == "BLOCK" and "paging-rules.yml" in row.reason


def test_unreadable_decisions_block(tmp_path, monkeypatch):
    d = _product_settings(tmp_path)
    (d / "advisory-decisions.yml").write_text("decisions: 3\nother: 1\n")
    row = _policy_row(tmp_path, d, monkeypatch)
    assert row.outcome == "BLOCK" and "advisory-decisions.yml" in row.reason


def test_unreadable_stack_manifest_blocks(tmp_path, monkeypatch):
    d = _product_settings(tmp_path)
    (d / "stack-manifest.yml").write_text("components: 7\n")
    row = _policy_row(tmp_path, d, monkeypatch)
    assert row.outcome == "BLOCK" and "stack-manifest" in row.reason


def test_a_product_without_a_stack_manifest_blocks_and_the_harness_repo_does_not(tmp_path, monkeypatch):
    d = _product_settings(tmp_path)
    (d / "stack-manifest.yml").unlink()
    row = _policy_row(tmp_path, d, monkeypatch)
    assert row.outcome == "BLOCK" and "stack-manifest.yml is missing" in row.reason
    row = _policy_row(tmp_path / "c", d, monkeypatch, central="1")
    assert row.outcome == "PASS", row.reason


# ---------------------------------------------------------------- A-06: verdict payloads

@pytest.mark.parametrize("outcome, status, sent", [
    ("ERROR", "PASS", "ERROR"),
    ("BLOCK", "PASS", "FAIL"),
    ("BLOCK", "BASELINE", "FAIL"),
    ("ERROR", "NOT_RUN", "ERROR"),
    ("BASELINE", "BASELINE", "BASELINE"),
    ("PASS", "PASS", "PASS"),
])
def test_a_raw_pass_is_sent_as_pass_only_when_the_outcome_is_pass(outcome, status, sent):
    cid = "GH-ACCESS" if outcome == "BASELINE" else "EST-06"
    v = {"rows": [{"check_id": cid, "outcome": outcome, "status": status, "reason": "probe_run", "detail": ""}]}
    [p] = M._verdict_payloads(v, "repo-nightly")
    assert p["status"] == sent


# ---------------------------------------------------------------- A-07: key_file_allowlist needs a suppression

def _sup(check: str, finding: str, **over) -> dict:
    e = {"id": f"EX-{abs(hash((check, finding))) % 10000}", "check": check, "finding": finding, "reason": "a public test cert",
         "owner": "[Dev lead]", "approved_by": "[Security owner]", "severity": "low",
         "created": date.today().isoformat(), "expires": date.fromordinal(date.today().toordinal() + 30).isoformat()}
    e.update(over)
    return e


def _load(tmp_path, *entries):
    f = tmp_path / "suppressions.yml"
    f.write_text(yaml.safe_dump({"version": 1, "suppressions": list(entries)}))
    return P.load_suppressions(f, date.today())


def test_a_pr04keys_suppression_names_one_path_and_needs_an_approver(tmp_path):
    out = _load(tmp_path, _sup("PR-04-KEYS", "certs/public-test.pfx"))
    assert not out.errors and P.key_files_allowed(out.active) == {"certs/public-test.pfx": out.active[0].id}
    for bad in ("/certs/x.pfx", "../x.pfx", "certs/*.pfx", ""):
        assert _load(tmp_path, _sup("PR-04-KEYS", bad or " ")).errors, bad
    out = _load(tmp_path, _sup("PR-04-KEYS", "certs/x.pfx", approved_by=""))
    assert out.errors and "needs approved_by" in out.errors[0] and not out.active


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def _cli(tmp_path: Path, repo: Path, *args) -> str:
    env = {**os.environ, "PYTHONPATH": str(HARNESS / "lib"), "HARNESS_REPO_ROOT": str(repo), "HARNESS_SETTINGS_DIR": str(repo / ".harness"),
           "HARNESS_HOME": str(HARNESS), "HARNESS_RESULTS_DIR": str(tmp_path / "res"), "HARNESS_FINDINGS_DIR": str(tmp_path / "f"),
           "PYTHONSAFEPATH": "1"}
    env.pop("HARNESS_CENTRAL", None)
    p = subprocess.run([sys.executable, "-m", "harnesslib", *args], capture_output=True, text=True, env=env, cwd=repo)
    assert p.returncode == 0, p.stderr
    return p.stdout


def _key_repo(tmp_path: Path, sups=(), allow=("certs/public-test.pfx",)) -> Path:
    repo = tmp_path / "app"
    (repo / ".harness").mkdir(parents=True)
    (repo / ".harness" / "suppressions.yml").write_text(yaml.safe_dump({"version": 1, "suppressions": list(sups)}))
    (repo / ".harness" / "guard.yml").write_text(yaml.safe_dump({"version": 1, "key_file_allowlist": list(allow)}))
    (repo / ".harness" / "app.yml").write_text(yaml.safe_dump({"version": 1, "solution": "App.sln", "infra_dir": "none"}))
    (repo / "App.sln").write_text("Microsoft Visual Studio Solution File\n")
    (repo / "certs").mkdir()
    (repo / "certs" / "public-test.pfx").write_bytes(b"0\x82 not a key")
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    return repo


def test_an_allowlisted_key_file_without_a_suppression_fails_both_checks(tmp_path):
    repo = _key_repo(tmp_path)
    assert "PR-04-KEYS: FAIL key_material_committed" in _cli(tmp_path, repo, "keyfiles")
    out = _cli(tmp_path, repo, "suppression-audit")
    assert "HX-SUPPRESS: FAIL" in out and "key_file_allowlist" in out


def test_an_allowlisted_key_file_with_a_suppression_passes(tmp_path):
    repo = _key_repo(tmp_path, sups=[_sup("PR-04-KEYS", "certs/public-test.pfx")])
    assert "PR-04-KEYS: PASS" in _cli(tmp_path, repo, "keyfiles")
    assert "HX-SUPPRESS: PASS" in _cli(tmp_path, repo, "suppression-audit")


def test_a_suppression_without_the_allowlist_line_lets_nothing_through(tmp_path):
    repo = _key_repo(tmp_path, sups=[_sup("PR-04-KEYS", "certs/public-test.pfx")], allow=())
    assert "PR-04-KEYS: FAIL" in _cli(tmp_path, repo, "keyfiles")


# ---------------------------------------------------------------- A-08

@pytest.mark.parametrize("report", [
    {"version": 1, "problems": [{"text": "Unable to load the service index for source"}]},
    {"version": 1, "projects": [], "problems": [{"level": "error", "text": "No assets file was found"}]},
    {"version": 1},
    [],
])
def test_a_vulnerable_listing_that_did_not_cover_the_projects_is_missing(report):
    assert S.vulnerable_list_problem(report)


def test_a_clean_vulnerable_listing_is_read():
    assert S.vulnerable_list_problem({"version": 1, "projects": [{"path": "/src/A.csproj"}]}) == ""


def test_parse_dotnet_with_a_problem_listing_is_not_pass(tmp_path):
    import json
    repo = _key_repo(tmp_path, allow=())
    log = tmp_path / "restore.log"
    log.write_text("Restore complete.\n")
    vul = tmp_path / "vulnerable.json"
    vul.write_text(json.dumps({"version": 1, "problems": [{"text": "x"}]}))
    out = _cli(tmp_path, repo, "parse-dotnet", "--phase", "restore", "--log", str(log), "--exit-code", "0", "--vulnerable", str(vul))
    assert "PR-01: ERROR vulnerable_package_list_missing" in out


@pytest.mark.parametrize("over", [{"approved_by": "[Dev lead]"}, {"severity": "critical"}])
def test_an_invalid_suppression_is_never_active(tmp_path, over):
    e = _sup("PR-03", "GHSA-aaaa-bbbb-cccc", **over)
    if over.get("severity") == "critical":
        e["expires"] = date.fromordinal(date.today().toordinal() + 20).isoformat()
    out = _load(tmp_path, e)
    assert out.errors and not out.active


# ---------------------------------------------------------------- A-09

def test_path_stack_manifest_in_a_product_repo_without_one_fails(tmp_path):
    repo = _key_repo(tmp_path, allow=())
    env = {**os.environ, "PYTHONPATH": str(HARNESS / "lib"), "HARNESS_REPO_ROOT": str(repo), "HARNESS_SETTINGS_DIR": str(repo / ".harness"),
           "HARNESS_HOME": str(HARNESS), "HARNESS_CENTRAL": "0", "PYTHONSAFEPATH": "1"}
    p = subprocess.run([sys.executable, "-m", "harnesslib", "path", "stack-manifest.yml"], capture_output=True, text=True, env=env, cwd=repo)
    assert p.returncode != 0 and "stack-manifest.yml is missing" in (p.stdout + p.stderr)
    (repo / ".harness" / "stack-manifest.yml").write_text("components: []\n")
    p = subprocess.run([sys.executable, "-m", "harnesslib", "path", "stack-manifest.yml"], capture_output=True, text=True, env=env, cwd=repo)
    assert p.returncode == 0 and p.stdout.strip().endswith(".harness/stack-manifest.yml")


# ---------------------------------------------------------------- A-10

PULL = 'docker pull -q "$HARNESS_IMAGE"'


@pytest.mark.parametrize("name", ["pr-gate.yml", "full-scan.yml", "dependabot-auto-merge.yml"])
def test_every_job_that_pulls_the_harness_image_asks_for_packages_read(name):
    wf = yaml.safe_load((WORKFLOWS / name).read_text())
    pulling = [j for j, job in wf["jobs"].items() if any(PULL in (s.get("run") or "") for s in job.get("steps") or [])]
    assert pulling
    for j in pulling:
        assert (wf["jobs"][j].get("permissions") or {}).get("packages") == "read", f"{name}: {j}"


def test_the_harness_repo_callers_grant_what_the_called_jobs_ask():
    for caller, called in (("gate.yml", "harness"), ("full-scan-harness.yml", "harness")):
        job = yaml.safe_load((WORKFLOWS / caller).read_text())["jobs"][called]
        assert job["permissions"].get("packages") == "read", caller
    for f in sorted((HARNESS / "templates" / "caller").glob("*.yml")):
        if f.name == "codeql.yml":
            continue
        wf = yaml.safe_load(f.read_text())
        for job in (j for j in wf["jobs"].values() if "uses" in j):
            assert (job.get("permissions") or {}).get("packages") == "read", f.name


# ---------------------------------------------------------------- A-11

@pytest.mark.parametrize("path", [HARNESS / "config" / "suppressions.yml", TEMPLATES / "suppressions.yml"])
def test_the_suppressions_header_names_every_check_that_takes_one(path):
    import re
    header = "\n".join(ln for ln in path.read_text().splitlines() if ln.startswith("#"))
    for check in P.APPLIED:
        assert re.search(rf"^#     (?:[A-Z0-9-]+, )*{re.escape(check)}(?=[ ,])", header, re.M), f"{path.name}: {check}"
    assert "PR-04 (secrets) can never be excepted" in header


def test_both_guard_files_say_a_key_file_line_needs_a_suppression():
    for path in (HARNESS / "config" / "guard.yml", TEMPLATES / "guard.yml"):
        text = path.read_text()
        assert "PR-04-KEYS suppression" in text and "suppression id in a comment" not in text, path


# ---------------------------------------------------------------- A-05 second half: notify with unusable routes

def test_notify_with_unloadable_routes_posts_one_card_and_exits_3(tmp_path, monkeypatch):
    from harnesslib import notify as N
    settings = tmp_path / "s"
    settings.mkdir()
    (settings / "alert-routes.yml").write_text("github:\n  infra_route: teams\n")
    monkeypatch.setattr(M, "SETTINGS", settings)
    monkeypatch.setenv("TEAMS_WEBHOOK_URL", "https://example.logic.azure.com/x")
    posted = []
    monkeypatch.setattr(N, "http_post_json", lambda url, body, headers=None, timeout=15.0: posted.append(body) or 200)
    monkeypatch.setattr(N.TeamsSink.__init__, "__defaults__", (N.http_post_json, 20))
    code = M.main(["notify", "--workflow", "repo-nightly", "--event", "schedule", "--verdict", str(tmp_path / "none.json"),
                   "--archive", str(tmp_path / "arch"), "--state", str(tmp_path / "state.json")])
    assert code == 3 and len(posted) == 1
    assert "alert_routes_unusable" in str(posted[0]) and "infra_route" in str(posted[0])


def test_notify_with_unloadable_routes_and_no_teams_still_exits_3(tmp_path, monkeypatch):
    settings = tmp_path / "s"
    settings.mkdir()
    (settings / "alert-routes.yml").write_text("github:\n  notify_escalation: {}\n")
    monkeypatch.setattr(M, "SETTINGS", settings)
    monkeypatch.delenv("TEAMS_WEBHOOK_URL", raising=False)
    code = M.main(["notify", "--workflow", "repo-nightly", "--event", "schedule", "--verdict", str(tmp_path / "none.json"),
                   "--archive", str(tmp_path / "arch"), "--state", str(tmp_path / "state.json")])
    assert code == 3


def test_the_verdict_step_reads_the_product_manifest_with_a_relative_settings_dir(tmp_path):
    """As the product verdict job runs Aggregate: cwd outside the checkout (runner.temp),
    settings-dir `.harness` (relative), HARNESS_CENTRAL=0. A product with its manifest passes HX-POLICY."""
    import json
    d = _product_settings(tmp_path, date.today())   # the subprocess judges with the real clock
    repo = d.parent
    work = tmp_path / "runner-temp"
    work.mkdir()
    env = {**os.environ, "PYTHONPATH": str(HARNESS / "lib"), "HARNESS_REPO_ROOT": str(repo), "HARNESS_SETTINGS_DIR": ".harness",
           "HARNESS_HOME": str(HARNESS), "HARNESS_CENTRAL": "0", "PYTHONSAFEPATH": "1"}
    def policy_row():
        subprocess.run([sys.executable, "-m", "harnesslib", "aggregate", "--workflow", "pr-gate", "--event", "pull_request",
                        "--results", str(tmp_path / "res"), "--out-dir", str(tmp_path / "arch"), "--findings", str(tmp_path / "f"),
                        "--no-step-summary"], env=env, cwd=work, capture_output=True, text=True)
        v = json.loads((tmp_path / "arch" / "verdict.json").read_text())
        return next(r for r in v["rows"] if r["check_id"] == "HX-POLICY")
    assert policy_row()["outcome"] == "PASS"
    (d / "stack-manifest.yml").unlink()
    row = policy_row()
    assert row["outcome"] == "BLOCK" and "stack-manifest.yml is missing" in row["reason"]
