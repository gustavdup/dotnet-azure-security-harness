"""3.3.1 group N: the gate proof check (GH-GATEPROOF; G1, F-NEW-1, F-NEW-2) and the cross-group
follow-ups: PR-06-SEC and PR-06 suppressions with an approver, the rollout and suppressions
templates, fix hints for the 3.3.1 reasons, wf-settings-dir in WF_RULES, and the EST-07 suppression
severity check (F-NEW-4)."""
import urllib.parse
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from harnesslib import estate as E
from harnesslib import gateproof as G
from harnesslib import guards as GD
from harnesslib import policy as P
from harnesslib import prcomment as PC

ROOT = Path(__file__).resolve().parents[2]
HARNESS = ROOT / "harness"
NOW = datetime(2026, 12, 16, 3, 0, tzinfo=timezone.utc)
REPO = "acme/app"


def _ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- a fake GitHub


class Gh:
    """get_page fake. pulls: merged pull requests; activity: default-branch updates; runs: sha ->
    list of runs; jobs: run id -> jobs. fail: a path part that answers HTTP 500."""

    def __init__(self, pulls=(), activity=(), runs=None, jobs=None, fail=None, default="main"):
        self.pulls, self.activity = list(pulls), list(activity)
        self.runs, self.jobs = runs or {}, jobs or {}
        self.fail, self.default, self.paths = fail, default, []

    def __call__(self, path):
        self.paths.append(path)
        if self.fail and self.fail in path:
            return 500, None, None
        if path == f"/repos/{REPO}":
            return 200, {"default_branch": self.default}, None
        if path.startswith(f"/repos/{REPO}/pulls?") and "&head=" in path:   # pull requests from one head (TODO 41)
            label = urllib.parse.unquote(path.split("&head=", 1)[1].split("&", 1)[0])
            return 200, [x for x in self.pulls + getattr(self, "siblings", []) if x["head"].get("label") == label], None
        if path.startswith(f"/repos/{REPO}/pulls?"):
            return 200, self.pulls, None
        if path.startswith(f"/repos/{REPO}/activity?"):
            return 200, self.activity, None
        if "/issues/" in path and "/events?" in path:   # base_ref_changed events (3.3.1 F-03)
            return 200, getattr(self, "events", {}).get(int(path.split("/issues/")[1].split("/")[0]), []), None
        if "/jobs?" in path:
            rid = int(path.split("/runs/")[1].split("/")[0])
            return 200, {"jobs": self.jobs.get(rid, [])}, None
        if path.startswith(f"/repos/{REPO}/actions/runs?"):
            q = dict(p.split("=", 1) for p in path.split("?", 1)[1].split("&"))
            if "head_sha" in q:
                found = [r for r in self.runs.get(q["head_sha"], []) if r["event"] == q.get("event")]
            else:   # the push run listing of the default branch
                found = [r for rs in self.runs.values() for r in rs if r["event"] == "push"]
            return 200, {"workflow_runs": found}, None
        return 404, None, None


HEAD_REF = "feat"   # the merged pull requests' head branch, in REPO itself


def pr(num, head, merge, merged=NOW - timedelta(hours=5), ref=HEAD_REF, base="main"):
    return {"number": num, "head": {"sha": head, "ref": ref, "label": f"{REPO.split('/')[0]}:{ref}", "repo": {"full_name": REPO}},
            "base": {"ref": base}, "merge_commit_sha": merge, "merged_at": _ts(merged),
            "created_at": _ts(merged - timedelta(days=1)), "closed_at": _ts(merged), "updated_at": _ts(merged + timedelta(minutes=1))}


def update(after, kind="pr_merge", actor="octo", at=NOW - timedelta(hours=5)):
    return {"after": after, "activity_type": kind, "timestamp": _ts(at), "actor": {"login": actor}}


def run(rid, sha, event, path=".github/workflows/pr-gate.yml", status="completed", branch=None, attempt=1):
    """A workflow run; branch: its head branch (a pull_request run: the pull request's head, HEAD_REF)."""
    branch = branch or ("main" if event == "push" else HEAD_REF)
    return {"id": rid, "head_sha": sha, "event": event, "path": path, "status": status, "head_branch": branch,
            "head_repository": {"full_name": REPO}, "run_attempt": attempt}


def final(conclusion="success", name="Final verdict"):
    return [{"name": "harness / Build", "conclusion": "success"}, {"name": name, "conclusion": conclusion}]


def good_repo():
    """One pull request merged with a real green gate run, and its merge commit's push run."""
    return Gh(pulls=[pr(7, "h7", "m7")], activity=[update("m7")],
              runs={"h7": [run(1, "h7", "pull_request")], "m7": [run(2, "m7", "push")]}, jobs={1: final()})


# --------------------------------------------------------------------------- GH-GATEPROOF


def test_real_green_gate_run_passes():
    o = G.check(good_repo(), REPO, NOW)
    assert (o.status, o.reason) == ("PASS", "ok") and o.passed == o.total == 2


def test_merged_head_with_a_posted_check_but_no_gate_run_fails():
    # F-NEW-1: the head said [skip ci] (no pr-gate run); a "Final verdict" check posted by another
    # workflow let it merge. Only a lint run exists for the head: the check list is never read.
    gh = good_repo()
    gh.runs["h7"] = [run(9, "h7", "pull_request", path=".github/workflows/lint.yml")]
    gh.jobs = {9: [{"name": "Final verdict", "conclusion": "success"}]}
    o = G.check(gh, REPO, NOW)
    assert (o.status, o.reason) == ("FAIL", "final_verdict_not_from_gate")
    assert "#7 head h7" in o.detail and "no gate run" in o.detail and o.new_findings == 1
    assert o.findings[0]["rule"] == "final_verdict_not_from_gate"
    assert not any("check-runs" in p or "/check-suites" in p for p in gh.paths)


@pytest.mark.parametrize("jobs,why", [
    (final("failure"), "the gate's 'Final verdict' failed"),
    (final("cancelled"), "the gate run was cancelled"),
    ([{"name": "Draft verdict", "conclusion": "success"}], "a draft run only"),
    (final(name="verdict"), "no 'Final verdict' job"),                     # a caller from before 3.3.0
    (final() + [{"name": "Final verdict", "conclusion": "success"}], "no 'Final verdict' job"),   # two: never trusted
])
def test_a_merge_without_a_green_real_final_verdict_fails(jobs, why):
    gh = good_repo()
    gh.jobs = {1: jobs}
    o = G.check(gh, REPO, NOW)
    assert (o.status, o.reason) == ("FAIL", "final_verdict_not_from_gate") and why in o.detail


def test_newest_gate_run_decides():
    gh = good_repo()
    gh.runs["h7"] = [run(1, "h7", "pull_request"), run(3, "h7", "pull_request")]
    gh.jobs = {1: final(), 3: final("failure")}
    assert G.check(gh, REPO, NOW).reason == "final_verdict_not_from_gate"
    gh.jobs = {1: final("failure"), 3: final()}
    assert G.check(gh, REPO, NOW).status == "PASS"


def test_a_newer_branch_verdict_run_for_another_base_does_not_hide_the_final_verdict():
    """3.4.0 S11: the same head has a pull request into main and one into a feature branch. The
    feature-branch run ("Branch verdict") is newer; the main run's green "Final verdict" decides.
    A Branch verdict run alone is never a pass."""
    gh = good_repo()
    gh.runs["h7"] = [run(1, "h7", "pull_request"), run(3, "h7", "pull_request")]
    gh.jobs = {1: final(), 3: [{"name": "Branch verdict", "conclusion": "success"}]}
    assert G.check(gh, REPO, NOW).status == "PASS"
    gh.jobs = {1: final("failure"), 3: [{"name": "Branch verdict", "conclusion": "success"}]}
    assert G.check(gh, REPO, NOW).reason == "final_verdict_not_from_gate"
    gh.runs["h7"] = [run(3, "h7", "pull_request")]
    assert G.check(gh, REPO, NOW).reason == "final_verdict_not_from_gate"


def test_a_newer_draft_verdict_run_for_another_base_does_not_hide_the_final_verdict():
    """3.4.0 round 2 S1: the newer run is the light check of a pull request into a base outside
    HARNESS_GATE_BRANCHES ("Draft verdict"). The main run's "Final verdict" decides; a draft run
    alone is never a pass."""
    gh = good_repo()
    draft = [{"name": "Draft verdict", "conclusion": "success"}]
    gh.runs["h7"] = [run(1, "h7", "pull_request"), run(3, "h7", "pull_request")]
    gh.jobs = {1: final(), 3: draft}
    assert G.check(gh, REPO, NOW).status == "PASS"
    gh.jobs = {1: final("failure"), 3: draft}
    assert G.check(gh, REPO, NOW).reason == "final_verdict_not_from_gate"
    gh.runs["h7"] = [run(3, "h7", "pull_request")]
    assert G.check(gh, REPO, NOW).reason == "final_verdict_not_from_gate"
    assert G.head_verdict(gh, REPO, "h7") == "DRAFT"


def test_main_commit_without_a_push_run_fails():
    # F-NEW-2: a squash commit whose message said [skip ci]: GitHub started no push run.
    gh = good_repo()
    del gh.runs["m7"]
    o = G.check(gh, REPO, NOW)
    assert (o.status, o.reason) == ("FAIL", "main_commit_without_gate_run")
    assert "main m7" in o.detail and "pr merge by octo" in o.detail
    assert o.findings[0]["rule"] == "main_commit_without_gate_run"


def test_a_push_run_on_another_branch_or_another_workflow_does_not_count():
    gh = good_repo()
    gh.runs["m7"] = [run(2, "m7", "push", branch="feature"), run(4, "m7", "push", path=".github/workflows/ci.yml")]
    assert G.check(gh, REPO, NOW).reason == "main_commit_without_gate_run"


def test_a_force_push_to_main_needs_its_run_too():
    gh = good_repo()
    gh.activity.append(update("f1", kind="force_push", actor="admin1"))
    o = G.check(gh, REPO, NOW)
    assert o.reason == "main_commit_without_gate_run" and "force push by admin1" in o.detail


def test_a_red_push_run_counts_as_a_run():
    # A red main is the main-verdict-failed alert's business; this check needs the run to exist.
    gh = good_repo()
    gh.runs["m7"] = [run(2, "m7", "push", status="in_progress")]
    assert G.check(gh, REPO, NOW).status == "PASS"


def test_both_kinds_of_finding_are_named_and_the_merge_one_is_the_reason():
    gh = good_repo()
    gh.jobs = {1: final("failure")}
    del gh.runs["m7"]
    o = G.check(gh, REPO, NOW)
    assert o.reason == "final_verdict_not_from_gate" and "no gate run on main" in o.detail and o.new_findings == 2


def test_auto_merge_armed_by_the_job_token_passes_only_with_a_green_head():
    # GitHub starts no workflow for an event of the job token, so a Dependabot auto-merge has no push run.
    gh = good_repo()
    del gh.runs["m7"]
    gh.activity = [update("m7", actor="github-actions[bot]")]
    o = G.check(gh, REPO, NOW)
    assert o.status == "PASS" and "auto-merge armed with the job token" in o.detail
    gh.jobs = {1: final("failure")}
    o = G.check(gh, REPO, NOW)
    assert o.status == "FAIL" and "no gate run on main: main m7" in o.detail
    gh.jobs = {1: final()}
    gh.activity = [update("m7", kind="push", actor="github-actions[bot]")]   # a plain push by the token
    assert G.check(gh, REPO, NOW).reason == "main_commit_without_gate_run"


def test_window_and_settle_time():
    gh = good_repo()
    gh.pulls.append(pr(8, "h8", "m8", merged=NOW - timedelta(minutes=5)))     # too new: next night
    gh.activity.insert(0, update("m8", at=NOW - timedelta(minutes=5)))
    gh.pulls.append(pr(6, "h6", "m6", merged=NOW - timedelta(days=3)))        # older than the window
    gh.activity.append(update("m6", at=NOW - timedelta(days=3)))
    o = G.check(gh, REPO, NOW)
    assert o.status == "PASS" and o.total == 2


def test_a_running_gate_at_merge_time_is_checked_next_night():
    gh = good_repo()
    gh.runs["h7"] = [run(1, "h7", "pull_request", status="in_progress")]
    o = G.check(gh, REPO, NOW)
    assert o.status == "PASS" and "still running" in o.detail


def test_harness_repo_gate_yml_counts_only_there(monkeypatch):
    gh = good_repo()
    gh.runs = {"h7": [run(1, "h7", "pull_request", path=".github/workflows/gate.yml")],
               "m7": [run(2, "m7", "push", path=".github/workflows/gate.yml")]}
    monkeypatch.setenv("HARNESS_CENTRAL", "0")
    assert G.check(gh, REPO, NOW).status == "FAIL"
    monkeypatch.setenv("HARNESS_CENTRAL", "1")
    assert G.check(gh, REPO, NOW).status == "PASS"


@pytest.mark.parametrize("fail", [f"/repos/{REPO}/pulls?", f"/repos/{REPO}/activity?", "head_sha=h7", "/jobs?",
                                  "event=push&branch"])
def test_unreadable_api_is_error_never_pass(fail):
    o = G.check(_failing(fail), REPO, NOW)
    assert (o.status, o.reason) == ("ERROR", "github_api_error")


def _failing(fail):
    gh = good_repo()
    gh.fail = fail
    return gh


def test_repo_unreadable_and_a_failure_with_an_error_says_both():
    gh = good_repo()
    gh.fail = f"/repos/{REPO}"
    assert G.check(gh, REPO, NOW).status == "ERROR"
    gh = good_repo()
    gh.pulls.append(pr(8, "h8", "m8"))
    gh.activity.append(update("m8"))
    gh.runs["m8"] = [run(5, "m8", "push")]
    gh.fail = "head_sha=h8"
    gh.jobs = {1: final("failure")}
    o = G.check(gh, REPO, NOW)
    assert o.status == "FAIL" and "also ERROR" in o.detail


def test_too_many_to_check_is_error():
    gh = Gh(pulls=[pr(i, f"h{i}", f"m{i}") for i in range(G.MAX_ITEMS + 1)])
    assert G.check(gh, REPO, NOW).status == "ERROR"


def test_cli_writes_the_result(tmp_path, monkeypatch):
    from harnesslib import __main__ as M
    from harnesslib import result as RS
    monkeypatch.setenv("GITHUB_REPOSITORY", REPO)
    monkeypatch.setattr(M, "RESULTS", tmp_path / "results")
    monkeypatch.setattr(M, "FINDINGS", tmp_path / "findings")
    gh = good_repo()
    del gh.runs["m7"]
    monkeypatch.setattr(M, "gh_get_page", lambda p, token_from=None: gh(p))

    class _Clock(G.datetime):   # main() reads the wall clock; the planted merges are dated around NOW
        @classmethod
        def now(cls, tz=None):
            return NOW
    monkeypatch.setattr(G, "datetime", _Clock)
    assert G.main([]) == 0
    r = RS.read(RS.path_for(tmp_path / "results", G.CHECK_ID))
    assert (r.status, r.reason) == ("FAIL", "main_commit_without_gate_run")
    monkeypatch.setattr(M, "gh_get_page", lambda p, token_from=None: (_ for _ in ()).throw(RuntimeError("boom")))
    G.main([])
    assert RS.read(RS.path_for(tmp_path / "results", G.CHECK_ID)).status == "ERROR"


def test_registered_locked_and_run_by_the_nightly(tmp_path):
    reg = P.load_registry(HARNESS / "config" / "checks.yml")
    c = reg.find(G.CHECK_ID)
    assert c and c in reg.workflows["repo-nightly"] and c.card == "gate-drift"
    assert G.CHECK_ID in P.LOCKED
    for mode in ("block-new", "warn-until:2027-01-10"):
        assert P.gate_problem(P.parse_mode(G.CHECK_ID, mode), date(2026, 12, 16))
    for f in (HARNESS / "config" / "rollout.yml", HARNESS / "templates" / "settings" / "rollout.yml"):
        assert P.load_rollout(f, NOW).gate(G.CHECK_ID).kind == "block"
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "repo-nightly.yml").read_text())
    steps = wf["jobs"]["estate"]["steps"]
    names = [s.get("name", "") for s in steps]
    i = next(n for n, s in enumerate(steps) if s.get("run") == "python -m harnesslib.gateproof")
    assert steps[i]["if"] == "always()" and steps[i]["env"] == {"GH_API_TOKEN": "${{ github.token }}"}
    assert i < names.index("Aggregate")
    perms = wf["jobs"]["estate"]["permissions"]
    assert perms["actions"] == perms["contents"] == perms["pull-requests"] == "read" and "checks" not in perms
    caller = yaml.safe_load((HARNESS / "templates" / "caller" / "repo-nightly.yml").read_text())
    cp = caller["jobs"]["harness"]["permissions"]
    assert cp["actions"] == cp["contents"] == cp["pull-requests"] == "read"


# --------------------------------------------------------------------------- PR-06-SEC and PR-06 entries (A2 item 1)


def _sup(tmp_path, entry):
    base = {"id": "S1", "finding": "UnauthenticatedRejectionTests.every_remote_method", "reason": "renamed",
            "owner": "[Dev lead]", "severity": "high", "created": "2026-12-10", "expires": "2026-12-30"}
    f = tmp_path / "suppressions.yml"
    f.write_text(yaml.safe_dump({"version": 1, "suppressions": [{**base, **entry}]}))
    return P.load_suppressions(f, date(2026, 12, 16))


@pytest.mark.parametrize("check", ["PR-06-SEC", "PR-06"])
def test_test_removal_entries_apply_with_another_approver(tmp_path, check):
    ok = _sup(tmp_path, {"check": check, "approved_by": "[Security owner]"})
    assert not ok.errors and [s.check for s in ok.active] == [check]
    missing = _sup(tmp_path, {"check": check})
    assert not missing.active and "needs approved_by" in missing.errors[0]
    same = _sup(tmp_path, {"check": check, "approved_by": "[Dev lead]"})
    assert not same.active and "approver must not be the owner" in same.errors[0]


# --------------------------------------------------------------------------- rollout and suppressions templates


@pytest.mark.parametrize("f", ["config/rollout.yml", "templates/settings/rollout.yml"])
def test_rollout_strays_warn_until_30_days_after_the_release(f):
    r = P.load_rollout(HARNESS / f, NOW)
    for cid in ("PR-01", "PR-07"):
        g = r.gate(cid)
        assert g.kind == "block-new" and g.backlog_blocks_from == date(2027, 1, 16), cid
    text = (HARNESS / f).read_text()
    head = text.split("version: 1")[0]
    for cid in ("EST-06", "EST-07", "GH-GATEPROOF"):
        assert cid in head.split("Always block")[1].split("New findings")[0], cid
    assert "GH-ACCESS" in head.split("New findings always block")[1].split("default must")[0]
    assert "backlog_blocks_from, and every baseline's expires" in head
    # An advisory still blocks under block-new (a new finding); only the strays wait.
    assert r.gate("PR-01").decide("FAIL", 1, 0, date(2026, 12, 20)) == "block"
    assert r.gate("PR-01").decide("FAIL", 0, 1, date(2026, 12, 20)) == "warn"
    assert r.gate("PR-01").decide("FAIL", 0, 1, date(2027, 1, 16)) == "block"


@pytest.mark.parametrize("f", ["config/suppressions.yml", "templates/settings/suppressions.yml"])
def test_suppressions_files_describe_every_applied_check(f):
    text = (HARNESS / f).read_text()
    assert "code-scanning:<alert number>" in text and "secret-scanning:<alert number>" in text
    for cid in ("PR-06-SEC", "PR-06"):
        assert f"#     {cid} " in text
    assert "code-scanning:<alert number>" in P.APPLIED["EST-07"] and "dismissed" in P.APPLIED["EST-07"]


# --------------------------------------------------------------------------- fix hints and wf-settings-dir


HINTS = PC.Hints.load(HARNESS / "config" / "fix-hints.yml")


@pytest.mark.parametrize("check,reason", [
    ("PR-01", "project_outside_solution"), ("PR-01", "nuget_audit_no_vulnerability_source"),
    ("PR-07", "bicep_outside_infra_dir"), ("PR-06-SEC", "security_test_removed"), ("PR-06", "unit_test_project_removed"),
    ("EST-07", "alert_dismissed_without_suppression"), ("GH-GATEPROOF", "final_verdict_not_from_gate"),
    ("GH-GATEPROOF", "main_commit_without_gate_run"), ("GH-GATEPROOF", "github_api_error"),
    ("EST-04", "approved_change_invalid"), ("EST-02", "tfm_unresolved"), ("PR-09", "tfm_unresolved")])
def test_every_3_3_1_reason_has_its_own_hint(check, reason):
    h = HINTS.find(check, reason)
    assert h.level == "reason" and h.what and h.fix, (check, reason)


@pytest.mark.parametrize("check,rule", [
    ("PR-01", "project_outside_solution"), ("PR-07", "bicep_outside_infra_dir"), ("PR-06-SEC", "security_test_removed"),
    ("PR-06", "unit_test_project_removed"), ("GH-GATEPROOF", "final_verdict_not_from_gate"),
    ("GH-GATEPROOF", "main_commit_without_gate_run"), ("WF-01", "wf-settings-dir")])
def test_findings_carrying_the_reason_as_rule_get_a_rule_hint(check, rule):
    # A stray project or a removed test can sit under another reason (an advisory FAIL): the
    # finding's own rule still finds its hint.
    h = HINTS.find(check, "nuget_audit_high_or_critical", rule=rule, test="UnauthenticatedRejectionTests.x")
    assert h.level == "rule" and h.key == rule


def test_wf_settings_dir_is_a_classified_integrity_rule():
    assert ("wf-settings-dir", "settings-dir") in GD.WF_RULES
    assert "wf-settings-dir" in GD.WF_INTEGRITY_RULES and "wf-settings-dir" not in GD.WF_HYGIENE_RULES
    probs = GD.settings_dir_problems({"x.yml:harness": ".other"}, {"x.yml:harness": ".harness"})
    assert all(p.rule == "wf-settings-dir" for p in probs) and all("settings-dir" in str(p) for p in probs)


# --------------------------------------------------------------------------- EST-07 suppression severity (F-NEW-4)


def _alert(n, sev, ghsa, days_old=40, cve=None):
    a = {"number": n, "state": "open", "created_at": _ts(NOW - timedelta(days=days_old)),
         "updated_at": _ts(NOW - timedelta(days=1)), "security_advisory": {"severity": sev, "ghsa_id": ghsa,
                                                                         "cve_id": cve, "identifiers": []},
         "security_vulnerability": {"severity": sev, "first_patched_version": {"identifier": "2.0.0"}},
         "dependency": {"package": {"name": "lib", "ecosystem": "nuget"}, "manifest_path": "src/A/A.csproj"}}
    return a


def _get(open_alerts, dismissed=()):
    def get(path):
        if "dependabot/alerts?state=open" in path:
            return 200, list(open_alerts)
        if "dependabot/alerts?state=dismissed" in path:
            return 200, list(dismissed)
        return 200, []
    return get


class S:
    def __init__(self, sid, finding, severity):
        self.id, self.finding, self.severity = sid, finding, severity


def _run(get, active):
    return E.github_alerts(get, REPO, {}, NOW, {}, E.suppression_claims(active), kev_json={"vulnerabilities": []},
                           kev_min_entries=0)


def test_est07_suppression_that_understates_the_alert_is_not_applied():
    get = _get([_alert(1, "critical", "GHSA-aaaa-bbbb-cccc")])
    o = _run(get, [S("S9", "GHSA-aaaa-bbbb-cccc", "low")])
    assert o.status == "FAIL" and "suppression S9 says severity low but GHSA-aaaa-bbbb-cccc is critical: not applied" in o.detail
    assert _run(get, [S("S9", "GHSA-aaaa-bbbb-cccc", "critical")]).status == "PASS"
    # Two entries for one finding: the higher severity counts.
    assert _run(get, [S("S1", "GHSA-aaaa-bbbb-cccc", "low"), S("S2", "GHSA-aaaa-bbbb-cccc", "critical")]).status == "PASS"
    # A set of findings (no severity known) applies as before.
    o = E.github_alerts(get, REPO, {}, NOW, {}, {"GHSA-aaaa-bbbb-cccc"}, kev_json={"vulnerabilities": []}, kev_min_entries=0)
    assert o.status == "PASS"


def test_est07_dismissed_alert_with_an_understated_entry_still_fails():
    d = _alert(2, "high", "GHSA-dddd-eeee-ffff")
    d.update(state="dismissed", dismissed_at=_ts(NOW - timedelta(days=2)), dismissed_reason="tolerable_risk",
             dismissed_by={"login": "dev1"})
    get = _get([], [d])
    o = _run(get, [S("S3", "GHSA-dddd-eeee-ffff", "medium")])
    assert o.status == "FAIL" and "alert_dismissed_without_suppression" in o.reason and "S3 says severity medium" in o.detail
    assert _run(get, [S("S3", "GHSA-dddd-eeee-ffff", "high")]).status == "PASS"


def test_est07_kev_alert_counts_as_critical():
    kev = {"vulnerabilities": [{"cveID": "CVE-2026-0001", "dueDate": "2027-01-30"}]}
    a = _alert(3, "high", "GHSA-kkkk-eeee-vvvv", days_old=1)
    a["security_advisory"]["identifiers"] = [{"type": "CVE", "value": "CVE-2026-0001"}]
    a["security_advisory"]["cve_id"] = "CVE-2026-0001"
    rows = E.dependabot_alert_rows([a], NOW, {"kev": 2, "critical": 7, "high": 30, "medium": 90}, E.kev_due_dates(kev), {},
                                   E.suppression_claims([S("S4", "GHSA-kkkk-eeee-vvvv", "high")]), notes=(n := []))
    assert rows[0]["kev"] and not rows[0]["suppressed"] and "S4 says severity high" in n[0]


def test_est07_receives_the_severity_from_the_nightly_command():
    src = (HARNESS / "lib" / "harnesslib" / "__main__.py").read_text()
    assert "estate.suppression_claims(sup.active)" in src


# --------------------------------------------------------------------------- the D19 live drill (F-NEW-1)

import os  # noqa: E402
import re  # noqa: E402
import subprocess  # noqa: E402

LIVE = HARNESS / "validate" / "live"


def _d19_plan_steps() -> str:
    t = (LIVE / "drills.sh").read_text()
    block = t.split("  if selected D19; then\n", 1)[1].split("\n  fi\n", 1)[0]
    return block


def test_every_d19_change_step_is_in_the_confirm_once_plan():
    t = (LIVE / "drills.sh").read_text()
    d19 = t.split("\nd19() {", 1)[1].split("\n}\n", 1)[0] + t.split("\nposter_push() {", 1)[1].split("\n}\n", 1)[0]
    whys = re.findall(r'rw "([^"]+)"', d19)
    assert len(whys) == 6, whys
    script = f'''
        set -u; . "{LIVE}/common.sh"; STAMP=202601010000; REPO=o/app; selected() {{ return 0; }}
        {_d19_plan_steps()}
        b=drill/skip-ci-$STAMP; pr=12; run=987; v=a; sha=abc
        for w in "push drill/skip-ci-$STAMP to $REPO (a [skip ci] head commit, no gate run)" \\
                 "open a drill pull request from drill/skip-ci-$STAMP on $REPO" \\
                 "push drill/poster-a-$STAMP to $REPO (its workflow posts a fake Final verdict check)" \\
                 "push drill/deleted-run-$STAMP to $REPO with throwaway values" \\
                 "open a drill pull request from drill/deleted-run-$STAMP on $REPO" \\
                 "delete gate run $run of drill pull request #$pr" \\
                 "push drill/poster-b-$STAMP to $REPO (its workflow posts a fake Final verdict check)"; do
          plan_covers "$w" || {{ echo "NOT COVERED: $w"; exit 1; }}
        done
        plan_covers "push drill/poster-a-$STAMP to other/repo (its workflow posts a fake Final verdict check)" && {{ echo other; exit 1; }}
        plan_covers "delete gate run 1 of something else" && {{ echo loose; exit 1; }}
        exit 0'''
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env={**os.environ, "LOG": os.devnull})
    assert r.returncode == 0, r.stdout + r.stderr
    # Each rw why in the code has its pattern (the literal text above mirrors them).
    for w in whys:
        assert w.split(" $")[0].split(" drill/")[0] in ("push", "open a drill pull request from", "delete gate run"), w


def test_d19_poster_posts_only_on_push_of_its_own_branch(tmp_path):
    t = (LIVE / "drills.sh").read_text()
    body = t.split('  cat > "$CLONE/$D19_POSTER" <<YML\n', 1)[1].split("\nYML\n", 1)[0]
    r = subprocess.run(["bash", "-c", f'sha=0123abcd; cat <<YML\n{body}\nYML'], capture_output=True, text=True)
    wf = yaml.safe_load(r.stdout)
    assert wf[True] == {"push": {"branches": ["drill/poster-*"]}} and wf["permissions"] == {}
    job = wf["jobs"]["poster"]
    assert job["permissions"] == {"checks": "write"}
    step = job["steps"][0]
    assert step["env"]["GH_TOKEN"] == "${{ github.token }}"
    assert 'head_sha="0123abcd"' in step["run"] and 'name="Final verdict"' in step["run"] and "$GITHUB_REPOSITORY" in step["run"]


def test_d19_dry_run_changes_nothing_and_never_merges(tmp_path):
    d = tmp_path / "bin"
    d.mkdir()
    for tool in ("gh", "git"):
        (d / tool).write_text(f'#!/bin/sh\necho "{tool} $*" >> "{tmp_path}/calls.txt"\n')
        (d / tool).chmod(0o755)
    env = {**os.environ, "PATH": f"{d}:{os.environ['PATH']}", "LOG": str(tmp_path / "live.log")}
    r = subprocess.run(["bash", str(LIVE / "drills.sh"), "--repo", "o/app", "--only", "D19", "--confirm-once"],
                       capture_output=True, text=True, env=env, start_new_session=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    plan = r.stderr.split("PLAN:")[1].split("\n\n")[0]
    assert "D19a: push drill/skip-ci-" in plan and "D19b: delete that red gate run" in plan and "D02" not in plan
    assert "gh pr merge" not in (LIVE / "drills.sh").read_text()


# --------------------------------------------------------------------------- the nightly verdict


def test_nightly_blocks_on_a_gateproof_fail_and_on_its_missing_result(tmp_path, config_dir):
    from harnesslib import aggregate as A
    from harnesslib import result as RS
    root = config_dir.parent.parent
    for b in (yaml.safe_load((config_dir / "rollout.yml").read_text()).get("baselines") or {}).values():
        (root / b["file"]).parent.mkdir(parents=True, exist_ok=True)
        (root / b["file"]).write_text("{}")
    ids = ["EST-01", "EST-02", "EST-06", "EST-07", "GH-BASELINE", "GH-ACCESS", "AW-HEARTBEAT", "HX-VERSIONS",
           "HX-COVERAGE", "HX-FLAKY", "EST-10", "HX-SELFIMPROVE"]   # 4.0.0
    res = tmp_path / "res"
    for cid in ids + ["EST-04", "EST-05"]:
        RS.finish(res, cid, "PASS", "ok", 1, 1)
    run = lambda: A.aggregate(res, config_dir, "repo-nightly", "schedule", {}, now=NOW, repo_root=root)  # noqa: E731
    v = run()
    assert v.overall != "PASS" and v.exit_code != 0                          # no GH-GATEPROOF result: never a pass
    RS.finish(res, G.CHECK_ID, "FAIL", "final_verdict_not_from_gate", 0, 1, new_findings=1)
    v = run()
    assert {r.check_id: r.outcome for r in v.rows}[G.CHECK_ID] == "BLOCK" and v.exit_code == 1
    RS.finish(res, G.CHECK_ID, "PASS", "ok", 2, 2)
    assert run().overall == "PASS"
