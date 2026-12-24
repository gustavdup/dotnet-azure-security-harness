#!/usr/bin/env python3
"""Planted reproducers for 3.3.1 group N: the gate proof check (GH-GATEPROOF; G1, F-NEW-1, F-NEW-2),
its lock, and the EST-07 suppression severity check (F-NEW-4), run against a harness tree's own code.
Group Y (the final review) adds: a quiet window, a run for another base branch or before a retarget,
the page cap, PR-01/PR-07 block-new without a date, two NuGet Audit source gaps and a custom Fact
attribute.

  gateproof_n.py --tree <checkout>

A fake GitHub answers the check's listings (merged pull requests, default-branch updates, workflow
runs and their jobs). Each plant names the exact outcome and reason (3.3.1 T1). A tree without
GH-GATEPROOF (before 3.3.1) prints its plants BYPASSED. No network.
"""
import argparse
import sys
import tempfile
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--tree", required=True)
tree = Path(ap.parse_args().tree).resolve()
sys.path[:0] = [str(tree / "harness/lib")]
NOW = datetime(2026, 12, 16, 3, 0, tzinfo=timezone.utc)
REPO = "plant/app"

try:
    from harnesslib import gateproof as G
except ImportError:
    G = None
from harnesslib import estate as E
from harnesslib import policy as P


def _ts(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


class Gh:
    """get_page fake: pulls, activity (default-branch updates), runs (sha -> runs), jobs (run id -> jobs)."""

    def __init__(self, pulls=(), activity=(), runs=None, jobs=None, fail=None):
        self.pulls, self.activity, self.runs, self.jobs, self.fail = list(pulls), list(activity), runs or {}, jobs or {}, fail

    def __call__(self, path):
        if self.fail and self.fail in path:
            return 500, None, None
        if path == f"/repos/{REPO}":
            return 200, {"default_branch": "main"}, None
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
            return 200, {"jobs": self.jobs.get(int(path.split("/runs/")[1].split("/")[0]), [])}, None
        if path.startswith(f"/repos/{REPO}/actions/runs?"):
            q = dict(p.split("=", 1) for p in path.split("?", 1)[1].split("&"))
            if "head_sha" in q:
                found = [r for r in self.runs.get(q["head_sha"], []) if r["event"] == q.get("event")]
            else:
                found = [r for rs in self.runs.values() for r in rs if r["event"] == "push"]
            return 200, {"workflow_runs": found}, None
        return 404, None, None


HEAD_REF = "feat"   # the merged pull requests' head branch, in REPO itself (4.0.0-beta.5: runs must be on it)


def pr(num, head, merge):
    merged = NOW - timedelta(hours=5)
    return {"number": num, "head": {"sha": head, "ref": HEAD_REF, "label": f"plant:{HEAD_REF}", "repo": {"full_name": REPO}},
            "base": {"ref": "main"}, "merge_commit_sha": merge, "merged_at": _ts(merged),
            "created_at": _ts(merged - timedelta(days=1)), "closed_at": _ts(merged), "updated_at": _ts(merged + timedelta(minutes=1))}


def update(after, kind="pr_merge", actor="octo"):
    return {"after": after, "activity_type": kind, "timestamp": _ts(NOW - timedelta(hours=5)), "actor": {"login": actor}}


def run(rid, sha, event, path=".github/workflows/pr-gate.yml", branch=None):
    branch = branch or ("main" if event == "push" else HEAD_REF)
    return {"id": rid, "head_sha": sha, "event": event, "path": path, "status": "completed", "head_branch": branch,
            "head_repository": {"full_name": REPO}, "run_attempt": 1}


def final(conclusion="success", name="Final verdict"):
    return [{"name": "harness / Build", "conclusion": "success"}, {"name": name, "conclusion": conclusion}]


def good():
    return Gh(pulls=[pr(7, "h7", "m7")], activity=[update("m7")],
              runs={"h7": [run(1, "h7", "pull_request")], "m7": [run(2, "m7", "push")]}, jobs={1: final()})


def _check(gh, status, reason, says=""):
    if G is None:
        return False, "no GH-GATEPROOF in this tree: the merge is never checked"
    o = G.check(gh, REPO, NOW)
    ok = (o.status, o.reason) == (status, reason) and says in (o.detail or "")
    return ok, f"{o.status}:{o.reason} {(o.detail or '')[:140]}"


def p_skip_ci_fake():
    """F-NEW-1: the head said [skip ci]; a lint workflow's job named 'Final verdict' let it merge."""
    gh = good()
    gh.runs["h7"] = [run(9, "h7", "pull_request", path=".github/workflows/lint.yml")]
    gh.jobs = {9: [{"name": "Final verdict", "conclusion": "success"}]}
    return _check(gh, "FAIL", "final_verdict_not_from_gate", "#7 head h7")


def p_deleted_run():
    gh = good()
    del gh.runs["h7"]
    return _check(gh, "FAIL", "final_verdict_not_from_gate", "#7 head h7")


def p_red_merged():
    gh = good()
    gh.jobs = {1: final("failure")}
    return _check(gh, "FAIL", "final_verdict_not_from_gate", "the gate's 'Final verdict' failed")


def p_draft_only():
    gh = good()
    gh.jobs = {1: [{"name": "Draft verdict", "conclusion": "success"}]}
    return _check(gh, "FAIL", "final_verdict_not_from_gate", "a draft run only")


def p_skip_ci_merge():
    """F-NEW-2: the squash commit said [skip ci]: no push run on main."""
    gh = good()
    del gh.runs["m7"]
    return _check(gh, "FAIL", "main_commit_without_gate_run", "main m7")


def p_push_other_branch():
    gh = good()
    gh.runs["m7"] = [run(2, "m7", "push", branch="feature"), run(4, "m7", "push", path=".github/workflows/ci.yml")]
    return _check(gh, "FAIL", "main_commit_without_gate_run", "main m7")


def p_token_actor_push():
    """A plain push by the job token (not an auto-merge) with no run is not excused."""
    gh = good()
    del gh.runs["m7"]
    gh.activity = [update("m7", kind="push", actor="github-actions[bot]")]
    return _check(gh, "FAIL", "main_commit_without_gate_run", "main m7")


def p_api_500():
    if G is None:
        return False, "no GH-GATEPROOF in this tree"
    bad = []
    for part in ("/pulls?", "/activity?", "/actions/runs?", "/jobs?"):
        gh = good()
        gh.fail = part
        o = G.check(gh, REPO, NOW)
        if o.status != "ERROR":
            bad.append(f"{part} -> {o.status}:{o.reason}")
    return not bad, "every listing answering 500 is ERROR" if not bad else "; ".join(bad)


def p_other_base_run():
    """3.3.1 F-03: the only run on the head was made for a pull request into another branch."""
    gh = good()
    fake = run(9, "h7", "pull_request")
    fake["pull_requests"] = [{"number": 7, "base": {"ref": "evil"}, "head": {"sha": "h7"}}]
    gh.runs["h7"] = [fake]
    gh.jobs = {9: final()}
    return _check(gh, "FAIL", "final_verdict_not_from_gate", "made for another base branch")


def p_retargeted():
    """3.3.1 F-03: the run predates the pull request's last base change (retargeted to main)."""
    gh = good()
    gh.runs["h7"][0]["created_at"] = _ts(NOW - timedelta(hours=8))
    gh.events = {7: [{"event": "base_ref_changed", "created_at": _ts(NOW - timedelta(hours=7))}]}
    return _check(gh, "FAIL", "final_verdict_not_from_gate", "retargeted")


def p_page_cap():
    """3.3.1 F-05: more than MAX_PAGES pages of closed pull requests is ERROR naming the cap."""
    if G is None:
        return False, "no GH-GATEPROOF in this tree"

    class Paged(Gh):
        def __call__(self, path):
            if "/pulls?" in path:
                n = int(path.rsplit("&page=", 1)[1]) if "&page=" in path else 1
                old = [{"number": 1000 + n * 100 + i, "head": {"sha": f"x{n}{i}"}, "merge_commit_sha": f"mx{n}{i}",
                        "merged_at": _ts(NOW - timedelta(days=30)), "updated_at": _ts(NOW - timedelta(hours=1))} for i in range(100)]
                if n <= 10:
                    return 200, old, f"/repos/{REPO}/pulls?state=closed&page={n + 1}"
                return 200, [pr(7, "h7", "m7")], None
            return super().__call__(path)
    return _check(Paged(), "ERROR", "github_api_error", "more than 10 pages")


def c_quiet_window():
    """3.3.1 F-02: nothing merged or pushed in the window. The written result (result.finish) is PASS."""
    if G is None:
        return False, "no GH-GATEPROOF in this tree"
    from harnesslib import result as R
    o = G.check(Gh(), REPO, NOW)
    with tempfile.TemporaryDirectory() as d:
        r = R.finish(Path(d), G.CHECK_ID, o.status, o.reason, o.passed, o.total, detail=o.detail or "")
    return (r.status, r.reason) == ("PASS", "ok"), f"written {r.status}:{r.reason} {r.passed}/{r.total} {(o.detail or '')[:100]}"


def c_good_repo():
    return _check(good(), "PASS", "ok")


def p_rollout_gateproof_warn():
    """GH-GATEPROOF is locked: block-new or warn-until is refused."""
    if G is None:
        return False, "no GH-GATEPROOF in this tree"
    from datetime import date
    got = [P.gate_problem(P.parse_mode("GH-GATEPROOF", m), date(2026, 12, 16)) for m in ("warn-until:2027-01-15", "block-new")]
    return all(got), "; ".join(str(g)[:90] for g in got)


def p_rollout_block_new_no_date():
    """3.3.1 F-07: PR-01 or PR-07 block-new without backlog_blocks_from is refused (strays warn for ever)."""
    from datetime import date
    got = [P.gate_problem(P.parse_mode(c, "block-new"), date(2026, 12, 16)) for c in ("PR-01", "PR-07")]
    return all("backlog_blocks_from" in g for g in got), "; ".join(str(g)[:90] or "(allowed)" for g in got)


def p_nuget_disabled_no_clear():
    """3.3.1 F-06: nuget.org switched off by key in disabledPackageSources, with no <clear />."""
    from harnesslib import guards as GD
    cfg = ('<configuration><packageSources><add key="local" value="./packages" /></packageSources>'
           '<disabledPackageSources><add key="nuget.org" value="true" /></disabledPackageSources></configuration>')
    out = GD.nuget_config_problems({"NuGet.Config": cfg})
    return bool(out) and "no vulnerability data" in out[0], "; ".join(out)[:150] or "not named"


def p_restore_config_file():
    """3.3.1 F-06: RestoreConfigFile points restore at a config whose name is not NuGet.Config."""
    from harnesslib import guards as GD
    props = "<Project><PropertyGroup><RestoreConfigFile>build/feeds.xml</RestoreConfigFile></PropertyGroup></Project>"
    out = GD.nuget_audit_problems({"Directory.Build.props": props}, set())
    return any("RestoreConfigFile" in o for o in out), "; ".join(out)[:150] or "not named"


def p_custom_fact_removed():
    """3.3.1 F-08: a security test under [MultiTenantFact] is deleted: the compare must see it go."""
    from harnesslib import scanners as SC
    base = "public class T { [MultiTenantFact] public void tenant_A_cannot_read_tenant_B() { } }"
    gone = SC.removed_tests(SC.test_names(base), SC.test_names("public class T { }"), set())
    return gone == ["T.tenant_A_cannot_read_tenant_B"], f"removed: {gone}"


def _alert(n, sev, ghsa):
    return {"number": n, "state": "open", "created_at": _ts(NOW - timedelta(days=40)),
            "updated_at": _ts(NOW - timedelta(days=1)), "security_advisory": {"severity": sev, "ghsa_id": ghsa,
                                                                            "cve_id": None, "identifiers": []},
            "security_vulnerability": {"severity": sev, "first_patched_version": {"identifier": "2.0.0"}},
            "dependency": {"package": {"name": "lib", "ecosystem": "nuget"}, "manifest_path": "src/A/A.csproj"}}


class Sup:
    def __init__(self, sid, finding, severity):
        self.id, self.finding, self.severity = sid, finding, severity


def _est07(severity):
    def get(path):
        return (200, [_alert(1, "critical", "GHSA-aaaa-bbbb-cccc")]) if "dependabot/alerts?state=open" in path else (200, [])
    return E.github_alerts(get, REPO, {}, NOW, {}, E.suppression_claims([Sup("S9", "GHSA-aaaa-bbbb-cccc", severity)]),
                           kev_json={"vulnerabilities": []}, kev_min_entries=0)


def p_est07_understated():
    """F-NEW-4 twin: an EST-07 entry saying low for a critical alert is not applied."""
    try:
        o = _est07("low")
    except Exception as exc:   # noqa: BLE001 - an older tree has no severity-aware claims
        return False, f"{type(exc).__name__}: {exc}"[:150]
    ok = (o.status, o.reason) == ("FAIL", "open_security_alerts") and "S9 says severity low" in (o.detail or "")
    return ok, f"{o.status}:{o.reason} {(o.detail or '')[:140]}"


def c_est07_matching():
    try:
        o = _est07("critical")
    except Exception as exc:   # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"[:150]
    return o.status == "PASS", f"{o.status}:{o.reason}"


def p_pr06sec_removal_no_approver():
    """A PR-06-SEC removal entry without approved_by is refused (the removal still blocks)."""
    import yaml
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "suppressions.yml"
        f.write_text(yaml.safe_dump({"version": 1, "suppressions": [{
            "id": "S1", "check": "PR-06-SEC", "finding": "UnauthenticatedRejectionTests.every_remote_method",
            "reason": "renamed", "owner": "[Dev lead]", "severity": "high", "created": "2026-12-10", "expires": "2026-12-30"}]}))
        try:
            s = P.load_suppressions(f, NOW.date())
        except Exception as exc:   # noqa: BLE001 - a refusal of the whole file also keeps the entry out
            return False, f"{type(exc).__name__}: {exc}"[:150]
        ok = not s.active and any("needs approved_by" in e for e in s.errors)
        return ok, f"active={[x.id for x in s.active]} errors={[e[:80] for e in s.errors]}"


PLANTS = [("N gateproof: skip-ci head with a fake Final verdict", p_skip_ci_fake),
          ("N gateproof: merged head with its gate run deleted", p_deleted_run),
          ("N gateproof: merged past a red Final verdict", p_red_merged),
          ("N gateproof: only a Draft verdict", p_draft_only),
          ("N gateproof: skip-ci squash commit on main", p_skip_ci_merge),
          ("N gateproof: push run on another branch or workflow", p_push_other_branch),
          ("N gateproof: job token plain push without a run", p_token_actor_push),
          ("N gateproof: API answers 500", p_api_500),
          ("Y gateproof: gate run made for another base branch", p_other_base_run),
          ("Y gateproof: pull request retargeted after its gate run", p_retargeted),
          ("Y gateproof: more than ten pages of closed pull requests", p_page_cap),
          ("N rollout GH-GATEPROOF warn-until or block-new", p_rollout_gateproof_warn),
          ("Y rollout PR-01 or PR-07 block-new without a date", p_rollout_block_new_no_date),
          ("Y NuGet.Config disables nuget.org without clear", p_nuget_disabled_no_clear),
          ("Y RestoreConfigFile in an MSBuild file", p_restore_config_file),
          ("Y security test under a custom Fact attribute removed", p_custom_fact_removed),
          ("N EST-07 suppression understates the alert", p_est07_understated),
          ("N PR-06-SEC removal entry without an approver", p_pr06sec_removal_no_approver)]
CONTROLS = [("control: N gateproof good repo passes", c_good_repo),
            ("control: Y gateproof quiet window passes", c_quiet_window),
            ("control: N EST-07 suppression at the alert's severity applies", c_est07_matching)]

bad = 0
for name, fn in PLANTS + CONTROLS:
    control = name.startswith("control:")
    try:
        ok, notes = fn()
        st = ("OK" if ok else "WRONG") if control else ("BLOCKED" if ok else "BYPASSED")
    except Exception as exc:   # a scenario that cannot run is ERROR, never a pass
        st, notes = "ERROR", f"{type(exc).__name__}: {exc}"[:200]
    bad += st not in ("OK", "BLOCKED")
    print(f"{name}\t{st}\t{notes}".replace("\n", " "), flush=True)
sys.exit(1 if bad else 0)
