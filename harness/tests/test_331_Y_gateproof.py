"""3.3.1 group Y (final review): GH-GATEPROOF on a quiet night (F-02), a gate run made for another
base branch or before a retarget (F-03), and the page cap (F-05)."""
from datetime import timedelta

import pytest

from harnesslib import gateproof as G
from test_331_N_gateproof import Gh, NOW, REPO, _ts, final, good_repo, pr, run


# --------------------------------------------------------------------------- F-02 quiet window


def test_a_quiet_window_passes_one_of_one():
    o = G.check(Gh(), REPO, NOW)
    assert (o.status, o.reason, o.passed, o.total) == ("PASS", "ok", 1, 1)
    assert "nothing merged into or pushed to main in the last 2 days" in o.detail


def test_a_quiet_window_writes_a_pass_through_result_finish(tmp_path, monkeypatch):
    # The bug lived in result.finish: a PASS of 0 of 0 was rewritten to FAIL pass_refused_total_zero.
    from harnesslib import __main__ as M
    from harnesslib import result as RS
    monkeypatch.setenv("GITHUB_REPOSITORY", REPO)
    monkeypatch.setattr(M, "RESULTS", tmp_path / "results")
    monkeypatch.setattr(M, "FINDINGS", tmp_path / "findings")
    gh = Gh()
    monkeypatch.setattr(M, "gh_get_page", lambda p, token_from=None: gh(p))
    assert G.main([]) == 0
    r = RS.read(RS.path_for(tmp_path / "results", G.CHECK_ID))
    assert (r.status, r.reason, r.passed, r.total) == ("PASS", "ok", 1, 1)


def test_result_finish_still_refuses_a_pass_of_zero_for_other_checks(tmp_path):
    from harnesslib import result as RS
    r = RS.finish(tmp_path, "PR-01", "PASS", "ok", 0, 0)
    assert (r.status, r.reason) == ("FAIL", "pass_refused_total_zero")


def test_a_quiet_window_with_an_unreadable_listing_is_still_error():
    gh = Gh()
    gh.fail = "/activity?"
    assert G.check(gh, REPO, NOW).status == "ERROR"


# --------------------------------------------------------------------------- F-03 another base branch


def test_a_run_whose_pull_request_targets_another_branch_is_not_the_gate():
    gh = good_repo()
    fake = run(9, "h7", "pull_request", branch="feature")
    fake["pull_requests"] = [{"number": 7, "base": {"ref": "evil"}, "head": {"sha": "h7"}}]
    gh.runs["h7"] = [fake]
    gh.jobs = {9: final()}
    o = G.check(gh, REPO, NOW)
    assert (o.status, o.reason) == ("FAIL", "final_verdict_not_from_gate")
    assert "made for another base branch" in o.detail


def test_a_run_whose_pull_request_targets_main_counts():
    gh = good_repo()
    gh.runs["h7"][0]["pull_requests"] = [{"number": 7, "base": {"ref": "main"}, "head": {"sha": "h7"}}]
    assert G.check(gh, REPO, NOW).status == "PASS"


def _retargeted(event_after_run: bool):
    gh = good_repo()
    created = NOW - timedelta(hours=8)
    gh.runs["h7"][0]["created_at"] = _ts(created)
    moved = created + (timedelta(minutes=10) if event_after_run else -timedelta(minutes=10))
    gh.events = {7: [{"event": "labeled", "created_at": _ts(created)},
                     {"event": "base_ref_changed", "created_at": _ts(moved)}]}
    return gh


def test_a_base_change_after_the_newest_gate_run_fails():
    # The run (empty pull_requests after the merge) was made while the pull request targeted another
    # branch, whose workflow file nobody protects; the retarget to main starts no run.
    o = G.check(_retargeted(True), REPO, NOW)
    assert (o.status, o.reason) == ("FAIL", "final_verdict_not_from_gate")
    assert "#7 head h7" in o.detail and "retargeted" in o.detail


def test_a_base_change_before_the_gate_run_passes():
    assert G.check(_retargeted(False), REPO, NOW).status == "PASS"


def test_a_run_after_the_retarget_counts_even_with_an_older_fake():
    gh = _retargeted(True)
    real = run(11, "h7", "pull_request")
    real["created_at"] = _ts(NOW - timedelta(hours=6))
    gh.runs["h7"].append(real)
    gh.jobs = {1: final(), 11: final()}
    assert G.check(gh, REPO, NOW).status == "PASS"


def test_a_run_without_a_creation_time_after_a_retarget_does_not_count():
    gh = _retargeted(True)
    del gh.runs["h7"][0]["created_at"]
    assert G.check(gh, REPO, NOW).status == "FAIL"


def test_unreadable_pull_request_events_are_error():
    gh = good_repo()
    gh.fail = "/issues/7/events?"
    assert (G.check(gh, REPO, NOW).status) == "ERROR"


# --------------------------------------------------------------------------- F-05 page cap


def test_more_than_max_pages_of_closed_pull_requests_is_error_naming_the_cap():
    class Paged(Gh):
        def __call__(self, path):
            if "/pulls?" in path:
                n = int(path.rsplit("&page=", 1)[1]) if "&page=" in path else 1
                old = [pr(1000 + n * 100 + i, f"x{n}{i}", f"mx{n}{i}", merged=NOW - timedelta(days=30)) for i in range(100)]
                for p in old:
                    p["updated_at"] = _ts(NOW - timedelta(hours=1))
                if n <= G.MAX_PAGES:
                    return 200, old, f"/repos/{REPO}/pulls?state=closed&page={n + 1}"
                return 200, [pr(7, "h7", "m7")], None
            return super().__call__(path)
    o = G.check(Paged(), REPO, NOW)
    assert (o.status, o.reason) == ("ERROR", "github_api_error")
    assert f"more than {G.MAX_PAGES} pages" in o.detail


@pytest.mark.parametrize("pages", [1, 3])
def test_a_list_that_ends_within_the_cap_is_read_whole(pages):
    def get(path):
        n = int(path.rsplit("&page=", 1)[1]) if "&page=" in path else 1
        return 200, [{"n": n}], (f"/x?a=1&page={n + 1}" if n < pages else None)
    assert [i["n"] for i in G._pages(get, "/x?a=1")] == list(range(1, pages + 1))


def test_a_caller_that_stops_early_never_hits_the_cap():
    def get(path):
        n = int(path.rsplit("&page=", 1)[1]) if "&page=" in path else 1
        return 200, [{"n": n}], f"/x?a=1&page={n + 1}"     # endless
    got = []
    for i in G._pages(get, "/x?a=1"):
        got.append(i["n"])
        if len(got) == 2:
            break
    assert got == [1, 2]


# --------------------------------------------------------------------------- D19c live drill (F-03)

import os  # noqa: E402
import re  # noqa: E402
import subprocess  # noqa: E402
from pathlib import Path  # noqa: E402

LIVE = Path(__file__).resolve().parents[1] / "validate" / "live"


def test_every_d19c_change_step_is_in_the_confirm_once_plan():
    t = (LIVE / "drills.sh").read_text()
    d19c = t.split("\nd19c() {", 1)[1].split("\n}\n", 1)[0]
    assert "\n  d19c\n}" in t.split("\nd19() {", 1)[1], "d19 runs d19c"
    whys = re.findall(r'rw "([^"]+)"', d19c)
    assert len(whys) == 4, whys
    plan = t.split("  if selected D19; then\n", 1)[1].split("\n  fi\n", 1)[0]
    script = f'''
        set -u; . "{LIVE}/common.sh"; STAMP=202601010000; REPO=o/app; selected() {{ return 0; }}
        {plan}
        pr=12
        for w in "push drill/base-c-$STAMP to $REPO (its pr-gate.yml is a one-job fake Final verdict)" \\
                 "push drill/retarget-c-$STAMP to $REPO (a harmless change)" \\
                 "open a drill pull request from drill/retarget-c-$STAMP into drill/base-c-$STAMP on $REPO" \\
                 "retarget drill pull request #$pr to main"; do
          plan_covers "$w" || {{ echo "NOT COVERED: $w"; exit 1; }}
        done
        plan_covers "push drill/base-c-$STAMP to other/repo (its pr-gate.yml is a one-job fake Final verdict)" && {{ echo other; exit 1; }}
        exit 0'''
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env={**os.environ, "LOG": os.devnull})
    assert r.returncode == 0, r.stdout + r.stderr
    # The code's whys are the texts checked above (with the code's variables).
    assert [w.replace("$base", "drill/base-c-$STAMP").replace("$b ", "drill/retarget-c-$STAMP ") for w in whys] == [
        "push drill/base-c-$STAMP to $REPO (its pr-gate.yml is a one-job fake Final verdict)",
        "push drill/retarget-c-$STAMP to $REPO (a harmless change)",
        "open a drill pull request from drill/retarget-c-$STAMP into drill/base-c-$STAMP on $REPO",
        "retarget drill pull request #$pr to main"]
    # The fake base branch is cleaned up with the other drill branches, and its gate is a pr-gate.yml.
    assert 'echo "$base" >> "$LOG.branches"' in d19c and '.github/workflows/pr-gate.yml' in d19c


def test_d19c_dry_run_describes_the_retarget():
    r = subprocess.run(["bash", str(LIVE / "drills.sh"), "--repo", "o/app", "--only", "D19"], capture_output=True, text=True,
                       env={**os.environ, "LOG": os.devnull}, timeout=60)
    assert "WOULD (c) push drill/base-c-" in r.stderr and "retarget the pull request to main" in r.stderr
