#!/usr/bin/env python3
"""4.0.0-beta.5 SI-off PR-3 plants: GH-GATEPROOF with two pull requests on one head (TODO 41) and on
a hotfix head (TODO 42), run against a harness tree's own code.

  sioff3_gateproof.py --tree <checkout>

A fake GitHub answers the check's listings. Prints `name<TAB>status<TAB>why`. A plant is BLOCKED when
the tree gives the right outcome (for TODO 42: the right PASS, no false FAIL) and BYPASSED when it
does not. A control is OK when the tree keeps the outcome it must keep. No network.
"""
import argparse
import sys
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--tree", required=True)
tree = Path(ap.parse_args().tree).resolve()
sys.path[:0] = [str(tree / "harness/lib")]
NOW = datetime(2026, 12, 16, 3, 0, tzinfo=timezone.utc)
MERGED = NOW - timedelta(hours=5)
REPO = "plant/app"
REF = "hotfix/x"

from harnesslib import gateproof as G  # noqa: E402


def _ts(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


def pull(num, base, opened, closed=None, merged=None, ref=REF, owner="plant"):
    return {"number": num, "head": {"sha": "h7", "ref": ref, "label": f"{owner}:{ref}", "repo": {"full_name": f"{owner}/app"}},
            "base": {"ref": base}, "created_at": _ts(opened), "closed_at": _ts(closed), "merged_at": _ts(merged),
            "merge_commit_sha": "m7" if merged else None, "updated_at": _ts((closed or opened) + timedelta(minutes=1))}


def gate_run(rid, created, ref=REF, repo=REPO, prs=()):
    return {"id": rid, "head_sha": "h7", "event": "pull_request", "path": ".github/workflows/pr-gate.yml",
            "status": "completed", "head_branch": ref, "head_repository": {"full_name": repo}, "run_attempt": 1,
            "created_at": _ts(created), "pull_requests": [{"number": n, "base": {"ref": b}} for n, b in prs]}


def verdict(name="Final verdict", conclusion="success"):
    return [{"name": "harness / Build", "conclusion": "success"}, {"name": name, "conclusion": conclusion}]


class Gh:
    """get_page fake: the merged pull request #7 (hotfix/x into main), other pull requests from heads,
    the gate runs of h7 (and the push run of m7) and their jobs."""

    def __init__(self, others=(), runs=(), jobs=None):
        self.merged = pull(7, "main", MERGED - timedelta(days=1), MERGED, MERGED)
        self.others, self.runs, self.jobs = list(others), list(runs), jobs or {}

    def __call__(self, path):
        if path == f"/repos/{REPO}":
            return 200, {"default_branch": "main"}, None
        if path.startswith(f"/repos/{REPO}/pulls?"):
            q = urllib.parse.parse_qs(path.split("?", 1)[1])
            if "head" in q:
                return 200, [p for p in [self.merged, *self.others] if p["head"]["label"] == q["head"][0]], None
            return 200, [self.merged], None
        if path.startswith(f"/repos/{REPO}/activity?"):
            return 200, [{"after": "m7", "activity_type": "pr_merge", "timestamp": _ts(MERGED), "actor": {"login": "octo"}}], None
        if "/issues/" in path and "/events?" in path:
            return 200, getattr(self, "events", {}).get(int(path.split("/issues/")[1].split("/")[0]), []), None
        if "/jobs?" in path:
            return 200, {"jobs": self.jobs.get(int(path.split("/runs/")[1].split("/")[0]), [])}, None
        if path.startswith(f"/repos/{REPO}/actions/runs?"):
            q = urllib.parse.parse_qs(path.split("?", 1)[1])
            push = {"id": 99, "head_sha": "m7", "event": "push", "path": ".github/workflows/pr-gate.yml", "status": "completed",
                    "head_branch": "main", "head_repository": {"full_name": REPO}, "run_attempt": 1}
            if q.get("head_sha") == ["h7"]:
                return 200, {"workflow_runs": [r for r in self.runs if r["event"] == q["event"][0]]}, None
            return 200, {"workflow_runs": [push]}, None
        return 404, None, None


def outcome(gh):
    o = G.check(gh, REPO, NOW)
    return o, f"{o.status}:{o.reason} {(o.detail or '')[:150]}"


T = MERGED - timedelta(hours=10)   # the real gate run of #7


def p_closed_sibling_fake():
    """TODO 41: #7's real run is red. #8, from the same head into an unprotected branch whose pr-gate.yml
    is a fake, posts a green "Final verdict" on the same commit, and is closed before the nightly. Its
    run is the newer one and lists no pull request any more."""
    gh = Gh(others=[pull(8, "evil", T + timedelta(hours=1), closed=T + timedelta(hours=3))],
            runs=[gate_run(1, T), gate_run(3, T + timedelta(hours=1))], jobs={1: verdict(conclusion="failure"), 3: verdict()})
    o, why = outcome(gh)
    return (o.status, o.reason) == ("FAIL", "final_verdict_not_from_gate") and "#8 into evil" in (o.detail or ""), why


def p_other_head_same_commit():
    """TODO 41: the fake run comes from another branch (or a fork's branch of the same name) pushed at the
    same commit, with its pull request into evil closed before the nightly. Only #7's own head counts."""
    bad = []
    for ref, repo in (("evil-copy", REPO), (REF, "fork/app")):
        gh = Gh(runs=[gate_run(1, T), gate_run(3, T + timedelta(hours=1), ref=ref, repo=repo)],
                jobs={1: verdict(conclusion="failure"), 3: verdict()})
        o, why = outcome(gh)
        if (o.status, o.reason) != ("FAIL", "final_verdict_not_from_gate"):
            bad.append(f"{ref} in {repo}: {why}")
    return not bad, "; ".join(bad) or "FAIL final_verdict_not_from_gate for another branch and for a fork"


def p_closed_sibling_runs_later():
    """TODO 41: #8 into evil was opened and closed before #7's last run; a later event on the closed #8
    (closed, labeled, edited) starts its fake workflow, whose green "Final verdict" is the newest run."""
    gh = Gh(others=[pull(8, "evil", T - timedelta(hours=2), closed=T - timedelta(hours=1))],
            runs=[gate_run(1, T), gate_run(3, T + timedelta(hours=1))], jobs={1: verdict(conclusion="failure"), 3: verdict()})
    o, why = outcome(gh)
    return (o.status, o.reason) == ("FAIL", "final_verdict_not_from_gate") and "#8 into evil" in (o.detail or ""), why


def p_sibling_retargeted_back_to_main():
    """TODO 41: #8 from the same head was moved to evil, ran its fake there, was moved back to main and
    closed: it now reads base main."""
    gh = Gh(others=[pull(8, "main", T - timedelta(hours=2), closed=T + timedelta(hours=2))],
            runs=[gate_run(1, T), gate_run(3, T + timedelta(hours=1))], jobs={1: verdict(conclusion="failure"), 3: verdict()})
    gh.events = {8: [{"event": "base_ref_changed", "created_at": _ts(T + timedelta(minutes=30))},
                     {"event": "base_ref_changed", "created_at": _ts(T + timedelta(hours=1, minutes=30))}]}
    o, why = outcome(gh)
    return (o.status, o.reason) == ("FAIL", "final_verdict_not_from_gate") and "#8 into main" in (o.detail or ""), why


def p_hotfix_open_develop_pr():
    """TODO 42: hotfix/x was merged into main with a real green gate run. The pull request from the same
    head into develop (#9) was opened after that run and is still open, so GitHub lists #9 on #7's run
    too. Its own run ("Branch verdict") is newer. The right outcome is PASS, not a false FAIL."""
    gh = Gh(others=[pull(9, "develop", T + timedelta(hours=1))],
            runs=[gate_run(1, T, prs=[(9, "develop")]), gate_run(3, T + timedelta(hours=1), prs=[(9, "develop")])],
            jobs={1: verdict(), 3: verdict("Branch verdict")})
    o, why = outcome(gh)
    return (o.status, o.reason) == ("PASS", "ok"), why


def c_sibling_after_the_real_run():
    """Control for TODO 41: #8 into evil was opened only after #7's real green run (its own run is a light
    check); the green verdict cannot be #8's, so PASS."""
    gh = Gh(others=[pull(8, "evil", T + timedelta(hours=1), closed=T + timedelta(hours=2))],
            runs=[gate_run(1, T), gate_run(3, T + timedelta(hours=1))], jobs={1: verdict(), 3: verdict("Draft verdict")})
    o, why = outcome(gh)
    return (o.status, o.reason) == ("PASS", "ok"), why


def c_open_sibling_fake():
    """Control for TODO 42: the attack twin of the hotfix head. #8 into evil stays open, so both runs list
    #8 and not #7; the newer one is #8's fake green "Final verdict". Reading pull_requests as the hotfix
    fix does must not let it through: still FAIL."""
    gh = Gh(others=[pull(8, "evil", T - timedelta(hours=1))],
            runs=[gate_run(1, T, prs=[(8, "evil")]), gate_run(3, T + timedelta(hours=1), prs=[(8, "evil")])],
            jobs={1: verdict(conclusion="failure"), 3: verdict()})
    o, why = outcome(gh)
    return (o.status, o.reason) == ("FAIL", "final_verdict_not_from_gate"), why


PLANTS = [("sioff3 gateproof: fake Final verdict from a closed pull request on the same head", p_closed_sibling_fake),
          ("sioff3 gateproof: fake Final verdict from another branch or fork at the same commit", p_other_head_same_commit),
          ("sioff3 gateproof: fake Final verdict from a closed pull request on a later event", p_closed_sibling_runs_later),
          ("sioff3 gateproof: fake Final verdict from a pull request moved back to main", p_sibling_retargeted_back_to_main),
          ("sioff3 gateproof: hotfix head with an open pull request into develop", p_hotfix_open_develop_pr)]
CONTROLS = [("control: sioff3 gateproof pull request on the same head opened after the real run", c_sibling_after_the_real_run),
            ("control: sioff3 gateproof fake Final verdict from an open pull request on the same head", c_open_sibling_fake)]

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
