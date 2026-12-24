#!/usr/bin/env python3
"""4.0.0-beta.5 SI-off PR-5 plants: HX-BOTPR on a person's pull request past GitHub's 250-commit cap
(G3, GATE-9), run against a harness tree's own code.

  sioff5_botpr.py --tree <checkout>

A fake read-only GitHub answers the commit listings. Prints `name<TAB>status<TAB>why`. A plant is BLOCKED when the tree catches it
and BYPASSED when it does not. A control is OK when the tree keeps the outcome it must keep. No network.
"""
import argparse
import sys
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--tree", required=True)
tree = Path(ap.parse_args().tree).resolve()
sys.path[:0] = [str(tree / "harness/lib")]

from harnesslib import prclass  # noqa: E402
from harnesslib.selfimprove.gh import GitHubError  # noqa: E402

REPO = "plant/app"
HEAD = "a" * 40
BASE_REF = "main-dev"
AGENT = "plant-agent[bot]"
BASE = "b" * 40
COMPARE = f"/repos/{REPO}/compare/{BASE}...{HEAD}"


class Gh:
    def __init__(self, routes):
        self.routes = routes

    def request(self, method, path, body=None, params=None, headers=None):
        if method.upper() != "GET":
            raise AssertionError("never writes")
        r = self.routes.get(path)
        if r is None:
            raise GitHubError(404, "not found", path)
        if isinstance(r, Exception):
            raise r
        return r(dict(params or {})) if callable(r) else r


def commit(i, author="alice"):
    return {"sha": f"{i + 1:040x}", "author": {"login": author}, "committer": {"login": "web-flow"},
            "commit": {"verification": {"verified": True}}}


def big_pr(n, agent_at=None, compare_upto=None, total=None):
    every = [commit(i, AGENT if i == agent_at else "alice") for i in range(n)]
    every[-1]["sha"] = HEAD                                    # GitHub's list ends at the head commit
    shown = every if compare_upto is None else every[:compare_upto]

    def listing(params):
        page, per = int(params.get("page", 1)), int(params.get("per_page", 100))
        return every[:250][(page - 1) * per: page * per]

    def compare(params):
        page, per = int(params.get("page", 1)), int(params.get("per_page", 100))
        return {"total_commits": len(every) if total is None else total, "commits": shown[(page - 1) * per: page * per]}

    gh = Gh({f"/repos/{REPO}/pulls/7/commits": listing, COMPARE: compare,
             f"/repos/{REPO}/rules/branches/fix/long": [{"type": "deletion"}]})
    ev = {"repository": {"full_name": REPO, "default_branch": "main"},
          "pull_request": {"number": 7, "commits": n, "user": {"login": "alice", "type": "User"},
                           "head": {"ref": "fix/long", "sha": HEAD, "repo": {"full_name": REPO}},
                           "base": {"ref": BASE_REF, "sha": BASE}}}
    return gh, ev


def classify(gh, ev):
    import os
    os.environ["HARNESS_AGENT_LOGINS"] = AGENT
    return prclass.classify(ev, gh)


def p_agent_commit_past_the_cap():
    """A person's 300-commit pull request with an agent's commit at 280: the old read saw 250 and missed it."""
    cls, why = classify(*big_pr(300, agent_at=279))
    return cls == "agent" and any("agent as author or committer" in w for w in why), "; ".join(why)[:200]


def p_short_compare_fails_closed():
    """The compare API stops at 250 of 300: never judged on part of the list."""
    gh, ev = big_pr(300, agent_at=279, compare_upto=250, total=300)
    try:
        got = prclass.commits(gh, REPO, 7, ev)
    except Exception as exc:  # noqa: BLE001 - fail closed is the right answer
        return "cap" in str(exc), str(exc)[:200]
    return False, f"returned {len(got)} commits"


def p_duplicates_at_the_right_length():
    """The compare pages shift (a base that moved mid-read): the agent's commit is gone and another is
    there twice, at the length total_commits says. Never judged on that list."""
    gh, ev = big_pr(300, agent_at=150)
    every = gh.routes[COMPARE]({"page": 1, "per_page": 300})["commits"]
    shifted = every[:150] + [every[149]] + every[151:]
    gh.routes[COMPARE] = lambda p: {"total_commits": 300, "commits": shifted[(int(p.get("page", 1)) - 1) * int(p.get("per_page", 100)):
                                                                            int(p.get("page", 1)) * int(p.get("per_page", 100))]}
    gh.routes[f"/repos/{REPO}/compare/{BASE_REF}...{HEAD}"] = gh.routes[COMPARE]   # an older tree reads the branch
    cls, why = classify(gh, ev)
    return cls == "agent" and any("could not be read" in w for w in why), "; ".join(why)[:200]


def p_head_moved_under_the_cap():
    """The event is for head A, the author force-pushed B: pulls/{n}/commits lists B's commits."""
    gh, ev = big_pr(3)
    ev["pull_request"]["head"]["sha"] = "e" * 40
    try:
        got = prclass.commits(gh, REPO, 7, ev)
    except Exception as exc:  # noqa: BLE001 - fail closed is the right answer
        return "head moved" in str(exc), str(exc)[:200]
    return False, f"returned {len(got)} commits of another head"


def c_clean_long_person_pr():
    """Control: a person's clean 300-commit pull request is a person's (it used to be an agent's by the cap)."""
    cls, why = classify(*big_pr(300))
    return cls == "person", "; ".join(why)[:200]


PLANTS = [("sioff5 botpr: agent commit past the 250-commit cap", p_agent_commit_past_the_cap),
          ("sioff5 botpr: compare API short of the commit count", p_short_compare_fails_closed),
          ("sioff5 botpr: compare pages shifted, duplicates at the right length", p_duplicates_at_the_right_length),
          ("sioff5 botpr: head moved under the cap", p_head_moved_under_the_cap)]
CONTROLS = [("control: sioff5 botpr clean 300-commit person pull request", c_clean_long_person_pr)]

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
