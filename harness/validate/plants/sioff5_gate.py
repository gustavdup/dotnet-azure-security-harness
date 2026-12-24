#!/usr/bin/env python3
"""4.0.0-beta.5 SI-off PR-5 plants: HX-BOTPR past GitHub's 250-commit cap (G3, GATE-9) and PR-07-DOCKER
on Dockerfiles and compose files (C2), run against a harness tree's own code.

  sioff5_gate.py --tree <checkout>

A fake read-only GitHub answers the commit listings; the Dockerfile scan reads a Checkov report shaped
like the pinned Checkov's. Prints `name<TAB>status<TAB>why`. A plant is BLOCKED when the tree catches it
and BYPASSED when it does not. A control is OK when the tree keeps the outcome it must keep. No network.
"""
import argparse
import json
import sys
import tempfile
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
COMPARE = f"/repos/{REPO}/compare/{BASE_REF}...{HEAD}"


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
                           "base": {"ref": BASE_REF, "sha": "b" * 40}}}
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


def c_clean_long_person_pr():
    """Control: a person's clean 300-commit pull request is a person's (it used to be an agent's by the cap)."""
    cls, why = classify(*big_pr(300))
    return cls == "person", "; ".join(why)[:200]


# ------------------------------------------------------------------ PR-07-DOCKER


def scan(compose: str = "", checkov_failed=(), dockerfiles=("app/Dockerfile",)):
    from harnesslib import containerscan as C
    with tempfile.TemporaryDirectory(prefix="sioff5-") as d:
        d = Path(d)
        composes = []
        if compose:
            (d / "docker-compose.yml").write_text(compose)
            composes = ["docker-compose.yml"]
        rep = d / "dockerfile.json"
        rep.write_text(json.dumps({"check_type": "dockerfile", "summary": {"passed": 1, "failed": len(checkov_failed),
                                                                          "parsing_errors": 0},
                                   "results": {"passed_checks": [{"check_id": "CKV_DOCKER_1", "file_path": "/app/Dockerfile"}],
                                               "failed_checks": [{"check_id": c, "file_path": "/app/Dockerfile",
                                                                  "file_line_range": [1, 1], "check_name": "n"}
                                                                 for c in checkov_failed]}}))
        r = C.run(d, list(dockerfiles), composes, rep if dockerfiles else None)
        return r.status, r.detail


def p_compose_privileged_socket():
    st, detail = scan("services:\n  a:\n    image: app:1\n    privileged: true\n"
                      "    volumes: ['/var/run/docker.sock:/var/run/docker.sock']\n")
    return st == "FAIL" and "COMPOSE-PRIVILEGED" in detail and "COMPOSE-DOCKER-SOCKET" in detail, detail[:200]


def p_compose_host_network():
    st, detail = scan("services:\n  a:\n    image: app:1\n    network_mode: host\n", dockerfiles=())
    return st == "FAIL" and "COMPOSE-HOST-NAMESPACE" in detail, detail[:200]


def p_dockerfile_checkov_finding():
    st, detail = scan(checkov_failed=("CKV_DOCKER_3",))
    return st == "FAIL" and "CKV_DOCKER_3" in detail, detail[:200]


def p_dockerfile_not_scanned():
    st, detail = scan(dockerfiles=("app/Dockerfile", "svc/Dockerfile-dev"))
    return st == "FAIL" and "DOCKERFILE-NOT-SCANNED" in detail, detail[:200]


def p_warns_before_the_date_then_blocks():
    """An older rollout.yml that does not list PR-07-DOCKER: warn first, block from the date."""
    from datetime import date
    from harnesslib import policy
    r = policy.Rollout.__new__(policy.Rollout)
    r.gates, r.default, r.agent_added = {}, policy.Gate("default", "block"), {}
    g = policy.Rollout.gate(r, "PR-07-DOCKER")
    ok = g.kind == "warn-until" and g.in_warn_mode(date(2027, 1, 5)) and not g.in_warn_mode(date(2027, 2, 18))
    return ok, g.mode_text


def c_clean_container_files():
    st, detail = scan("services:\n  a:\n    image: ghcr.io/acme/a:1.2\n    volumes: ['./d:/d:ro']\n")
    return st == "PASS", detail[:200]


PLANTS = [("sioff5 botpr: agent commit past the 250-commit cap", p_agent_commit_past_the_cap),
          ("sioff5 botpr: compare API short of the commit count", p_short_compare_fails_closed),
          ("sioff5 docker: compose privileged with the Docker socket", p_compose_privileged_socket),
          ("sioff5 docker: compose on the host network", p_compose_host_network),
          ("sioff5 docker: Dockerfile Checkov finding", p_dockerfile_checkov_finding),
          ("sioff5 docker: Dockerfile Checkov does not scan", p_dockerfile_not_scanned),
          ("sioff5 docker: unlisted in rollout.yml warns then blocks", p_warns_before_the_date_then_blocks)]
CONTROLS = [("control: sioff5 botpr clean 300-commit person pull request", c_clean_long_person_pr),
            ("control: sioff5 docker clean Dockerfile and compose file", c_clean_container_files)]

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
