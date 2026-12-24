#!/usr/bin/env python3
"""4.0.0-beta.5 SI-off PR-5b plants: PR-07-DOCKER on Dockerfiles and compose files (C2), run against a
harness tree's own code (the HX-BOTPR plants are in sioff5_botpr.py).

  sioff5_gate.py --tree <checkout>

The Dockerfile scan reads a Checkov report shaped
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


def _found(names, contents):
    """targets() over a repo holding these files, then run() with a report that scans app/Dockerfile."""
    from harnesslib import containerscan as C
    with tempfile.TemporaryDirectory(prefix="sioff5-") as d:
        d = Path(d)
        for n, t in contents.items():
            (d / n).parent.mkdir(parents=True, exist_ok=True)
            (d / n).write_text(t)
        try:
            docker, compose = C.targets(names, (), d)
        except TypeError:                       # an older tree: names only
            docker, compose = C.targets(names, ())
        rep = d / "dockerfile.json"
        rep.write_text(json.dumps({"check_type": "dockerfile", "summary": {"passed": 1, "parsing_errors": 0},
                                   "results": {"passed_checks": [{"check_id": "CKV_DOCKER_1", "file_path": "/app/Dockerfile"}],
                                               "failed_checks": []}}))
        r = C.run(d, docker, compose, rep if docker else None)
        return r.status, r.detail


def p_containerfile_hidden_by_name():
    """Review of #349 MF1: a Containerfile (or dockerfile in lower case) builds with `docker build -f`."""
    names = ["app/Dockerfile", "app/Containerfile", "svc/dockerfile.prod"]
    st, detail = _found(names, {n: "FROM alpine\nUSER root\n" for n in names})
    return st == "FAIL" and "app/Containerfile" in detail and "svc/dockerfile.prod" in detail, detail[:200]


def p_compose_privileged_behind_a_merge_key():
    """Review of #349 MF2: `<<: *base` must not hide privileged mode or the Docker socket."""
    st, detail = scan("x-base: &base\n  privileged: true\n  volumes: ['/var/run/docker.sock:/var/run/docker.sock']\n"
                      "services:\n  a:\n    <<: *base\n    image: app:1\n", dockerfiles=())
    return st == "FAIL" and "COMPOSE-PRIVILEGED" in detail and "COMPOSE-DOCKER-SOCKET" in detail, detail[:200]


def p_compose_under_another_name():
    """Review of #349 S1: `docker compose -f compose/prod.yml` reads a compose file of any name."""
    names = ["app/Dockerfile", "compose/prod.yml"]
    st, detail = _found(names, {"app/Dockerfile": "FROM alpine\n",
                                "compose/prod.yml": "services:\n  a:\n    image: app:1\n    privileged: true\n"})
    return st == "FAIL" and "COMPOSE-PRIVILEGED" in detail, detail[:200]


def c_clean_container_files():
    st, detail = scan("services:\n  a:\n    image: ghcr.io/acme/a:1.2\n    volumes: ['./d:/d:ro']\n")
    return st == "PASS", detail[:200]


PLANTS = [("sioff5 docker: compose privileged with the Docker socket", p_compose_privileged_socket),
          ("sioff5 docker: compose on the host network", p_compose_host_network),
          ("sioff5 docker: Dockerfile Checkov finding", p_dockerfile_checkov_finding),
          ("sioff5 docker: Dockerfile Checkov does not scan", p_dockerfile_not_scanned),
          ("sioff5 docker: unlisted in rollout.yml warns then blocks", p_warns_before_the_date_then_blocks),
          ("sioff5 docker: Containerfile and lower-case dockerfile hidden by name", p_containerfile_hidden_by_name),
          ("sioff5 docker: compose privileged behind a YAML merge key", p_compose_privileged_behind_a_merge_key),
          ("sioff5 docker: compose file under another name", p_compose_under_another_name)]
CONTROLS = [("control: sioff5 docker clean Dockerfile and compose file", c_clean_container_files)]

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
