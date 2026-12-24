"""SI-off readiness PR-5 (C2): PR-07-DOCKER, Dockerfiles and compose files in product repos."""
from __future__ import annotations

import json
import subprocess
from datetime import date
from pathlib import Path

import pytest
import yaml

from harnesslib import containerscan as C
from harnesslib import policy, result

ROOT = Path(__file__).resolve().parents[2]


# ------------------------------------------------------------------ what is scanned


def test_targets_find_every_container_file_and_skip_vendored_and_the_harness_tree():
    files = ["Dockerfile", "src/api/Dockerfile.prod", "svc/Dockerfile-dev", "svc/web.Dockerfile",
             "docker-compose.yml", "deploy/docker-compose.override.yaml", "compose.yaml", "ops/compose.prod.yml",
             "node_modules/x/Dockerfile", "src/vendor/compose.yml", "harness/Dockerfile",
             "docs/Dockerfile.md", "app/Dockerfile.dockerignore", "README.md", "src/composer.json", "my-compose.yml"]
    docker, compose = C.targets(files, ("harness/",))
    assert docker == ["Dockerfile", "src/api/Dockerfile.prod", "svc/Dockerfile-dev", "svc/web.Dockerfile"]
    assert compose == ["compose.yaml", "deploy/docker-compose.override.yaml", "docker-compose.yml", "my-compose.yml",
                       "ops/compose.prod.yml"]
    assert C.targets(["harness/Dockerfile"], ())[0] == ["harness/Dockerfile"]     # a product repo's harness/ folder counts


# Review of #349, MF1: every name `docker build -f` is commonly given, in any case, is listed.
@pytest.mark.parametrize("name", ["dockerfile", "DOCKERFILE", "app.dockerfile", "web.Dockerfile", "Dockerfile_prod",
                                  "dockerfile-dev", "Dockerfile.prod", "Containerfile", "containerfile", "Containerfile.prod",
                                  "Containerfile_ci", "app.containerfile", "src/x/DockerFile"])
def test_every_dockerfile_name_any_case_is_listed(name):
    assert C.is_dockerfile(name) and C.targets([name])[0] == [name]


@pytest.mark.parametrize("name", ["Dockerfile.dockerignore", "dockerfile.md", "Dockerfile.txt", ".dockerignore",
                                  "dockerfiles/readme", "mydockerfile"])
def test_files_that_are_not_dockerfiles_are_not_listed(name):
    assert not C.is_dockerfile(name)


def test_a_listed_name_checkov_does_not_read_is_a_finding(tmp_path):
    """The pinned Checkov reads Dockerfile, dockerfile and *.dockerfile, not Containerfile or Dockerfile_*
    (checked live): those are DOCKERFILE-NOT-SCANNED findings, never silently skipped."""
    report = tmp_path / "r.json"
    report.write_text(json.dumps({"check_type": "dockerfile", "summary": {"passed": 1, "parsing_errors": 0},
                                  "results": {"passed_checks": [{"file_path": "/app.dockerfile"}], "failed_checks": []}}))
    found, _, err = C.checkov_findings(report, ["Containerfile", "Dockerfile_prod", "app.dockerfile"])
    assert err == "" and sorted(f.file for f in found if f.rule == C.NOT_SCANNED) == ["Containerfile", "Dockerfile_prod"]


# Review of #349, S1: compose files under other names.
@pytest.mark.parametrize("name", ["deploy/app-compose.yml", "podman-compose.yml", "docker-compose.yml.dist",
                                  "compose.example.yaml", "stack.yml", "docker-stack.yaml", "x/Compose.YML"])
def test_odd_compose_names_are_listed(name):
    assert C.targets([name])[1] == [name]


def test_a_compose_file_by_content_under_any_name(tmp_path):
    (tmp_path / "compose").mkdir()
    (tmp_path / "compose/prod.yml").write_text("services:\n  app:\n    image: foo:latest\n")
    (tmp_path / "values.yml").write_text("services:\n  enabled: true\n")           # no service mapping
    (tmp_path / "broken.yml").write_text("services: [\n")                         # does not parse: not a compose file
    (tmp_path / "ci.yml").write_text("jobs:\n  a:\n    services:\n      db:\n        image: x:1\n")
    files = ["compose/prod.yml", "values.yml", "broken.yml", "ci.yml"]
    assert C.targets(files, (), tmp_path)[1] == ["compose/prod.yml"]
    assert C.targets(files)[1] == []                                              # without root: names only
    rep = C.run(tmp_path, [], ["compose/prod.yml"], None)
    assert rep.status == "FAIL" and [f.rule for f in rep.findings] == ["COMPOSE-IMAGE-LATEST"]


# Review of #349, MF2: YAML merge keys cannot hide a setting.
MERGED = """\
x-base: &base
  privileged: true
  volumes:
    - /var/run/docker.sock:/var/run/docker.sock
x-caps: &caps
  cap_add: [SYS_ADMIN]
services:
  app:
    <<: *base
    image: foo:1
  both:
    <<: [*base, *caps]
    image: foo:1
"""


def test_privileged_and_the_docker_socket_behind_a_merge_key_are_found():
    got = sorted((f.rule, f.message.split(":")[0]) for f in C.compose_findings("c.yml", MERGED))
    assert got == [("COMPOSE-CAP-ADD", "service both"), ("COMPOSE-DOCKER-SOCKET", "service app"),
                   ("COMPOSE-DOCKER-SOCKET", "service both"), ("COMPOSE-PRIVILEGED", "service app"),
                   ("COMPOSE-PRIVILEGED", "service both")]


def test_an_explicit_key_after_a_merge_wins():
    text = "x: &b\n  privileged: true\nservices:\n  app:\n    <<: *b\n    privileged: false\n    image: foo:1\n"
    assert C.compose_findings("c.yml", text) == []


def test_a_merge_of_the_services_mapping_itself_is_resolved():
    text = "x: &svcs\n  app:\n    privileged: true\n    image: foo:1\nservices:\n  <<: *svcs\n"
    assert [f.rule for f in C.compose_findings("c.yml", text)] == ["COMPOSE-PRIVILEGED"]


def test_a_bad_merge_value_is_unreadable_never_a_pass():
    assert [f.rule for f in C.compose_findings("c.yml", "services:\n  a:\n    <<: 3\n")] == [C.UNREADABLE]


# ------------------------------------------------------------------ compose rules


BAD = """\
services:
  api:
    image: nginx
    privileged: true
    network_mode: host
    cap_add: [NET_BIND_SERVICE, SYS_ADMIN]
    security_opt:
      - seccomp:unconfined
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - type: bind
        source: /etc
        target: /host-etc
      - ./data:/data
  db:
    image: postgres:latest
    pid: host
  ok:
    image: ghcr.io/acme/app:1.2.3
  pinned:
    image: redis@sha256:aaaa
  templated:
    image: ${REGISTRY}/app
"""


def test_each_compose_rule_fires_on_its_line():
    got = {(f.rule, f.line) for f in C.compose_findings("docker-compose.yml", BAD)}
    assert got == {("COMPOSE-IMAGE-LATEST", 3), ("COMPOSE-PRIVILEGED", 4), ("COMPOSE-HOST-NAMESPACE", 5),
                   ("COMPOSE-CAP-ADD", 6), ("COMPOSE-UNCONFINED", 8), ("COMPOSE-DOCKER-SOCKET", 10),
                   ("COMPOSE-HOST-ROOT", 11), ("COMPOSE-IMAGE-LATEST", 16), ("COMPOSE-HOST-NAMESPACE", 17)}


def test_a_clean_compose_file_has_no_finding():
    clean = "services:\n  web:\n    image: ghcr.io/acme/web:2.0\n    ports: ['8080:80']\n    volumes: ['./a:/a:ro']\n"
    assert C.compose_findings("compose.yaml", clean) == []


def test_invalid_yaml_is_a_finding_never_a_pass():
    f = C.compose_findings("compose.yaml", "services:\n  web: [\n")
    assert [x.rule for x in f] == [C.UNREADABLE]


# ------------------------------------------------------------------ Checkov's report


def checkov_report(tmp_path, failed=(), passed=("app/Dockerfile",), skipped=(), errors=0):
    rep = {"check_type": "dockerfile",
           "summary": {"passed": len(passed), "failed": len(failed), "skipped": len(skipped), "parsing_errors": errors},
           "results": {"passed_checks": [{"check_id": "CKV_DOCKER_1", "file_path": "/" + p} for p in passed],
                       "failed_checks": [{"check_id": c, "file_path": "/" + p, "file_line_range": [1, 1], "check_name": "n"}
                                         for c, p in failed],
                       "skipped_checks": [{"check_id": c, "file_path": "/" + p, "file_line_range": [2, 2]} for c, p in skipped]}}
    path = tmp_path / "dockerfile.json"
    path.write_text(json.dumps(rep))
    return path


def test_checkov_failures_skips_and_unscanned_dockerfiles_are_findings(tmp_path):
    rep = checkov_report(tmp_path, failed=[("CKV_DOCKER_3", "app/Dockerfile")], skipped=[("CKV_DOCKER_2", "app/Dockerfile")])
    r = C.run(tmp_path, ["app/Dockerfile", "svc/Dockerfile.empty"], [], rep)
    assert r.status == "FAIL"
    assert {(f.rule, f.file) for f in r.findings} == {("CKV_DOCKER_3", "app/Dockerfile"), ("CKV_DOCKER_2", "app/Dockerfile"),
                                                      (C.NOT_SCANNED, "svc/Dockerfile.empty")}


@pytest.mark.parametrize("case", ["missing", "unreadable", "parse-errors"])
def test_no_usable_report_is_an_error(tmp_path, case):
    rep = None
    if case == "unreadable":
        rep = tmp_path / "r.json"
        rep.write_text("{not json")
    elif case == "parse-errors":
        rep = checkov_report(tmp_path, errors=1)
    assert C.run(tmp_path, ["app/Dockerfile"], [], rep).status == "ERROR"


def test_nothing_to_scan_is_not_configured(tmp_path):
    r = C.run(tmp_path, [], [], None)
    assert r.status == "NOT_RUN"
    out = C.write(r, tmp_path / "res", tmp_path / "find")
    assert out.status == "NOT_RUN" and out.not_configured


def test_a_clean_repo_passes(tmp_path):
    (tmp_path / "compose.yaml").write_text("services:\n  web:\n    image: web:1\n")
    r = C.run(tmp_path, ["app/Dockerfile"], ["compose.yaml"], checkov_report(tmp_path))
    assert r.status == "PASS", r.detail


def test_suppressions_by_rule_or_rule_and_path(tmp_path):
    (tmp_path / "compose.yaml").write_text("services:\n  web:\n    image: web\n    privileged: true\n")
    sup = [policy.Suppression("S1", C.CHECK_ID, "COMPOSE-PRIVILEGED:compose.yaml", "r", "o", date(2027, 1, 30)),
           policy.Suppression("S2", C.CHECK_ID, "COMPOSE-IMAGE-LATEST", "r", "o", date(2027, 1, 30)),
           policy.Suppression("S3", "PR-07", "CKV_DOCKER_3", "r", "o", date(2027, 1, 30))]
    rep = checkov_report(tmp_path, failed=[("CKV_DOCKER_3", "app/Dockerfile")])
    r = C.run(tmp_path, ["app/Dockerfile"], ["compose.yaml"], rep, sup)
    assert [f.rule for f in r.findings] == ["CKV_DOCKER_3"]          # a PR-07 entry does not cover it
    assert len(r.suppressed) == 2


# ------------------------------------------------------------------ the result and the main command


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True,
                   env={"GIT_CONFIG_NOSYSTEM": "1", "HOME": str(repo), "PATH": "/usr/bin:/bin"})


def test_main_lists_and_records(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "Dockerfile").write_text("FROM alpine:3.20\n")
    (repo / "docker-compose.yml").write_text("services:\n  a:\n    image: alpine\n    privileged: true\n")
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    monkeypatch.setenv("HARNESS_REPO_ROOT", str(repo))
    monkeypatch.delenv("HARNESS_CENTRAL", raising=False)
    monkeypatch.setenv("HARNESS_SETTINGS_DIR", str(tmp_path / "settings"))
    (tmp_path / "settings").mkdir()
    res = tmp_path / "res"
    monkeypatch.setenv("HARNESS_RESULTS_DIR", str(res))
    monkeypatch.setenv("HARNESS_FINDINGS_DIR", str(tmp_path / "find"))
    import argparse
    lst = tmp_path / "list.txt"
    assert C.main(argparse.Namespace(list=str(lst), report="")) == 0
    assert lst.read_text() == "app/Dockerfile\n"
    rep = checkov_report(tmp_path, passed=("app/Dockerfile",))
    assert C.main(argparse.Namespace(list="", report=str(rep))) == 0
    r = result.read(result.path_for(res, C.CHECK_ID))
    assert r.status == "FAIL" and "COMPOSE-PRIVILEGED" in r.detail


# ------------------------------------------------------------------ registration and rollout


def test_registered_in_the_iac_job_and_optional():
    reg = yaml.safe_load((ROOT / "harness/config/checks.yml").read_text())
    entry = [c for c in reg["workflows"]["pr-gate"]["checks"] if c["id"] == C.CHECK_ID] if "workflows" in reg else None
    if entry is None:   # the registry's own shape
        entry = [c for w in reg.values() if isinstance(w, dict) for c in (w.get("checks") or []) if c.get("id") == C.CHECK_ID]
    assert len(entry) == 1 and entry[0]["job"] == "iac" and entry[0]["optional"] is True


@pytest.mark.parametrize("rel", ["harness/config/rollout.yml", "harness/templates/settings/rollout.yml"])
def test_rollout_warns_first_for_8_weeks(rel):
    gates = yaml.safe_load((ROOT / rel).read_text())["gates"]
    assert gates[C.CHECK_ID]["mode"] == f"warn-until:{C.WARN_UNTIL.isoformat()}"
    assert (C.WARN_UNTIL - date(2026, 12, 24)).days == 56


def test_an_older_rollout_yml_that_does_not_list_it_warns_until_the_date():
    assert policy.UNLISTED_DATED[C.CHECK_ID][0] == C.WARN_UNTIL
    r = policy.Rollout.__new__(policy.Rollout)
    r.gates, r.default, r.agent_added = {}, policy.Gate("default", "block"), {}
    g = policy.Rollout.gate(r, C.CHECK_ID)
    assert g.kind == "warn-until" and g.until == C.WARN_UNTIL
    assert g.in_warn_mode(date(2027, 2, 17)) and not g.in_warn_mode(date(2027, 2, 18))


def test_suppressions_for_the_check_are_applied_not_refused():
    assert C.CHECK_ID in policy.APPLIED


@pytest.mark.parametrize("wf", ["pr-gate.yml", "full-scan.yml"])
def test_the_workflows_run_it_with_the_pinned_checkov_image_outside_the_infra_scope(wf):
    text = (ROOT / ".github/workflows" / wf).read_text()
    job = yaml.safe_load(text)["jobs"]["iac"]
    starts = " ".join(s.get("run", "") for s in job["steps"] if s.get("name") == "Start results")
    assert C.CHECK_ID in starts
    step = [s for s in job["steps"] if C.CHECK_ID in str(s.get("name"))]
    assert len(step) == 1 and step[0]["if"] == "always()"
    run = step[0]["run"]
    assert '"$CHECKOV_IMAGE"' in run and "--framework dockerfile" in run and "container-scan --report" in run
    assert "docker run --rm --network none " in run          # review of #349, S3: Checkov needs no network
