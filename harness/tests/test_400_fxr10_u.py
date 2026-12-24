"""4.0.0-beta.5 FXR10 U: coverage exclusions, additive Dependabot jobs, HX-SHELLCHECK.

1. A locked list of paths (config/coverage-exclusions.yml, harness tree only) that are never a
   build-scope or ecosystem gap, applied only when the inventoried repo is the harness repo.
2. The tests and the drift check compare dependabot.yml with updates.yml, not a fixed job count, so
   an added entry with its job passes and one side alone fails.
3. HX-SHELLCHECK: ShellCheck (from the pinned actionlint image) on the shell files HX-COVERAGE counts,
   block-new against the base commit; the coverage detector counts it, and a step that runs only in the
   harness repo never counts as coverage for a product repo.

Coverage tests use synthetic repos and a synthetic harness tree (blind-test rule); only the shape
checks read the shipped config and workflows."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from harnesslib import agentpaths
from harnesslib import app as appcfg
from harnesslib import coverage as cov
from harnesslib import fullscan, policy, result, shellscan, updates as U
from harnesslib.policy import PolicyError

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
SHA = "0123456789abcdef0123456789abcdef01234567"
HX = "acme/harness"


def _w(root: Path, rel: str, text: str = "x\n") -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def _home(tmp_path: Path, exclusions: str | None = None, workflows: dict | None = None) -> Path:
    home = tmp_path / "hx" / "harness"
    (home / "config").mkdir(parents=True)
    shutil.copy(HARNESS / "config" / cov.CAPABILITIES_FILE, home / "config" / cov.CAPABILITIES_FILE)
    if exclusions is not None:
        _w(home, f"config/{cov.EXCLUSIONS_FILE}", exclusions)
    for name, text in (workflows or {}).items():
        _w(tmp_path / "hx", f".github/workflows/{name}", text)
    return home


EXCL = """version: 1
harness_repo:
  - path: "kit/templates/**"
    why: "copied by other repos"
  - path: "**/samples/**"
    why: "test input"
"""


def _repo(tmp_path: Path) -> Path:
    """A .NET repo with a template project outside its solution, a sample folder with an SDK pin, and
    shell scripts under the template folder."""
    repo = tmp_path / "app"
    _w(repo, "App.sln", 'Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "Api", "src\\Api\\Api.csproj", "{1}"\n')
    _w(repo, "src/Api/Api.csproj", "<Project />\n")
    _w(repo, "kit/templates/Smoke/Smoke.csproj", "<Project />\n")
    _w(repo, "kit/templates/Other.sln", "x\n")
    _w(repo, "tests/samples/global.json", '{"sdk": {"version": "10.0.100"}}\n')
    for i in range(3):
        _w(repo, f"kit/templates/run{i}.sh", "#!/bin/sh\necho hi\n")
    _w(repo, ".harness/app.yml", "version: 1\nsolution: App.sln\n")
    _w(repo, ".github/dependabot.yml", "version: 2\nupdates:\n  - package-ecosystem: nuget\n    directory: /\n")
    return repo


def _inv(repo: Path, home: Path, central: bool):
    app = appcfg.load(repo, config_dir=repo / ".harness")
    return cov.inventory(repo, home, app, harness_repo=HX, central=central)


def _by_area(rep, area: str) -> list[str]:
    return [g.identity for g in rep.gaps if g.area == area]


# ------------------------------------------------------------------------------- 1. exclusions


def test_excluded_paths_are_no_build_scope_or_ecosystem_gap_in_the_harness_repo(tmp_path):
    home = _home(tmp_path, EXCL)
    repo = _repo(tmp_path)
    product = _inv(repo, home, central=False)
    assert _by_area(product, "build-scope") == ["coverage:build-scope:kit-templates-other.sln:build",
                                                "coverage:build-scope:kit-templates-smoke-smoke.csproj:build"]
    assert "coverage:ecosystem:dotnet-sdk:dependabot" in _by_area(product, "ecosystem")
    central = _inv(repo, home, central=True)
    assert _by_area(central, "build-scope") == []
    assert [g for g in central.gaps if g.area == "ecosystem" and g.item == "dotnet-sdk"] == []
    # Every other area still reads the excluded paths: the shell files under the template folder.
    assert _by_area(central, "language") == _by_area(product, "language") == ["coverage:language:shell:code-scanning"]


def test_an_excluded_folder_leaves_the_rest_of_the_ecosystem_reported(tmp_path):
    home = _home(tmp_path, EXCL)
    repo = _repo(tmp_path)
    _w(repo, "tools/global.json", '{"sdk": {"version": "10.0.100"}}\n')
    g = next(g for g in _inv(repo, home, central=True).gaps if g.area == "ecosystem" and g.item == "dotnet-sdk")
    assert g.paths == ["tools/global.json"] and g.count == 1


def test_no_exclusions_file_excludes_nothing(tmp_path):
    home = _home(tmp_path, None)
    repo = _repo(tmp_path)
    assert _by_area(_inv(repo, home, central=True), "build-scope") == _by_area(_inv(repo, home, central=False), "build-scope")


@pytest.mark.parametrize("text, why", [
    ("version: 1\nharness_repo:\n  - path: a/**\n", "path and why"),
    ("version: 1\nharness_repo:\n  - path: a/**\n    why: x\n    owner: y\n", "path and why"),
    ("version: 1\nharness_repo: []\nall_repos: [a]\n", "exactly version"),
    ("version: 2\nharness_repo: []\n", "exactly version"),
    ("version: 1\nharness_repo:\n  - path: /etc/**\n    why: x\n", "repo-relative"),
    ("version: 1\nharness_repo:\n  - path: ../x/**\n    why: x\n", "repo-relative"),
    ("version: 1\nharness_repo:\n  - path: '**'\n    why: x\n", "repo-relative"),
    ("version: 1\nharness_repo: {a: b}\n", "must be a list"),
])
def test_the_exclusions_file_is_checked(tmp_path, text, why):
    home = _home(tmp_path, text)
    with pytest.raises(PolicyError, match=why):
        cov.load_exclusions(home)


def test_the_shipped_list_loads_and_is_agent_locked():
    pats = cov.load_exclusions(HARNESS)
    assert pats and all(isinstance(p, str) for p in pats)
    rel = f"harness/config/{cov.EXCLUSIONS_FILE}"
    assert agentpaths.is_locked(rel)
    guard = (HARNESS / "selfimprove" / "hooks" / "harness-guard.py").read_text()
    assert f'"{rel}"' in guard


def test_the_detector_passes_the_harness_repo_flag():
    src = (HARNESS / "lib" / "harnesslib" / "selfimprove" / "detect_coverage.py").read_text()
    assert "central=bool(ctx.is_harness_repo)" in src


# ---------------------------------------------------------------- 3a. shell coverage in workflows


def _gate(step_if: str, run: str) -> str:
    return ("on:\n  workflow_call: {}\njobs:\n  selftest:\n    runs-on: ubuntu-24.04\n    steps:\n"
            f"      - if: {step_if}\n        run: {run}\n")


CALLER = f"on: [pull_request]\njobs:\n  gate:\n    uses: {HX}/.github/workflows/g.yml@{SHA}\n"


def _shell_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "app"
    for i in range(3):
        _w(repo, f"scripts/s{i}.sh", "#!/bin/bash\necho hi\n")
    _w(repo, ".github/workflows/gate.yml", CALLER)
    return repo


@pytest.mark.parametrize("run", ['python -m harnesslib shellcheck --image "$ACTIONLINT_IMAGE"',
                                 'python -m harnesslib.fullscan cmd shellcheck --image "$ACTIONLINT_IMAGE"',
                                 "shellcheck scripts/*.sh"])
def test_a_shellcheck_run_covers_shell(tmp_path, run):
    home = _home(tmp_path, workflows={"g.yml": _gate("always()", run)})
    rep = cov.inventory(_shell_repo(tmp_path), home, None, harness_repo=HX)
    assert [g for g in rep.gaps if g.area == "language"] == []
    assert any(u.tool == "shellcheck" for u in rep.coverage.uses)


def test_a_harness_repo_only_step_is_no_coverage_for_a_product_repo(tmp_path):
    run = 'python -m harnesslib shellcheck --image "$ACTIONLINT_IMAGE"'
    home = _home(tmp_path, workflows={"g.yml": _gate("always() && env.HARNESS_CENTRAL == '1'", run)})
    repo = _shell_repo(tmp_path)
    product = cov.inventory(repo, home, None, harness_repo=HX)
    assert _by_area(product, "language") == ["coverage:language:shell:code-scanning"]
    central = cov.inventory(repo, home, None, harness_repo=HX, central=True)
    assert _by_area(central, "language") == []


def test_a_harness_repo_only_job_is_no_coverage_for_a_product_repo(tmp_path):
    wf = ("on:\n  workflow_call: {}\njobs:\n  selftest:\n    if: env.HARNESS_CENTRAL == \"1\"\n    runs-on: ubuntu-24.04\n"
          "    steps:\n      - run: shellcheck scripts/*.sh\n")
    home = _home(tmp_path, workflows={"g.yml": wf})
    rep = cov.inventory(_shell_repo(tmp_path), home, None, harness_repo=HX)
    assert _by_area(rep, "language") == ["coverage:language:shell:code-scanning"]


def test_the_gate_and_the_full_scan_run_it_in_the_harness_repo_only():
    gate = yaml.safe_load((ROOT / ".github/workflows/pr-gate.yml").read_text())
    steps = gate["jobs"]["selftest"]["steps"]
    names = [s.get("name", "") for s in steps]
    i = next(n for n, s in enumerate(steps) if "harnesslib shellcheck" in str(s.get("run", "")))
    assert "HARNESS_CENTRAL == '1'" in steps[i]["if"] and "pull_request.base.sha" in steps[i]["env"]["HARNESS_BASE_REF"]
    # Before the pull request's own tests run.
    assert i < names.index("Harness, advisory watch and repo-baseline tests")
    full = yaml.safe_load((ROOT / ".github/workflows/full-scan.yml").read_text())
    st = [s for s in full["jobs"]["repo"]["steps"] if "cmd shellcheck" in str(s.get("run", ""))]
    assert len(st) == 1 and "HARNESS_CENTRAL == '1'" in st[0]["if"]


def test_the_check_is_registered_central_and_block_new():
    reg = yaml.safe_load((HARNESS / "config" / "checks.yml").read_text())
    c = next(c for c in reg["workflows"]["pr-gate"]["checks"] if c["id"] == shellscan.CHECK_ID)
    assert c["requires"] == "central" and c["job"] == "selftest"
    roll = yaml.safe_load((HARNESS / "config" / "rollout.yml").read_text())
    assert roll["gates"][shellscan.CHECK_ID]["mode"] == "block-new"
    assert "backlog_blocks_from" not in roll["gates"][shellscan.CHECK_ID]
    assert shellscan.CHECK_ID in fullscan.EXPECTED and shellscan.CHECK_ID in fullscan.CENTRAL_ONLY


def test_a_product_full_scan_report_expects_no_shellcheck_result(tmp_path, monkeypatch):
    hints = fullscan.Hints(HARNESS / "config" / "fix-hints.yml")
    res = tmp_path / "results"
    res.mkdir()
    monkeypatch.setenv("HARNESS_CENTRAL", "0")
    _, statuses = fullscan.collect_findings(res, tmp_path / "f", tmp_path / "raw", hints, {}, {})
    assert shellscan.CHECK_ID not in statuses and statuses["PR-02"]["reason"] == "no_result"
    monkeypatch.setenv("HARNESS_CENTRAL", "1")
    _, statuses = fullscan.collect_findings(res, tmp_path / "f", tmp_path / "raw", hints, {}, {})
    assert statuses[shellscan.CHECK_ID]["reason"] == "no_result"


# ------------------------------------------------------------------------- 3b. HX-SHELLCHECK scan


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout.strip()


def _commit(repo: Path, msg: str) -> str:
    _git(repo, "add", "-A")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", msg)
    return _git(repo, "rev-parse", "HEAD")


class FakeShellcheck:
    """Stands in for `docker run ... shellcheck`: one SC2086 finding per line holding `$x` unquoted."""

    def __init__(self, code: int = 0, out: str | None = None):
        self.code, self.out, self.calls = code, out, []

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        mount = next(c for c in cmd if c.endswith(":/repo:ro")).rsplit(":/repo:ro", 1)[0]
        files = cmd[cmd.index("--") + 1:]
        comments = []
        for f in files:
            for n, line in enumerate((Path(mount) / f).read_text().splitlines(), 1):
                if "echo $x" in line:
                    comments.append({"file": f, "line": n, "code": 2086, "level": "warning", "message": "Double quote"})
        out = self.out if self.out is not None else json.dumps({"comments": comments})
        rc = self.code if self.code else (1 if comments else 0)
        return subprocess.CompletedProcess(cmd, rc, out, "boom" if self.code else "")


@pytest.fixture
def shrepo(tmp_path):
    repo = tmp_path / "r"
    _w(repo, "a.sh", "#!/bin/bash\necho $x\n")
    _w(repo, "b.sh", "#!/bin/bash\necho ok\n")
    _w(repo, "hooks/pre-push", "#!/bin/sh\necho ok\n")
    _git(repo, "init", "-q")
    return repo


def test_shell_files_are_the_ones_coverage_counts(shrepo):
    _commit(shrepo, "base")
    assert shellscan.shell_files(shrepo, HARNESS) == ["a.sh", "b.sh", "hooks/pre-push"]


def test_without_a_base_every_finding_is_backlog(shrepo):
    _commit(shrepo, "base")
    fake = FakeShellcheck()
    o = shellscan.scan(shrepo, HARNESS, "img@sha256:x", "", run=fake)
    assert (o.status, o.new_findings, o.backlog_findings) == ("FAIL", 0, 1)
    assert o.findings[0]["message"].startswith("(backlog) SC2086") and o.findings[0]["rule"] == "SC2086"
    cmd = fake.calls[0]
    assert cmd[:3] == ["docker", "run", "--rm"] and "--severity=info" in cmd and "--norc" in cmd
    assert cmd[cmd.index("--entrypoint") + 1] == "shellcheck" and "img@sha256:x" in cmd


def test_a_finding_the_pull_request_adds_is_new_and_a_moved_one_is_not(shrepo):
    base = _commit(shrepo, "base")
    _w(shrepo, "a.sh", "#!/bin/bash\n# a comment moves the old line down\necho $x\n")
    _w(shrepo, "b.sh", "#!/bin/bash\necho ok\necho $x\n")
    _w(shrepo, "c.sh", "#!/bin/bash\necho $x\n")
    _commit(shrepo, "head")
    o = shellscan.scan(shrepo, HARNESS, "img", base, run=FakeShellcheck())
    assert (o.status, o.new_findings, o.backlog_findings) == ("FAIL", 2, 1)
    new = sorted(f["file"] for f in o.findings if not f["message"].startswith("(backlog)"))
    assert new == ["b.sh", "c.sh"]


def test_a_disable_directive_the_pull_request_adds_is_a_new_finding(shrepo):
    base = _commit(shrepo, "base")
    _w(shrepo, "b.sh", "#!/bin/bash\n# shellcheck disable=SC2086\necho ok\n")
    _commit(shrepo, "head")
    o = shellscan.scan(shrepo, HARNESS, "img", base, run=FakeShellcheck())
    assert o.new_findings == 1 and any(f["rule"] == "SC-disable" and f["file"] == "b.sh" for f in o.findings)


def test_no_finding_is_a_pass(tmp_path):
    repo = tmp_path / "r"
    _w(repo, "a.sh", "#!/bin/bash\necho ok\n")
    _git(repo, "init", "-q")
    base = _commit(repo, "base")
    o = shellscan.scan(repo, HARNESS, "img", base, run=FakeShellcheck())
    assert (o.status, o.passed, o.total) == ("PASS", 1, 1)


@pytest.mark.parametrize("fake, why", [(FakeShellcheck(code=2), "exit 2"), (FakeShellcheck(out="not json"), "not JSON"),
                                       (FakeShellcheck(out="[]"), "no comments")])
def test_shellcheck_that_did_not_run_is_error(shrepo, fake, why):
    _commit(shrepo, "base")
    o = shellscan.scan(shrepo, HARNESS, "img", "", run=fake)
    assert o.status == "ERROR" and o.reason == "shellcheck_did_not_run" and why in o.detail


def test_a_base_that_is_not_in_the_checkout_is_error(shrepo):
    _commit(shrepo, "base")
    o = shellscan.scan(shrepo, HARNESS, "img", "f" * 40, run=FakeShellcheck())
    assert o.status == "ERROR" and "not in this checkout" in o.detail


def test_no_image_is_error(shrepo):
    assert shellscan.scan(shrepo, HARNESS, "", "", run=FakeShellcheck()).status == "ERROR"


def test_the_shipped_rollout_reads_it_as_block_new():
    assert policy.load_rollout(HARNESS / "config" / "rollout.yml").gate(shellscan.CHECK_ID).kind == "block-new"


# --------------------------------------------------------------------- 2. additive Dependabot jobs


DEPENDABOT = ROOT / ".github" / "dependabot.yml"
UPDATES = HARNESS / "config" / "updates.yml"


def _extra_pair(tmp_path: Path, entry: bool, job: bool) -> tuple[Path, Path]:
    d = yaml.safe_load(DEPENDABOT.read_text())
    u = yaml.safe_load(UPDATES.read_text())
    sched = dict(d["updates"][-1]["schedule"])
    if entry:
        d["updates"].append({"package-ecosystem": "docker", "directory": "/extra", "schedule": sched,
                             "cooldown": {"default-days": 7}, "open-pull-requests-limit": 5,
                             "groups": {"docker-extra-security": {"applies-to": "security-updates", "patterns": ["*"]},
                                        "docker-extra-minor-patch": {"applies-to": "version-updates",
                                                                     "update-types": ["minor", "patch"], "patterns": ["*"]},
                                        "docker-extra-major": {"applies-to": "version-updates", "update-types": ["major"],
                                                               "patterns": ["*"]}},
                             "labels": ["dependencies"]})
    if job:
        u["jobs"]["docker-extra"] = {"name": "Docker (extra)", "covers": "x", "kind": "harness", "ecosystem": "docker",
                                     "directories": ["/extra"], "auto_merge": "off"}
    dp, up = tmp_path / "dependabot.yml", tmp_path / "updates.yml"
    dp.write_text(yaml.safe_dump(d, sort_keys=False))
    up.write_text(yaml.safe_dump(u, sort_keys=False))
    return up, dp


def test_the_shipped_files_agree():
    assert U.sync_problems(UPDATES, DEPENDABOT) == []
    d = yaml.safe_load(DEPENDABOT.read_text())
    assert len(d["updates"]) == len(U.load_updates(UPDATES).jobs)
    assert any(x["package-ecosystem"] == "docker" and x.get("directory") == "/harness" for x in d["updates"])
    assert U.manifest_coverage(ROOT, DEPENDABOT) == []


def test_an_added_entry_with_its_job_passes(tmp_path):
    assert U.sync_problems(*_extra_pair(tmp_path, entry=True, job=True)) == []


@pytest.mark.parametrize("entry, job", [(True, False), (False, True)])
def test_one_side_alone_fails(tmp_path, entry, job):
    assert U.sync_problems(*_extra_pair(tmp_path, entry=entry, job=job))


def test_the_harness_image_is_a_manifest_the_drift_check_knows(tmp_path):
    _w(tmp_path, "harness/Dockerfile", "FROM scratch\n")
    dp = _w(tmp_path, ".github/dependabot.yml", "version: 2\nupdates: []\n")
    assert [p for p in U.manifest_coverage(tmp_path, dp) if p.startswith("harness/Dockerfile (docker)")]


# ------------------------------------------------------------------- review fixes (FXR10 U, round 2)


@pytest.mark.parametrize("directive", ["# shellcheck disable=SC2046",
                                       "# shellcheck shell=bash disable=SC2046,SC2068",
                                       "# shellcheck source=/dev/null disable=SC2046",
                                       "# shellcheck enable=all disable=SC2046",
                                       "#shellcheck   disable = SC2046"])
def test_every_form_of_a_disable_directive_is_seen(directive):
    assert shellscan._DISABLE.search(directive)


@pytest.mark.parametrize("line", ["# shellcheck shell=bash", "# shellcheck source=lib.sh", "# shellcheck enable=all",
                                  "echo disable=1"])
def test_directives_without_disable_are_not_findings(line):
    assert not shellscan._DISABLE.search(line)


def test_a_changed_directive_line_is_new(shrepo):
    _w(shrepo, "b.sh", "#!/bin/bash\n# shellcheck shell=bash\necho ok\n")
    base = _commit(shrepo, "base")
    _w(shrepo, "b.sh", "#!/bin/bash\n# shellcheck shell=bash disable=SC2046,SC2068\necho ok\n")
    _commit(shrepo, "head")
    o = shellscan.scan(shrepo, HARNESS, "img", base, run=FakeShellcheck())
    assert o.new_findings == 1 and [f["rule"] for f in o.findings if not f["message"].startswith("(backlog)")] == ["SC-disable"]


def test_an_existing_directive_moved_above_other_code_is_new(shrepo):
    _w(shrepo, "b.sh", "#!/bin/bash\n# shellcheck disable=SC2046\necho old\necho ok\n")
    base = _commit(shrepo, "base")
    _w(shrepo, "b.sh", "#!/bin/bash\necho old\n# shellcheck disable=SC2046\necho new\n")
    _commit(shrepo, "head")
    assert shellscan.scan(shrepo, HARNESS, "img", base, run=FakeShellcheck()).new_findings == 1


def test_an_unchanged_directive_stays_backlog(shrepo):
    _w(shrepo, "b.sh", "#!/bin/bash\n# shellcheck disable=SC2046\necho old\n")
    base = _commit(shrepo, "base")
    _w(shrepo, "c.sh", "#!/bin/bash\necho fine\n")
    _commit(shrepo, "head")
    o = shellscan.scan(shrepo, HARNESS, "img", base, run=FakeShellcheck())
    assert o.new_findings == 0 and o.backlog_findings == 2


def test_info_level_is_scanned_so_unquoted_variables_count():
    assert shellscan.SEVERITY == "info"


def test_shellscan_is_agent_locked_everywhere():
    rel = "harness/lib/harnesslib/shellscan.py"
    assert agentpaths.is_locked(rel)
    assert f'"{rel}"' in (HARNESS / "selfimprove" / "hooks" / "harness-guard.py").read_text()
    deny = json.loads((HARNESS / "selfimprove" / "hooks" / "claude-settings.json").read_text())
    assert f"Edit(./{rel})" in json.dumps(deny)


def test_an_added_disable_directive_is_an_inline_suppression_for_hx_botpr():
    from harnesslib import weaken
    out = []
    weaken._rule_inline("x.sh", "echo a\n", "# shellcheck shell=bash disable=SC2046\necho a\n", out)
    assert [w.rule for w in out] == ["inline_suppression_added"]


def test_the_fixture_globs_name_only_test_input_folders():
    pats = cov.load_exclusions(HARNESS)
    assert "harness/**/fixtures/**" not in pats
    assert not any(cov.glob_match("harness/lib/harnesslib/fixtures/x.csproj", p) for p in pats)
    assert any(cov.glob_match("harness/tests/fixtures/a/App.csproj", p) for p in pats)


def test_an_agent_cannot_add_a_manifest_under_an_excluded_path(tmp_path):
    from harnesslib import botpr
    home = _home(tmp_path, EXCL)
    f = botpr.excluded_manifest_problem
    assert f("kit/templates/New/New.csproj", None, "<Project />", True, home)
    assert f("tests/samples/x/package.json", None, "{}", True, home)
    assert f("kit/templates/Other.sln", None, "x", True, home)
    # Not a manifest, an edit of an existing file, outside the paths, or a product repo: allowed here.
    assert not f("kit/templates/readme.txt", None, "x", True, home)
    assert not f("kit/templates/Smoke/Smoke.csproj", "<Project />", "<Project a='1' />", True, home)
    assert not f("src/New/New.csproj", None, "<Project />", True, home)
    assert not f("kit/templates/New/New.csproj", None, "<Project />", False, home)


def test_the_guard_runs_in_the_core_path_rules():
    src = (HARNESS / "lib" / "harnesslib" / "botpr.py").read_text()
    core = src[src.index("def _core("):]
    assert "excluded_manifest_problem(rel, base_t, head_t, harness_repo)" in core[:core.index("for rel, base_t, head_t in in_category")]


def test_the_full_scan_repo_job_pulls_actionlint_in_the_harness_repo_only():
    from harnesslib import versions as V
    images = HARNESS / "images"
    base = "ghcr.io/o/h/scanners"
    assert V.image_sources(images, base, "repo") == []
    assert [r[0] for r in V.image_sources(images, base, "repo", central=True)] == ["ACTIONLINT_IMAGE"]


def test_a_docker_job_with_only_from_scratch_has_nothing_to_update(tmp_path):
    jobs = U.load_updates(UPDATES).jobs
    dh = next(j for j in jobs if j.id == "docker-harness")
    assert U.nothing_to_update(ROOT, dh)
    assert not U.nothing_to_update(ROOT, next(j for j in jobs if j.id == "docker-scanners"))
    assert not U.nothing_to_update(ROOT, next(j for j in jobs if j.id == "pip-harness"))
    # A base image added later: there is something to update, so a run is expected again.
    _w(tmp_path, "harness/Dockerfile", "FROM alpine:3.20@sha256:" + "a" * 64 + " AS b\nFROM scratch\n")
    assert not U.nothing_to_update(tmp_path, dh)
    _w(tmp_path, "harness/Dockerfile", "FROM --platform=linux/amd64 scratch\n")
    assert U.nothing_to_update(tmp_path, dh)


def test_hx_versions_does_not_fail_a_job_with_nothing_to_update():
    from harnesslib import versions as V
    from datetime import datetime, timezone
    upd = U.load_updates(UPDATES)
    now = datetime(2026, 12, 24, 1, 0, tzinfo=timezone.utc)
    idle = {"docker-harness"}
    rows = {r["id"]: r for r in V._job_rows(upd, [], "", [], "", now, {}, {}, None, idle)}
    assert rows["docker-harness"]["state"] == "NOT_TRACKED" and "nothing to update" in rows["docker-harness"]["note"]
    assert rows["docker-scanners"]["state"] == "FAIL"          # no run for a job with something to update still fails
    failed = [{"path": "dynamic/dependabot/dependabot-updates", "conclusion": "failure", "created_at": "2026-12-23T06:00:00Z",
               "display_title": "docker in /harness - Update #9"}]
    rows = {r["id"]: r for r in V._job_rows(upd, failed, "", [], "", now, {}, {}, None, idle)}
    assert rows["docker-harness"]["state"] == "FAIL"           # a run that exists and failed is not hidden


def test_setup_job_sees_harness_central_before_it_picks_images():
    # image-sources runs inside setup-job.sh; the central-only actionlint pull needs HARNESS_CENTRAL there.
    wf = (ROOT / ".github" / "workflows" / "full-scan.yml").read_text()
    assert 'HARNESS_CENTRAL="$central" bash "$home/bin/setup-job.sh"' in wf
