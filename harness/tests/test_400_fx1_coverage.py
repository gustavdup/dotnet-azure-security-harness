"""4.0.0 FX1: HX-COVERAGE in a product repo reads the harness workflows it calls from the harness
image (/harness/workflows), so a private harness repo needs no extra access; with no readable copy it
is ERROR harness_workflows_unreadable with the fix in the detail (skip is not pass). Synthetic repos
and a made-up harness tree in the image layout (no .github beside it)."""
from __future__ import annotations

import argparse
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
import yaml

from harnesslib import coverage as cov
from harnesslib import result

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
WF = ROOT / ".github" / "workflows"
SHA = "0123456789abcdef0123456789abcdef01234567"
HX = "acme/harness"
GATE = f"""on:
  workflow_call: {{}}
jobs:
  scan:
    runs-on: ubuntu-24.04
    steps:
      - uses: github/codeql-action/init@{SHA}
        with: {{languages: csharp}}
      - uses: actions/dependency-review-action@{SHA}
"""
CALLER = f"on: [pull_request]\njobs:\n  gate:\n    uses: {HX}/.github/workflows/sec-gate.yml@{SHA}\n"


def _w(root: Path, rel: str, text: str = "x\n") -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


@pytest.fixture
def image(tmp_path):
    """A harness tree as the image holds it: /harness with SOURCE and workflows/, nothing beside it."""
    home = tmp_path / "runner-temp" / "harness"
    (home / "config").mkdir(parents=True)
    shutil.copy(HARNESS / "config" / cov.CAPABILITIES_FILE, home / "config")
    (home / "SOURCE").write_text(HX + "\n")
    (home / "VERSION").write_text("4.0.0\n")
    _w(home, "workflows/sec-gate.yml", GATE)
    return home


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "app"
    for i in range(3):
        _w(r, f"src/C{i}.cs", f"class C{i} {{}}\n")
    _w(r, ".github/workflows/gate.yml", CALLER)
    _w(r, ".github/dependabot.yml", "version: 2\nupdates:\n  - {package-ecosystem: github-actions, directory: /}\n")
    return r


def _main(repo, home, monkeypatch, **env):
    monkeypatch.setenv("HARNESS_HOME", str(home))
    monkeypatch.setenv("HARNESS_RESULTS_DIR", str(repo.parent / "results"))
    monkeypatch.delenv("HARNESS_SETTINGS_DIR", raising=False)
    for k in ("HARNESS_WORKFLOWS_DIR", cov.CHECKOUT_ENV):
        monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    rc = cov.main(argparse.Namespace(out="", repo_root=str(repo)))
    return rc, result.read(result.path_for(repo.parent / "results", cov.CHECK_ID))


def test_the_image_layout_gives_a_complete_inventory(image, repo, monkeypatch):
    assert not (image.parent / ".github").exists()
    rep = cov.inventory(repo, image, harness_repo=HX)
    assert not rep.coverage.incomplete and rep.coverage.harness_dirs == [str(image / "workflows")]
    rc, r = _main(repo, image, monkeypatch)
    assert rc == 0 and r.status == "PASS"


def test_no_readable_harness_workflows_is_an_error_that_names_the_fix(image, repo, monkeypatch):
    shutil.rmtree(image / "workflows")
    rc, r = _main(repo, image, monkeypatch, **{cov.CHECKOUT_ENV: "failure"})
    assert rc == 2 and r.status == "ERROR" and r.reason == cov.HARNESS_UNREADABLE
    assert r.detail.startswith("Fix: pin a harness release whose image ships workflows/")
    assert "BASELINE_TOKEN" in r.detail and f"Contents: read on {HX}" in r.detail
    assert f"The checkout of {HX} failed" in r.detail and "sec-gate.yml" in r.detail
    # Never a pass and never quiet: an ERROR row blocks the nightly's verdict whatever the rollout mode.
    from datetime import date
    from harnesslib import aggregate
    from harnesslib import policy as P
    c = P.load_registry(HARNESS / "config" / "checks.yml").find(cov.CHECK_ID)
    assert not c.optional
    assert aggregate._classify(r, c, None, date(2026, 12, 22), {})[0] == "ERROR"


def test_the_fallback_checkout_is_read_when_the_image_has_none(image, repo, monkeypatch, tmp_path):
    shutil.rmtree(image / "workflows")
    co = tmp_path / "harness-out" / "harness-workflows" / ".github" / "workflows"
    _w(co, "sec-gate.yml", GATE)
    rc, r = _main(repo, image, monkeypatch, HARNESS_WORKFLOWS_DIR=str(co), **{cov.CHECKOUT_ENV: "success"})
    assert rc == 0 and r.status == "PASS"


def test_one_missing_workflow_in_a_readable_folder_stays_inventory_incomplete(image, repo, monkeypatch):
    _w(repo, ".github/workflows/more.yml", CALLER.replace("sec-gate.yml", "other.yml"))
    rc, r = _main(repo, image, monkeypatch)
    assert rc == 2 and r.reason == "inventory_incomplete" and "other.yml" in r.detail


def test_detail_fits_the_result_line_with_the_fix_first():
    d = cov.harness_unreadable_detail([f"wf{i}.yml" for i in range(20)], "some-owner/some-harness", "failure")
    assert d.index("Fix:") == 0 and d.index("failed") < 300 and "ESTATE_READER_TOKEN" in d[:300]


# ------------------------------------------------------------------ the image build ships them


def _shim(bindir: Path, log: Path) -> None:
    """A docker that records the build context's workflows/ listing and fakes a pushed digest."""
    bindir.mkdir(parents=True, exist_ok=True)
    d = bindir / "docker"
    d.write_text(f"""#!/usr/bin/env bash
case "$1" in
  build) ctx="${{@: -1}}"; ls "$ctx/workflows" > "{log}"; test -f "$ctx/SOURCE" && echo SOURCE >> "{log}";;
  inspect) echo "ghcr.io/acme/harness@sha256:{'a' * 64}";;
  login) cat >/dev/null;;
esac
exit 0
""")
    d.chmod(d.stat().st_mode | stat.S_IEXEC)


def _step(path: Path, job: str, name_start: str) -> dict:
    wf = yaml.safe_load(path.read_text())
    return next(s for s in wf["jobs"][job]["steps"] if str(s.get("name", "")).startswith(name_start))


@pytest.mark.parametrize("path,job,name", [(WF / "release.yml", "build", "Build and push under the staging tag"),
                                           (WF / "gate.yml", "build", "Build and check the image")])
def test_the_image_build_ships_this_commits_workflows(tmp_path, path, job, name):
    work = tmp_path / "work"
    _w(work, "harness/VERSION", "4.0.0\n")
    _w(work, "harness/Dockerfile", "FROM scratch\n")
    _w(work, ".github/workflows/a.yml", "on: push\n")
    _w(work, ".github/workflows/b.yml", "on: push\n")
    _w(work, "harness/bin/image-tree-check.sh", "exit 0\n")      # SEC10-2's image check, a stand-in here
    log = tmp_path / "ctx.txt"
    _shim(tmp_path / "bin", log)
    env = {"PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}", "GITHUB_REPOSITORY": "acme/harness", "GITHUB_SHA": SHA,
           "GITHUB_ACTOR": "x", "GH_TOKEN": "t", "VERSION": "4.0.0", "SHA": SHA, "GITHUB_OUTPUT": str(tmp_path / "out"),
           "GITHUB_STEP_SUMMARY": str(tmp_path / "sum"), "TMPDIR": str(tmp_path)}
    # ${X,,} (lower case) needs bash 4; the runner has it, a developer's macOS bash may not.
    script = _step(path, job, name)["run"].replace("${GITHUB_REPOSITORY,,}", "acme/harness")
    subprocess.run(["bash", "-e", "-c", script], cwd=work, env=env, check=True,
                   capture_output=True, text=True)
    assert log.read_text().split() == ["a.yml", "b.yml", "SOURCE"]
    assert not (work / "harness" / "workflows").exists()      # built from a copy; the checkout is untouched


def test_the_release_verifies_the_image_workflows_match():
    steps = yaml.safe_load((WF / "release.yml").read_text())["jobs"]["build"]["steps"]
    run = next(s["run"] for s in steps if 'docker cp "$cid:/harness"' in str(s.get("run", "")))
    assert 'cmp -s "$f" "$RUNNER_TEMP/harness/workflows/${f##*/}"' in run


# ------------------------------------------------------------------ the nightly


def _estate():
    return yaml.safe_load((WF / "repo-nightly.yml").read_text())["jobs"]["estate"]


def test_the_nightly_checks_out_only_when_the_image_lacks_them_with_the_reader_token(tmp_path):
    steps = _estate()["steps"]
    ids = [s.get("id") for s in steps]
    home, co = steps[ids.index("hxhome")], steps[ids.index("hxwf")]
    assert ids.index("hxhome") < ids.index("hxwf")
    assert co["with"]["token"] == "${{ secrets.ESTATE_READER_TOKEN || secrets.BASELINE_TOKEN || github.token }}"
    assert co["with"]["persist-credentials"] is False
    covstep = next(s for s in steps if "harnesslib coverage" in str(s.get("run", "")))
    assert covstep["env"][cov.CHECKOUT_ENV] == "${{ steps.hxwf.outcome }}"
    for has in (True, False):
        h = tmp_path / f"h{has}"
        (h / "workflows" if has else h).mkdir(parents=True)
        out = tmp_path / f"out{has}"
        subprocess.run(["bash", "-e", "-c", home["run"]], env={"PATH": os.environ["PATH"], "HARNESS_HOME": str(h),
                                                               "GITHUB_OUTPUT": str(out)}, check=True)
        assert out.read_text().strip() == f"has={'true' if has else 'false'}"
