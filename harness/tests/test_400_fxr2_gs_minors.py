"""4.0.0 FXR2-GS minors: GATE-16 (a release needs six pinned workflows, self-improve included) and
SETUPREL2-5 (pull request comment links of a beta point into the harness at its tag)."""
from __future__ import annotations

import re

from test_fix330_C_releasecheck import REF, Api, git, outcomes, repo, run_verify  # noqa: F401

from harnesslib import doclinks
from harnesslib import releasecheck as R


def test_a_release_whose_self_improve_workflow_lost_its_pin_line_fails(repo):  # noqa: F811
    assert R.MIN_PINNED == 9 and R.min_pinned("4.0.0") == R.min_pinned("4.0.0-beta.7") == 9   # beta (4.0.0-beta.7)
    assert R.min_pinned("4.0.0-beta.5") == R.min_pinned("4.0.0-beta.6") == 8   # pin-check (FR12-3), integrity (SM6)
    assert R.min_pinned("4.0.0-beta.2") == R.min_pinned("4.0.0-beta.4") == 6
    assert R.min_pinned("3.4.3") == 5      # older releases (still checked by HX-RELEASE) had five
    wf = repo / ".github" / "workflows" / "self-improve.yml"
    wf.write_text(wf.read_text().replace(" # harness-image\n", "\n"))
    git(repo, "commit", "-qam", "lose the pin line")
    x = git(repo, "rev-parse", "main")
    # A release commit made by hand (pin-image.sh would refuse five): the five marked lines pinned.
    for f in (repo / ".github" / "workflows").glob("*.yml"):
        t = f.read_text()
        f.write_text(re.sub(r"(?m)^  HARNESS_IMAGE: .* # harness-image$", f"  HARNESS_IMAGE: '{REF}' # harness-image", t))
    git(repo, "commit", "-qam", "Release v4.0.0")
    git(repo, "tag", "v4.0.0")
    rows = run_verify(repo, "v4.0.0", Api(x))
    assert outcomes(rows)["pins"] == "FAIL" and "only 8 workflows" in R.render(rows)


def test_beta_links_point_into_the_harness_at_the_beta_tag():
    url = doclinks.harness_url("changelog", "https://github.com", "o/harness", "4.0.0-beta.1", "o/app")
    assert url.startswith("https://github.com/o/harness/blob/v4.0.0-beta.1/")
    # a version the harness never cuts is not trusted as a tag
    assert "/o/app/" in doclinks.harness_url("changelog", "https://github.com", "o/harness", "4.0.0-rc.1", "o/app")


def test_nightly_estate_artifacts_survive_a_rerun_of_failed_jobs():
    # GATE-10: no run attempt in the EST-06 / EST-10 artifact names, uploaded with overwrite.
    from pathlib import Path
    wf = (Path(__file__).resolve().parents[2] / ".github" / "workflows" / "repo-nightly.yml").read_text()
    for t in ("est06", "est10"):
        names = [ln.strip() for ln in wf.splitlines() if f"name: harness-{t}-" in ln]
        assert names == [f"name: harness-{t}-${{{{ github.run_id }}}}"] * 2, names


def test_agent_path_sets_follow_the_settings_folder(monkeypatch):
    # GATE-14: a repo with settings-dir config/harness.
    from harnesslib import agentpaths as A
    monkeypatch.setenv("HARNESS_SETTINGS_DIR", "config/harness")
    assert not A.allowed("dependency-fix", "config/harness/stack-manifest.yml")
    assert not A.allowed("dependency-fix", "config/harness/semgrep-rules/x.yml")
    assert not A.allowed("dependency-fix", ".harness/app.yml")
    assert A.allowed("dependency-fix", "src/App/App.csproj")
    assert A.allowed("repo-config", "config/harness/app.yml")
    assert not A.allowed("repo-config", ".harness/app.yml")
    monkeypatch.delenv("HARNESS_SETTINGS_DIR")
    assert A.allowed("repo-config", ".harness/app.yml")
    monkeypatch.setenv("HARNESS_SETTINGS_DIR", "../etc")     # not a plain repo folder: the default
    assert A.allowed("repo-config", ".harness/app.yml")
