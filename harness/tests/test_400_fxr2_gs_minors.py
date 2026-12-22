"""4.0.0 FXR2-GS minors: GATE-16 (a release needs six pinned workflows, self-improve included) and
SETUPREL2-5 (pull request comment links of a beta point into the harness at its tag)."""
from __future__ import annotations

import re

from test_fix330_C_releasecheck import REF, Api, git, outcomes, repo, run_verify  # noqa: F401

from harnesslib import doclinks
from harnesslib import releasecheck as R


def test_a_release_whose_self_improve_workflow_lost_its_pin_line_fails(repo):  # noqa: F811
    assert R.MIN_PINNED == 6
    wf = repo / ".github" / "workflows" / "self-improve.yml"
    wf.write_text(wf.read_text().replace(" # harness-image\n", "\n"))
    git(repo, "commit", "-qam", "lose the pin line")
    x = git(repo, "rev-parse", "main")
    # A release commit made by hand (pin-image.sh would refuse five): the five marked lines pinned.
    for f in (repo / ".github" / "workflows").glob("*.yml"):
        t = f.read_text()
        f.write_text(re.sub(r"(?m)^  HARNESS_IMAGE: .* # harness-image$", f"  HARNESS_IMAGE: '{REF}' # harness-image", t))
    git(repo, "commit", "-qam", "Release v3.3.0")
    git(repo, "tag", "v3.3.0")
    rows = run_verify(repo, "v3.3.0", Api(x))
    assert outcomes(rows)["pins"] == "FAIL" and "only 5 workflows" in R.render(rows)


def test_beta_links_point_into_the_harness_at_the_beta_tag():
    url = doclinks.harness_url("changelog", "https://github.com", "o/harness", "4.0.0-beta.1", "o/app")
    assert url.startswith("https://github.com/o/harness/blob/v4.0.0-beta.1/")
    # a version the harness never cuts is not trusted as a tag
    assert "/o/app/" in doclinks.harness_url("changelog", "https://github.com", "o/harness", "4.0.0-rc.1", "o/app")
