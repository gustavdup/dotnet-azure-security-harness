"""4.0.0-beta.1 release prep (REL): the self-improvement health preview never turns a run red, and
the release flow accepts a pre-release version."""
from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_si_health_job_is_log_only():
    # It runs without credentials and without the nightly aggregation: its result is a preview.
    # HX-SELFIMPROVE is judged only by the repo nightly (self-improve health --nightly).
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "self-improve.yml").read_text())
    steps = [s for s in wf["jobs"]["si-health"]["steps"] if "self-improve health" in str(s.get("run", ""))]
    assert len(steps) == 1
    run = steps[0]["run"]
    assert "--nightly" not in run
    assert run.rstrip().splitlines()[-1].strip() == "exit 0"
    assert "exit \"$rc\"" not in run and "set -e\n" not in run
    assert "log only" in steps[0]["name"]
    assert not steps[0].get("continue-on-error")       # green because it ends 0, not because it is masked


# ------------------------------------------------------------------ the release flow on this tree
import shutil  # noqa: E402
import subprocess  # noqa: E402

from harnesslib import releasecheck as R  # noqa: E402
from harnesslib import versions as V  # noqa: E402

VERSION = (ROOT / "harness" / "VERSION").read_text().strip()
REPO = "Owner/dotnet-azure-security-harness"
DIGEST = "sha256:" + "d" * 64
HEAD = "e" * 40


def _git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=True).stdout.strip()


def _tree(tmp_path):
    """A main branch holding this tree's VERSION, CHANGELOG, release config and workflows."""
    root = tmp_path / "h"
    for rel in ("harness/VERSION", "harness/CHANGELOG.md", "harness/config/release.yml"):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, root / rel)
    shutil.copytree(ROOT / ".github" / "workflows", root / ".github" / "workflows")
    _git(tmp_path, "init", "-q", "-b", "main", str(root))
    _git(root, "config", "user.email", "t@example.invalid")
    _git(root, "config", "user.name", "t")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "release prep")
    _git(root, "update-ref", "refs/remotes/origin/main", "main")
    return root, _git(root, "rev-parse", "main")


class _Api:
    def __init__(self, x):
        self.x = x
        self.ref = f"ghcr.io/{REPO.lower()}:{VERSION}@{DIGEST}"

    def get(self, path):
        if path == f"/repos/{REPO}":
            return 200, {"private": False}
        if path.startswith(f"/repos/{REPO}/git/ref/tags/"):
            return 404, None
        if path.startswith(f"/repos/{REPO}/commits/{self.x}/pulls"):
            return 200, [{"number": 9, "merged_at": "2026-12-22T10:00:00Z", "merge_commit_sha": self.x,
                          "base": {"ref": "main"}, "head": {"sha": HEAD}}]
        if path.startswith(f"/repos/{REPO}/commits/{HEAD}/check-runs"):
            name = path.split("check_name=")[1].split("&")[0].replace("%20", " ")
            runs = [{"name": "Final verdict", "app": {"id": R.ACTIONS_APP_ID}, "status": "completed",
                     "conclusion": "success", "completed_at": "2026-12-22T09:59:00Z"}]
            return 200, {"check_runs": [r for r in runs if r["name"] == name]}
        if path.startswith(f"/repos/{REPO}/actions/workflows/release.yml/runs"):
            return 200, {"workflow_runs": [{"id": 88, "head_sha": self.x, "head_branch": "main",
                                            "path": ".github/workflows/release.yml", "event": "workflow_dispatch",
                                            "conclusion": "success"}]}
        return 404, None

    def download(self, run_id, name):
        return self.ref if (run_id, name) == (88, f"release-image-{VERSION}") else None


def test_this_version_is_a_beta_with_its_changelog_heading():
    assert R.VERSION.match(VERSION) and R.is_beta(VERSION) and V.is_beta(VERSION)
    text = (ROOT / "harness" / "CHANGELOG.md").read_text()
    heads = [line for line in text.splitlines() if line.startswith("## ")]
    # The next betas' entries may sit above, marked "(unreleased)", newest first, until the release bumps
    # VERSION (FXR3). The one right above VERSION's entry carries its upgrade list from VERSION; a later one
    # (beta.6 above an unreleased beta.5) gets its own at its release.
    above = VERSION
    unreleased = []
    while heads[0].endswith(" (unreleased)") and not heads[0].startswith(f"## {VERSION} ("):
        nxt = heads[0][3:].split(" ")[0]
        assert R.is_beta(nxt) and V.parse_harness_version(nxt) > V.parse_harness_version(VERSION), heads[0]
        unreleased.append(nxt)
        heads = heads[1:]
    for newer, older in zip(unreleased, unreleased[1:]):
        assert V.parse_harness_version(newer) > V.parse_harness_version(older), (newer, older)
    if unreleased:
        upcoming = R.release_notes(text, unreleased[-1], REPO)
        assert "### Breaking changes" in upcoming and f"### Upgrading from {above}" in upcoming
    assert heads[0].startswith(f"## {VERSION} (")
    notes = R.release_notes(text, VERSION, REPO)
    assert "### Breaking changes" in notes and "### Upgrading from" in notes


def test_the_release_flow_takes_this_beta_from_main_end_to_end(tmp_path, capsys):
    root, x = _tree(tmp_path)
    api = _Api(x)
    # Step 1, preflight on main: version, on main, reviewed with "Final verdict", no tag, no image.
    rows = R.preflight(R.Git(root), api.get, lambda image, tag: 404, REPO, x, VERSION, "refs/remotes/origin/main", "main", "main")
    assert R.exit_code(rows) == 0, R.render(rows)
    # Step 3: pin-image.sh with the beta image, one release commit, the tag vX.Y.Z-beta.N.
    _git(root, "switch", "-q", "--detach", "main")
    pin = subprocess.run(["bash", str(ROOT / "harness" / "bin" / "pin-image.sh"), api.ref], cwd=root,
                         capture_output=True, text=True)
    assert pin.returncode == 0, pin.stderr
    _git(root, "commit", "-q", "-am", f"Release v{VERSION}: pin the harness image")
    _git(root, "tag", "-a", f"v{VERSION}", "-m", f"v{VERSION}")
    assert R.TAG.match(f"v{VERSION}").group(1) == VERSION
    rows, ref = R.verify(R.Git(root), api.get, api.download, lambda cmd: (0, '[{"verificationResult": {}}]'),
                         REPO, f"v{VERSION}", "refs/remotes/origin/main")
    assert R.exit_code(rows) == 0, R.render(rows)
    assert ref == api.ref
    got = {r.check: r.outcome for r in rows}
    assert got["version"] == got["pins"] == got["on main"] == got["reviewed"] == "PASS"
    # The build job's config step and the publish step's notes, from the tag.
    assert R.main(["config", "--git", str(root)]) == 0
    assert R.main(["notes", "--git", str(root), "--version", VERSION, "--repo", REPO]) == 0
    out = capsys.readouterr().out
    assert "attestation=" in out and "### Upgrading from " in out  # the top entry's own upgrade steps


# ------------------------------------------------------------------ WF-01's release lookup offline
def _fake_state(tmp_path, tag="v4.0.0-beta.1", sha="1" * 40):
    import sys
    fg = ROOT / "harness" / "validate" / "plants" / "fakegh"
    for d in (fg, fg / "handlers"):
        if str(d) not in sys.path:
            sys.path.insert(0, str(d))
    import fakeapi
    import rel_releases
    f = fakeapi.FakeGitHub.empty("acme/app")
    rel_releases.add_release(f, "acme/harness", tag, sha)
    f.path = tmp_path / "gh.json"
    f.save()
    return f.path


def test_release_pin_check_reads_the_fake_github_offline(tmp_path, monkeypatch):
    from harnesslib import guards as G
    from harnesslib.selfimprove import gh as ghmod
    monkeypatch.setenv(ghmod.FAKE_ENV, str(_fake_state(tmp_path)))
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    get = G._release_lookup()
    code, body = get("/repos/acme/harness/git/ref/tags/v4.0.0-beta.1")
    assert code == 200 and body["object"]["sha"] == "1" * 40
    assert get("/repos/acme/harness/releases/tags/v4.0.0-beta.1")[1]["prerelease"] is True
    assert get("/repos/acme/harness/releases/tags/v9.9.9")[0] == 404
    caller = ("jobs:\n  harness:\n    uses: acme/harness/.github/workflows/pr-gate.yml@" + "1" * 40 + " # v4.0.0-beta.1\n")
    assert G.release_pin_problems({".github/workflows/pr-gate.yml": caller}, "acme/harness", get) == []
    other = caller.replace("1" * 40, "2" * 40)
    assert G.release_pin_problems({".github/workflows/pr-gate.yml": other}, "acme/harness", get)


def test_release_pin_check_never_uses_the_fake_inside_github_actions(tmp_path, monkeypatch):
    import pytest
    from harnesslib import guards as G
    from harnesslib.selfimprove import gh as ghmod
    monkeypatch.setenv(ghmod.FAKE_ENV, str(_fake_state(tmp_path)))
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    with pytest.raises(ghmod.GitHubError):
        G._release_lookup()
    monkeypatch.delenv(ghmod.FAKE_ENV)
    from harnesslib.releasecheck import live_gh_get
    assert G._release_lookup() is live_gh_get
