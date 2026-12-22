"""fix-330 I6 / M9: harnesslib.releasecheck against a fixture git repo with good and tampered tags."""
import shutil
import subprocess
from pathlib import Path

import pytest

from harnesslib import releasecheck as R

ROOT = Path(__file__).resolve().parents[2]
PIN = ROOT / "harness" / "bin" / "pin-image.sh"
REPO = "Owner/dotnet-azure-security-harness"
V = "3.3.0"
DIGEST = "sha256:" + "b" * 64
REF = f"ghcr.io/owner/dotnet-azure-security-harness:{V}@{DIGEST}"
FINAL_OK = {"name": "Final verdict", "app": {"id": 15368}, "status": "completed", "conclusion": "success",
            "completed_at": "2026-12-15T10:00:00Z"}


def git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=True).stdout.strip()


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "h"
    (root / "harness" / "config").mkdir(parents=True)
    shutil.copytree(ROOT / ".github" / "workflows", root / ".github" / "workflows")
    (root / "harness" / "VERSION").write_text(V + "\n")
    (root / "harness" / "CHANGELOG.md").write_text(f"# Changelog\n\n## {V} (2026-12-15)\n\n- things\n")
    shutil.copy(ROOT / "harness" / "config" / "release.yml", root / "harness" / "config" / "release.yml")
    git(tmp_path, "init", "-q", "-b", "main", str(root))
    git(root, "config", "user.email", "t@example.invalid")
    git(root, "config", "user.name", "t")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "X")
    return root


def release_commit(root, tag, ref=REF, extra=None, base="main"):
    """Cut the release commit on `base` the way harness/README.md says, optionally tampered, and tag it."""
    git(root, "switch", "-q", "--detach", base)
    r = subprocess.run(["bash", str(PIN), ref], cwd=root, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    if extra:
        extra(root)
    git(root, "commit", "-q", "-am", f"Release {tag}")
    git(root, "tag", tag)
    git(root, "switch", "-q", "main")
    return git(root, "rev-parse", tag)


class Api:
    """Fake GitHub API: X merged through PR #5 with a green Final verdict; one release run built REF.
    finals: several "Final verdict" runs on the head (overrides final); tags: v* refs that exist."""

    def __init__(self, x, final=FINAL_OK, pulls=None, built=REF, run_branch="main", event="workflow_dispatch",
                 finals=None, private=False, tags=()):
        self.x, self.final, self.built, self.run_branch, self.event = x, final, built, run_branch, event
        self.finals = finals if finals is not None else ([final] if final else [])
        self.private, self.tags = private, set(tags)
        self.pulls = pulls if pulls is not None else [
            {"number": 5, "merged_at": "2026-12-15T10:05:00Z", "merge_commit_sha": x, "base": {"ref": "main"},
             "head": {"sha": "c" * 40}}]

    def get(self, path):
        if path == f"/repos/{REPO}":
            return 200, {"full_name": REPO, "private": self.private}
        if path.startswith(f"/repos/{REPO}/git/ref/tags/"):
            return (200, {"ref": "x"}) if path.rsplit("/", 1)[1] in self.tags else (404, None)
        if path.startswith(f"/repos/{REPO}/commits/{self.x}/pulls"):
            return 200, self.pulls
        if path.startswith(f"/repos/{REPO}/commits/{'c' * 40}/check-runs"):
            return 200, {"check_runs": list(self.finals)}
        if path.startswith(f"/repos/{REPO}/actions/workflows/release.yml/runs"):
            return 200, {"workflow_runs": [{"id": 77, "head_sha": self.x, "head_branch": self.run_branch,
                                            "path": ".github/workflows/release.yml", "event": self.event,
                                            "conclusion": "success"}]}
        return 404, None

    def download(self, run_id, name):
        return self.built if (run_id, name) == (77, f"release-image-{V}") else None


def attest_ok(cmd):
    assert "--source-digest" in cmd and "--signer-workflow" in cmd and "--deny-self-hosted-runners" in cmd
    return 0, '[{"verificationResult": {}}]'


def attest_fail(cmd):
    return 1, "no matching attestations found"


def run_verify(root, tag, api, attest=attest_ok):
    rows, ref = R.verify(R.Git(root), api.get, api.download, attest, REPO, tag, "refs/heads/main")
    assert bool(ref) == (rows and next((r for r in rows if r.check == "pins"), None) is not None
                         and next(r for r in rows if r.check == "pins").outcome == "PASS")
    return rows


def outcomes(rows):
    return {r.check: r.outcome for r in rows}


def test_good_tag_passes(repo):
    x = git(repo, "rev-parse", "main")
    release_commit(repo, "v3.3.0")
    rows = run_verify(repo, "v3.3.0", Api(x))
    assert set(outcomes(rows).values()) == {"PASS"}, R.render(rows)
    assert R.verify(R.Git(repo), Api(x).get, Api(x).download, attest_ok, REPO, "v3.3.0", "refs/heads/main")[1] == REF
    assert R.exit_code(rows) == 0
    assert {"lineage", "version", "on main", "reviewed", "pins", "built", "attested"} <= set(outcomes(rows))


def test_tag_with_extra_change_fails(repo):
    """Plant: the release commit also edits a workflow step (or harness code)."""
    x = git(repo, "rev-parse", "main")

    def tamper(root):
        p = root / ".github" / "workflows" / "pr-gate.yml"
        p.write_text(p.read_text() + "# extra\n")
    release_commit(repo, "v3.3.0", extra=tamper)
    rows = run_verify(repo, "v3.3.0", Api(x))
    assert outcomes(rows)["pins"] == "FAIL" and R.exit_code(rows) == 1


def test_tag_with_new_file_fails(repo):
    x = git(repo, "rev-parse", "main")

    def tamper(root):
        (root / "harness" / "evil.py").write_text("x = 1\n")
        git(root, "add", "harness/evil.py")
    release_commit(repo, "v3.3.0", extra=tamper)
    rows = run_verify(repo, "v3.3.0", Api(x))
    assert outcomes(rows)["pins"] == "FAIL" and "harness/evil.py" in R.render(rows)


def test_tag_on_a_branch_commit_fails(repo):
    """Plant: the tag's parent is a commit that never reached main."""
    git(repo, "switch", "-q", "-c", "side")
    (repo / "harness" / "x.txt").write_text("side\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "side")
    side = git(repo, "rev-parse", "HEAD")
    git(repo, "switch", "-q", "main")
    release_commit(repo, "v3.3.0", base="side")
    rows = run_verify(repo, "v3.3.0", Api(side))
    assert outcomes(rows)["on main"] == "FAIL" and R.exit_code(rows) == 1


def test_tag_on_main_commit_itself_fails(repo):
    """A tag on X (no pins) is not a release: X has no image pinned."""
    x = git(repo, "rev-parse", "main")
    git(repo, "commit", "-q", "--allow-empty", "-m", "Y")
    git(repo, "tag", "v3.3.0", "main")
    rows = run_verify(repo, "v3.3.0", Api(x))
    assert outcomes(rows)["pins"] == "FAIL"


def test_unreviewed_commit_fails(repo):
    """Plant: X was pushed straight to main (no merged pull request)."""
    x = git(repo, "rev-parse", "main")
    release_commit(repo, "v3.3.0")
    assert outcomes(run_verify(repo, "v3.3.0", Api(x, pulls=[])))["reviewed"] == "FAIL"
    red = dict(FINAL_OK, conclusion="failure")
    assert outcomes(run_verify(repo, "v3.3.0", Api(x, final=red)))["reviewed"] == "FAIL"
    spoof = dict(FINAL_OK, app={"id": 999})
    assert outcomes(run_verify(repo, "v3.3.0", Api(x, final=spoof)))["reviewed"] == "FAIL"
    open_pr = [{"number": 5, "merged_at": None, "merge_commit_sha": x, "base": {"ref": "main"}, "head": {"sha": "c" * 40}}]
    assert outcomes(run_verify(repo, "v3.3.0", Api(x, pulls=open_pr)))["reviewed"] == "FAIL"


def test_api_errors_are_error_not_pass(repo):
    x = git(repo, "rev-parse", "main")
    release_commit(repo, "v3.3.0")
    api = Api(x)
    rows, _ = R.verify(R.Git(repo), lambda p: (502, None), api.download, attest_ok, REPO, "v3.3.0", "refs/heads/main")
    o = outcomes(rows)
    assert o["reviewed"] == "ERROR" and o["built"] == "ERROR" and R.exit_code(rows) == 1


def test_pinned_digest_not_the_built_one_fails(repo):
    """Plant: the owner pins a digest pushed from somewhere else (a branch workflow with packages: write)."""
    x = git(repo, "rev-parse", "main")
    other = f"ghcr.io/owner/dotnet-azure-security-harness:{V}@sha256:" + "e" * 64
    release_commit(repo, "v3.3.0", ref=other)
    rows = run_verify(repo, "v3.3.0", Api(x))
    assert outcomes(rows)["built"] == "FAIL"


def test_build_recorded_by_a_run_off_main_or_not_dispatched_fails(repo):
    """R2-M9: on a correctly pinned tag (the control passes), only the run's branch or event differs."""
    x = git(repo, "rev-parse", "main")
    release_commit(repo, "v3.3.0")
    assert outcomes(run_verify(repo, "v3.3.0", Api(x)))["built"] == "PASS"
    assert outcomes(run_verify(repo, "v3.3.0", Api(x, run_branch="feature")))["built"] == "FAIL"
    for event in ("push", "pull_request", "schedule"):
        assert outcomes(run_verify(repo, "v3.3.0", Api(x, event=event)))["built"] == "FAIL", event


def test_newer_failed_final_verdict_wins(repo):
    """R2-M9: an older green "Final verdict" does not count when a newer one on the same head failed."""
    x = git(repo, "rev-parse", "main")
    release_commit(repo, "v3.3.0")
    newer_red = dict(FINAL_OK, conclusion="failure", completed_at="2026-12-15T11:00:00Z")
    assert outcomes(run_verify(repo, "v3.3.0", Api(x, finals=[FINAL_OK, newer_red])))["reviewed"] == "FAIL"
    older_red = dict(FINAL_OK, conclusion="failure", completed_at="2026-12-15T09:00:00Z")
    assert outcomes(run_verify(repo, "v3.3.0", Api(x, finals=[older_red, FINAL_OK])))["reviewed"] == "PASS"


def test_wrong_image_name_or_version_fails(repo):
    x = git(repo, "rev-parse", "main")
    release_commit(repo, "v3.3.0", ref=f"ghcr.io/attacker/x:{V}@{DIGEST}")
    assert outcomes(run_verify(repo, "v3.3.0", Api(x)))["pins"] == "FAIL"


def test_version_mismatch_fails(repo):
    x = git(repo, "rev-parse", "main")
    release_commit(repo, "v3.3.1", ref=f"ghcr.io/owner/dotnet-azure-security-harness:3.3.1@{DIGEST}")
    rows = run_verify(repo, "v3.3.1", Api(x))
    assert outcomes(rows)["version"] == "FAIL"


def test_attestation_failure_fails(repo):
    x = git(repo, "rev-parse", "main")
    release_commit(repo, "v3.3.0")
    rows = run_verify(repo, "v3.3.0", Api(x), attest=attest_fail)
    assert outcomes(rows)["attested"] == "FAIL" and R.exit_code(rows) == 1
    rows = run_verify(repo, "v3.3.0", Api(x), attest=lambda cmd: (0, "[]"))
    assert outcomes(rows)["attested"] == "FAIL"


def test_attestation_unavailable_is_not_configured_never_pass(repo):
    (repo / "harness" / "config" / "release.yml").write_text(
        'attestation: unavailable\nattestation_unavailable_reason: "private repo on the Team plan"\n')
    git(repo, "commit", "-q", "-am", "config")
    x = git(repo, "rev-parse", "main")
    release_commit(repo, "v3.3.0")
    called = []
    rows = run_verify(repo, "v3.3.0", Api(x), attest=lambda cmd: called.append(cmd) or (0, "[1]"))
    o = outcomes(rows)
    assert o["attested"] == "NOT_CONFIGURED" and "private repo on the Team plan" in R.render(rows)
    assert not called
    assert R.exit_code(rows) == 0          # the owner's named escape; every other row still PASS
    assert all(v == "PASS" for k, v in o.items() if k != "attested")


def test_config_rules():
    assert R.parse_config(None).attestation == "required"
    assert R.parse_config("attestation: required\n").attestation == "required"
    for bad in ("attestation: off\n", "attestation: unavailable\n", 'attestation: unavailable\nattestation_unavailable_reason: "x"\n',
                'attestation: required\nattestation_unavailable_reason: "because of reasons"\n', "other: 1\n",
                'attestation: unavailable\nattestation_unavailable_reason: "a [link](http://x) here ok"\n'):
        with pytest.raises(ValueError):
            R.parse_config(bad)


def test_not_configured_elsewhere_is_not_ok():
    assert R.exit_code([R.Row("pins", "NOT_CONFIGURED", "")]) == 1
    assert R.exit_code([]) == 1


def test_merge_commit_tag_fails(repo):
    x = git(repo, "rev-parse", "main")
    git(repo, "switch", "-q", "-c", "b2")
    git(repo, "commit", "-q", "--allow-empty", "-m", "b2")
    git(repo, "switch", "-q", "main")
    git(repo, "merge", "-q", "--no-ff", "-m", "m", "b2")
    git(repo, "tag", "v3.3.0")
    assert outcomes(run_verify(repo, "v3.3.0", Api(x)))["lineage"] == "FAIL"


# ----------------------------------------------------------------------------- preflight (step 1) and M9


def test_preflight_passes_and_refuses_existing_image_or_tag(repo):
    x = git(repo, "rev-parse", "main")
    api = Api(x)

    def pf(head_code, tag_api):
        def get(path):
            if path.startswith(f"/repos/{REPO}/git/ref/tags/"):
                return tag_api, None
            return api.get(path)
        return R.preflight(R.Git(repo), get, lambda image, tag: head_code, REPO, x, V, "refs/heads/main")
    good = pf(404, 404)
    assert R.exit_code(good) == 0, R.render(good)
    assert outcomes(pf(200, 404))["image tag free"] == "FAIL"         # M9: :X.Y.Z exists already
    assert outcomes(pf(401, 404))["image tag free"] == "ERROR"        # an auth error is not "free"
    assert outcomes(pf(0, 404))["image tag free"] == "ERROR"
    assert outcomes(pf(404, 200))["tag free"] == "FAIL"
    assert outcomes(pf(404, 403))["tag free"] == "ERROR"
    assert outcomes(pf(404, 0))["tag free"] == "ERROR"
    assert all(R.exit_code(pf(*c)) == 1 for c in ((200, 404), (401, 404), (404, 200), (404, 403)))


def test_preflight_refuses_unreviewed_main_commit(repo):
    x = git(repo, "rev-parse", "main")
    rows = R.preflight(R.Git(repo), Api(x, pulls=[]).get, lambda i, t: 404, REPO, x, V, "refs/heads/main")
    assert outcomes(rows)["reviewed"] == "FAIL" and R.exit_code(rows) == 1


def test_markdown_escapes_details():
    md = R.markdown([R.Row("pins", "FAIL", "a | b <img src=x> `c` [l](u)")], "t")
    assert "<img" not in md and "\\|" in md and "\\[l\\]" in md


def test_cli_verify_writes_outputs_only_when_ok(repo, tmp_path, monkeypatch):
    x = git(repo, "rev-parse", "main")
    release_commit(repo, "v3.3.0")
    api = Api(x)
    monkeypatch.setattr(R, "live_gh_get", api.get)
    monkeypatch.setattr(R, "live_download", lambda repo_, keep=None: api.download)
    monkeypatch.setattr(R, "live_run", attest_ok)
    out, summary = tmp_path / "out.txt", tmp_path / "summary.md"
    args = ["verify", "v3.3.0", "--repo", REPO, "--git", str(repo), "--main-ref", "refs/heads/main",
            "--output", str(out), "--summary", str(summary)]
    assert R.main(args) == 0
    assert out.read_text() == f"ref={REF}\nattestation=required\nreason=\n"
    assert "| PASS | attested |" in summary.read_text()
    out.unlink()
    monkeypatch.setattr(R, "live_run", attest_fail)
    assert R.main(args) == 1 and not out.exists()
